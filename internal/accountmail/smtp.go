package accountmail

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"grant/internal/clock"
	"io"
	"mime"
	"net"
	"net/smtp"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the runtime image has no zone files
	"unicode"

	"grant/internal/profile"
)

const DispatchBudget = 10 * time.Second

type SMTP struct {
	Address, Host, TLSMode, From, Username, Password string
	// Organization names the organization in mail, as in "your Example
	// account"; empty, mail says "your account".
	Organization string
	TLSConfig    *tls.Config
}

func validAddress(value string) bool { return profile.Email(value) }

// ValidAddress accepts exactly the mailbox syntax supported by our relay adapter.
func ValidAddress(value string) bool { return validAddress(value) }

// NewSMTP checks selfservice_ui.mail. address is the relay's host:port and
// tlsMode is none, implicit or starttls; a username needs a password.
func NewSMTP(address, tlsMode, from, username, password string) (*SMTP, error) {
	host, port, err := net.SplitHostPort(address)
	n, e := strconv.Atoi(port)
	switch {
	case err != nil || e != nil || n < 1 || n > 65535 || host == "" || strings.ContainsAny(host, "\r\n\x00/@"):
		return nil, errors.New("selfservice_ui.mail.smtp must be host:port, such as smtp.example.org:465")
	case tlsMode != "none" && tlsMode != "starttls" && tlsMode != "implicit":
		return nil, errors.New("selfservice_ui.mail.tls must be none, implicit or starttls")
	case !validAddress(from):
		return nil, errors.New("selfservice_ui.mail.from must be one plain email address")
	case (username == "") != (password == ""):
		return nil, errors.New("selfservice_ui.mail needs both username and password, or neither")
	case username != "" && tlsMode == "none" && host != "localhost" && host != "127.0.0.1" && host != "::1":
		// Go's PLAIN authentication refuses to send a login in the clear, so
		// every message would fail. Say so now instead of never delivering.
		return nil, errors.New("selfservice_ui.mail.username needs tls: implicit or starttls: a login isn't sent over plain SMTP, except to localhost")
	case len(username) > 254 || strings.ContainsAny(username, "\x00\r\n"):
		return nil, errors.New("selfservice_ui.mail.username is not valid")
	case len(password) > 4096 || strings.ContainsAny(password, "\x00\r\n"):
		return nil, errors.New("selfservice_ui.mail.password is not valid")
	}
	return &SMTP{Address: address, Host: host, TLSMode: tlsMode, From: from, Username: username, Password: password}, nil
}

// Transport only receives a worker-derived fixed message, never a public DTO.
type Transport interface {
	Send(context.Context, Message) error
}
type Message struct {
	ID, Recipient, Link                   string
	Username                              string
	Purpose, PreviousEmail, ProposedEmail string
	CreatedAt, ExpiresAt                  time.Time
	// BlockedBy, for NoticeResetBlocked, names each group that turns
	// self-service password reset off and how the person gets it.
	BlockedBy []string
	// MadeBy, for NoticeResetLink, names the administrator who made the
	// link.
	MadeBy string
	// Access, for NoticeAccessEnding, is what ends; Link is then My
	// account's services page, or empty.
	Access *AccessEnding
	// Request, for NoticeRequestWaiting and NoticeRequestDecided, is the
	// request; Link is then its page in My account.
	Request *RequestNotice
}

// DeliveryError is a failed attempt. Detail says which step failed and how,
// with the relay's code and reply, and never an address.
type DeliveryError struct {
	Permanent bool
	Detail    string
}

func (*DeliveryError) Error() string { return "account SMTP attempt failed" }

var (
	mailboxLike = regexp.MustCompile(`<?[^\s<>"'(),;:\[\]]+@[^\s<>"'(),;:\[\]]+>?`)
	linkLike    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://\S+|token=\S+`)
)

// failureDetail describes a failed step for logs and the outbox: the relay's
// code and reply, or Go's error. A relay may quote the message back, so
// anything shaped like an address or a link is replaced, along with the
// message's own link; control characters are dropped and the length bounded.
func failureDetail(step string, err error, link string) string {
	text := err.Error()
	var reply *textproto.Error
	if errors.As(err, &reply) {
		text = strconv.Itoa(reply.Code) + " " + reply.Msg
	}
	if _, token, found := strings.Cut(link, "#token="); found && token != "" {
		text = strings.ReplaceAll(text, token, "<link>")
	}
	text = linkLike.ReplaceAllString(text, "<link>")
	text = mailboxLike.ReplaceAllString(text, "<address>")
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
	text = step + ": " + strings.Join(strings.Fields(text), " ")
	if len(text) > 280 {
		text = strings.ToValidUTF8(text[:280], "") + "…"
	}
	return text
}

// Limit relay replies in addition to bounding connection lifetime.
type replyConn struct {
	net.Conn
	remaining int
}

func (c *replyConn) Read(b []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, errors.New("SMTP reply bound exceeded")
	}
	if len(b) > c.remaining {
		b = b[:c.remaining]
	}
	n, err := c.Conn.Read(b)
	c.remaining -= n
	return n, err
}

func (s *SMTP) Send(ctx context.Context, m Message) (result error) {
	step := "checking the message"
	defer func() {
		if result != nil {
			var e *textproto.Error
			result = &DeliveryError{Permanent: errors.As(result, &e) && e.Code >= 500 && e.Code < 600, Detail: failureDetail(step, result, m.Link)}
		}
	}()
	if !validAddress(m.Recipient) || !validAddress(s.From) {
		return ErrPayload
	}
	ctx, cancel := context.WithTimeout(ctx, DispatchBudget)
	defer cancel()
	step = "connecting to the relay"
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	rawConn := conn
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	tc := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	if s.TLSConfig != nil {
		tc = s.TLSConfig.Clone()
		tc.ServerName = s.Host
		tc.MinVersion = tls.VersionTLS12
	}
	if tc.InsecureSkipVerify {
		return ErrConfiguration
	}
	// Keep the limiter below TLS so net/smtp can recognize implicit TLS and
	// authenticate only over the established verified connection.
	conn = &replyConn{Conn: conn, remaining: 64 << 10}
	if s.TLSMode == "implicit" {
		step = "TLS"
		t := tls.Client(conn, tc)
		if err = t.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = t
	} else if s.TLSMode != "starttls" && s.TLSMode != "none" {
		return ErrConfiguration
	}
	step = "greeting"
	client, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		return err
	}
	defer client.Close()
	if s.TLSMode == "starttls" {
		step = "STARTTLS"
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP TLS unavailable")
		}
		if err = client.StartTLS(tc); err != nil {
			return err
		}
	}
	if s.Username != "" {
		step = "signing in to the relay"
		if err = client.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return err
		}
	}
	step = "MAIL FROM"
	if err = client.Mail(s.From); err != nil {
		return err
	}
	step = "RCPT TO"
	if err = client.Rcpt(m.Recipient); err != nil {
		return err
	}
	step = "DATA"
	w, err := client.Data()
	if err != nil {
		return err
	}
	subject, body := messageText(m, s.Organization)
	// The Message-ID is on the sender's own domain, as RFC 5322 asks.
	domain := s.From[strings.LastIndex(s.From, "@")+1:]
	_, err = io.WriteString(w, fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%s", s.From, m.Recipient, mime.QEncoding.Encode("UTF-8", subject), m.CreatedAt.UTC().Format(time.RFC1123Z), m.ID, domain, body))
	if err != nil {
		return err
	}
	// DATA's final 250 is relay acceptance. QUIT failure cannot undo it.
	step = "end of DATA"
	return w.Close()
}

// notYou warns people who did not ask for a link not to use it.
const notYou = "Didn't ask for this? Do not open the link."

// your names something of the person's, with the organization when it is
// set: "your Example password", or "your password".
func your(org, thing string) string {
	if org == "" {
		return "your " + thing
	}
	return "your " + org + " " + thing
}

// capital starts a sentence.
func capital(text string) string { return strings.ToUpper(text[:1]) + text[1:] }

// messageText is a message's subject and body. Mail names the organization,
// which people know, never Grant, which they may not.
func messageText(m Message, org string) (string, string) {
	expires := m.ExpiresAt.In(clock.Zone()).Format("2 January 2006 at 15:04 MST")
	account := your(org, "account")
	if m.Username != "" {
		account += " (username " + m.Username + ")"
	}
	switch m.Purpose {
	case "recovery":
		return "Reset " + your(org, "password"), fmt.Sprintf("Someone asked to reset the password of %s. To choose a new password, open this link:\r\n\r\n%s\r\n\r\nThe link expires on %s and works once. Opening it does not change your password.\r\n\r\n%s Ignore this email; your password stays the same.\r\n", your(org, "account"), m.Link, expires, notYou)
	case NoticeResetBlocked:
		return resetBlockedText(m, org)
	case NoticeResetLink:
		return resetLinkText(m, org)
	case NoticeEmailChanged:
		return emailChangedText(m, org)
	case NoticeOIDCLinked:
		return oidcLinkedText(m, org)
	case NoticeAccessEnding:
		return accessEndingText(m)
	case NoticeRequestWaiting:
		return requestWaitingText(m)
	case NoticeRequestDecided:
		return requestDecidedText(m)
	case "recovery_completed":
		return capital(your(org, "password")) + " was reset", capital(your(org, "password")) + " was reset, and you were signed out of My account in every browser. If you didn't do this, contact your administrator.\r\n"
	case "password_changed":
		// Whoever changed it knew the current password, so if it wasn't the
		// person, the way back is a reset link to this confirmed address. Like
		// every notice it has no link of its own, so it can't be mistaken for
		// one that asks for a password.
		return capital(your(org, "password")) + " was changed", capital(your(org, "password")) + " was changed in My account, and you were signed out of My account in every browser.\r\n\r\nIf you didn't do this, choose a new password with \"Forgot password?\" on the My account sign-in page, and contact your administrator.\r\n"
	case "enrollment":
		return "Set " + your(org, "password"), fmt.Sprintf("Use this link to set the password for %s:\r\n\r\n%s\r\n\r\nThe link expires on %s and works once. Using it also confirms this email address.\r\n\r\nNot expecting this? Do not open the link. Ignore this email; nothing changes. Contact your administrator if you are unsure.\r\n", account, m.Link, expires)
	case "new_mailbox":
		return "Confirm your new email address", fmt.Sprintf("Sign in to the account that requested %s, then confirm this new mailbox:\r\n\r\n%s\r\n\r\nYour current address must approve the change too, and it stays in use until you save the change in My account. This link expires on %s. Opening it does not confirm or change your address.\r\n\r\n%s Ignore this email; nothing changes.\r\n", m.ProposedEmail, m.Link, expires, notYou)
	case "email_change_notice":
		return "Approve your email change", fmt.Sprintf("An email change from %s to %s was requested for %s. It cannot finish unless this address approves it. Your address is still unchanged.\r\n\r\nOpen this link to approve the change, or to cancel it if you did not ask for it:\r\n\r\n%s\r\n\r\nThe link expires on %s. Opening it does not approve or cancel anything. Contact your administrator if you need assistance.\r\n", m.PreviousEmail, m.ProposedEmail, your(org, "account"), m.Link, expires)
	case "email_change_completed_old", "email_change_completed_new":
		return "Your email address changed", fmt.Sprintf("%s accepted an email change from %s to %s. The new address is confirmed. You were signed out of My account in every browser; API tokens retain their existing rules. The directory update may still be pending.\r\n\r\nIf you did not make this change, contact your administrator.\r\n", capital(your(org, "account")), m.PreviousEmail, m.ProposedEmail)
	default:
		return "Confirm your email address", fmt.Sprintf("Open this link to confirm this email address for %s:\r\n\r\n%s\r\n\r\nThe link expires on %s and works once.\r\n\r\n%s Ignore this email; nothing changes.\r\n", your(org, "account"), m.Link, expires, notYou)
	}
}
