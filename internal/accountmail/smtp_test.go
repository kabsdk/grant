package accountmail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"grant/internal/clock"
	"mime"
	"net"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func smtpFixture(t *testing.T, mode, outcome string) (*SMTP, <-chan string) {
	t.Helper()
	https := httptest.NewTLSServer(nil)
	t.Cleanup(https.Close)
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	bodies := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if mode == "implicit" {
			conn = tls.Server(conn, https.TLS)
		}
		reader := textproto.NewConn(conn)
		reader.PrintfLine("220 fixture ready")
		for {
			line, err := reader.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if mode == "no_tls" || mode == "none" {
					reader.PrintfLine("250 fixture")
				} else {
					reader.PrintfLine("250-fixture")
					reader.PrintfLine("250-STARTTLS")
					reader.PrintfLine("250 AUTH PLAIN")
				}
			case line == "STARTTLS":
				reader.PrintfLine("220 begin TLS")
				conn = tls.Server(conn, https.TLS)
				reader = textproto.NewConn(conn)
			case strings.HasPrefix(line, "AUTH PLAIN "):
				if _, ok := conn.(*tls.Conn); !ok {
					return
				}
				reader.PrintfLine("235 authenticated")
			case strings.HasPrefix(line, "MAIL FROM:"):
				reader.PrintfLine("250 sender ok")
			case strings.HasPrefix(line, "RCPT TO:"):
				if outcome == "reject" {
					reader.PrintfLine("550 5.1.1 <person@example.test> unknown; see https://relay.example/why?token=fixture-secret-proof or fixture-secret-proof")
					return
				}
				reader.PrintfLine("250 recipient ok")
			case line == "DATA":
				reader.PrintfLine("354 begin data")
				body, err := reader.ReadDotBytes()
				if err != nil {
					return
				}
				bodies <- string(body)
				if outcome == "drop" {
					return
				}
				reader.PrintfLine("250 accepted")
			case line == "QUIT":
				reader.PrintfLine("221 bye")
				return
			default:
				return
			}
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	s := &SMTP{Address: listener.Addr().String(), Host: "example.com", TLSMode: map[bool]string{true: "implicit", false: "starttls"}[mode == "implicit"], From: "grant@example.test", Username: "fixture-user", Password: "fixture-password", TLSConfig: &tls.Config{RootCAs: roots}}
	if mode == "none" {
		s.TLSMode, s.Username, s.Password = "none", "", ""
	}
	return s, bodies
}

func TestSMTPTransportsTemplatesAndSanitizedFailures(t *testing.T) {
	for _, mode := range []string{"none", "implicit", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			s, bodies := smtpFixture(t, mode, "normal")
			m := Message{ID: "00000000-0000-7000-8000-000000000001", Recipient: "person@example.test", Link: "https://accounts.example.test/email/confirm#token=" + strings.Repeat("A", 43), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
			if err := s.Send(context.Background(), m); err != nil {
				t.Fatal(err)
			}
			body := <-bodies
			if !strings.Contains(body, m.Link) || !strings.Contains(body, "Subject: Confirm your email address") || !strings.Contains(body, "Message-ID: <"+m.ID+"@example.test>") {
				t.Fatal("wrong template or duplicate-delivery identity")
			}
		})
	}
	for _, outcome := range []string{"reject", "drop", "no_tls", "untrusted"} {
		t.Run(outcome, func(t *testing.T) {
			mode := "implicit"
			if outcome == "no_tls" {
				mode = "no_tls"
			}
			s, _ := smtpFixture(t, mode, outcome)
			if outcome == "untrusted" {
				s.TLSConfig = nil
			}
			err := s.Send(context.Background(), Message{ID: "fixture", Recipient: "person@example.test", Link: "https://accounts.example.test/email/confirm#token=fixture-secret-proof"})
			var safe *DeliveryError
			if !errors.As(err, &safe) || safe.Permanent != (outcome == "reject") || strings.Contains(err.Error(), "fixture-secret-proof") {
				t.Fatal("unsafe SMTP failure or TLS fallback")
			}
			// The detail says what failed, without the address or the link.
			if safe.Detail == "" || strings.Contains(safe.Detail, "fixture-secret-proof") || strings.Contains(safe.Detail, "person@") {
				t.Fatalf("detail %q", safe.Detail)
			}
			if outcome == "reject" && safe.Detail != "RCPT TO: 550 5.1.1 <address> unknown; see <link> or <link>" {
				t.Fatalf("a refusal's detail is %q", safe.Detail)
			}
		})
	}
}

func TestSMTPDeadlineClosesBlockedConnection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		c.Read(b[:])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	s := SMTP{Address: l.Addr().String(), Host: "127.0.0.1", TLSMode: "starttls", From: "grant@example.test"}
	start := time.Now()
	err = s.Send(ctx, Message{Recipient: "person@example.test"})
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("SMTP ignored operation deadline")
	}
	<-done
}

func TestMailShowsTheServersTimeZone(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Copenhagen")
	if err != nil {
		t.Fatal(err)
	}
	defer clock.SetZone(clock.Zone())
	clock.SetZone(zone)
	for at, want := range map[string]string{
		"2026-10-14T22:39:00Z": "15 October 2026 at 00:39 CEST",
		"2026-12-01T12:05:00Z": "1 December 2026 at 13:05 CET",
	} {
		expires, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, purpose := range []string{"recovery", "enrollment", "new_mailbox", "email_change_notice", "current_verification"} {
			if _, body := messageText(Message{Purpose: purpose, ExpiresAt: expires}, ""); !strings.Contains(body, "expires on "+want) || strings.Contains(body, "T22:39") {
				t.Fatalf("%s mail shows %q", purpose, body)
			}
		}
	}
}

// Go won't send a login over plain SMTP, so such a setting could only ever fail
// message by message. It stops Grant instead, except for a relay on localhost.
func TestRelayLoginNeedsTLS(t *testing.T) {
	const from = "grant@example.test"
	if _, err := NewSMTP("smtp.example.org:25", "none", from, "grant", "secret"); err == nil || !strings.Contains(err.Error(), "tls: implicit or starttls") {
		t.Fatal("plain SMTP with a login:", err)
	}
	for _, accepted := range []struct{ address, tlsMode, username, password string }{
		{"smtp.example.org:465", "implicit", "grant", "secret"},
		{"smtp.example.org:587", "starttls", "grant", "secret"},
		{"smtp.example.org:25", "none", "", ""},
		{"localhost:25", "none", "grant", "secret"},
		{"127.0.0.1:25", "none", "grant", "secret"},
		{"[::1]:25", "none", "grant", "secret"},
	} {
		if _, err := NewSMTP(accepted.address, accepted.tlsMode, from, accepted.username, accepted.password); err != nil {
			t.Errorf("%+v: %v", accepted, err)
		}
	}
}

// The notice after a password change goes through the local capture fixture
// only. It names what happened and what to do if it wasn't the person, and
// holds no link, token or password.
func TestPasswordChangedNotice(t *testing.T) {
	s, bodies := smtpFixture(t, "starttls", "normal")
	s.Organization = "Example"
	m := Message{ID: "00000000-0000-7000-8000-000000000002", Recipient: "person@example.test", Purpose: "password_changed", Username: "person", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour)}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	// The fixture reads the message as text lines, so line ends arrive as \n.
	for _, want := range []string{"To: person@example.test\n", "Subject: Your Example password was changed\n", "Message-ID: <" + m.ID + "@example.test>",
		"Your Example password was changed in My account", "signed out of My account in every browser",
		"If you didn't do this", "Forgot password?", "contact your administrator"} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q:\n%s", want, body)
		}
	}
	// The password may be the one single sign-on uses, so the notice says
	// nothing about it.
	for _, unwanted := range []string{"http://", "https://", "#token=", "expires on", "Do not open the link", "single sign-on", "Grant"} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("notice contains %q:\n%s", unwanted, body)
		}
	}
	if !completionNotice("password_changed") || completionNotice("email_change_notice") || completionNotice("recovery") {
		t.Fatal("password_changed must be a notice without a link, and only notices are")
	}
}

// The notice Forgot password sends a blocked person explains why and has
// no link. It goes only to the local capture fixture.
func TestResetBlockedNoticeExplainsAndHasNoLink(t *testing.T) {
	s, bodies := smtpFixture(t, "none", "normal")
	m := Message{ID: "00000000-0000-7000-8000-000000000002", Recipient: "person@example.test", Purpose: NoticeResetBlocked, Username: "person",
		BlockedBy: []string{"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)"}, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	for _, want := range []string{"Subject: Your password was not reset", "Forgot password won't work for you, because you are a member of:",
		"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)", "ask your administrator for a reset link"} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "http") || strings.Contains(body, "token") {
		t.Fatalf("the notice has a link: %s", body)
	}
}

// The notice about a handed reset link says who made it and when, and has
// no link. It goes only to the local capture fixture.
func TestResetLinkNoticeNamesTheAdministratorAndHasNoLink(t *testing.T) {
	zone := clock.Zone()
	clock.SetZone(time.UTC)
	t.Cleanup(func() { clock.SetZone(zone) })
	s, bodies := smtpFixture(t, "none", "normal")
	made := time.Date(2026, 11, 26, 14, 5, 0, 0, time.UTC)
	m := Message{ID: "00000000-0000-7000-8000-000000000003", Recipient: "person@example.test", Purpose: NoticeResetLink, Username: "person",
		MadeBy: "Admin Person, admin_person", CreatedAt: made, ExpiresAt: made.Add(24 * time.Hour)}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	for _, want := range []string{"Subject: A password reset link was made for your account",
		"An administrator (Admin Person, admin_person) made a password reset link for your account (username person) on 26 November 2026 at 14:05 UTC.",
		"If you didn't ask for it, tell your administrator."} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "http") || strings.Contains(body, "token") {
		t.Fatalf("the notice has a link: %s", body)
	}
}

// The notice to a previous address says who changed it and when, but not
// the new address, and has no link.
func TestEmailChangedNoticeDoesNotNameTheNewAddress(t *testing.T) {
	zone := clock.Zone()
	clock.SetZone(time.UTC)
	t.Cleanup(func() { clock.SetZone(zone) })
	s, bodies := smtpFixture(t, "none", "normal")
	made := time.Date(2026, 12, 5, 9, 30, 0, 0, time.UTC)
	m := Message{ID: "00000000-0000-7000-8000-000000000006", Recipient: "old@example.test", Purpose: NoticeEmailChanged, Username: "person",
		MadeBy: "Admin Person, admin_person", CreatedAt: made, ExpiresAt: made.Add(24 * time.Hour), ProposedEmail: "new@example.test"}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	for _, want := range []string{"Subject: The email address of your account changed",
		"An administrator (Admin Person, admin_person) changed the email address of your account (username person) on 5 December 2026 at 09:30 UTC.",
		"This address no longer gets mail about your account.", "If you didn't expect this, tell your administrator."} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "new@example.test") || strings.Contains(body, "http") {
		t.Fatalf("the notice names the new address or has a link: %s", body)
	}
}

func TestAccessEndingNoticeSaysWhatEndsAndHowToKeepIt(t *testing.T) {
	s, bodies := smtpFixture(t, "none", "normal")
	ends := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	groups := []string{"g_a", "g_b", "g_c", "g_d", "g_e", "g_f", "g_g", "g_h", "g_i", "g_j", "g_k", "g_l"}
	m := Message{ID: "00000000-0000-7000-8000-000000000004", Recipient: "person@example.test", Purpose: NoticeAccessEnding,
		Link: "https://accounts.example.test/account/services", CreatedAt: ends, ExpiresAt: ends.Add(24 * time.Hour),
		Access: &AccessEnding{Name: "r_editor", DisplayName: "Rédacteur", EndsOn: ends, EndsWith: groups, KeepInMyAccount: true}}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	_, header, _ := strings.Cut(body, "\nSubject: ")
	header, _, _ = strings.Cut(header, "\n")
	header = strings.TrimSuffix(header, "\r")
	if subject, err := new(mime.WordDecoder).DecodeHeader(header); err != nil || subject != "Your access to Rédacteur lasts until 18 December 2026" ||
		strings.ContainsAny(header, "é") {
		t.Fatalf("subject %q from %q: %v", subject, header, err)
	}
	for _, want := range []string{
		"You have Rédacteur (r_editor) until 18 December 2026, its last day. These groups end with it:\n\n  g_a\n",
		"  g_j\n  and 2 more\n", "choose Ask to keep it longer:\n\nhttps://accounts.example.test/account/services\n",
		"Don't need it anymore? Ignore this email; it ends by itself."} {
		// The relay reads lines without their CR.
		if !strings.Contains(body, want) {
			t.Fatalf("reminder lacks %q: %s", want, body)
		}
	}
	m.Access = &AccessEnding{Name: "g_x", DisplayName: "g_x", EndsOn: ends}
	m.Link = ""
	_, text := messageText(m, "")
	if !strings.HasPrefix(text, "You have g_x until 18 December 2026, its last day.\r\n\r\nTo keep it longer, ask your administrator.") ||
		strings.Contains(text, "http") {
		t.Fatalf("reminder without My account: %s", text)
	}
	m.Access = &AccessEnding{Name: "r_editor", DisplayName: "Editor", EndsOn: ends, KeepInMyAccount: true, KeepAsked: true}
	m.Link = "https://accounts.example.test/account/services"
	if _, text = messageText(m, ""); !strings.Contains(text, "\r\nYour request to keep it longer is waiting for approval.\r\n") || strings.Contains(text, "http") {
		t.Fatalf("reminder while a request waits: %s", text)
	}
}

func TestRequestNoticesSayWhatToDecideAndWhatWasDecided(t *testing.T) {
	ends := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	request := func(n RequestNotice) RequestNotice {
		n.ID, n.Subject, n.SubjectUsername, n.Target, n.Kind = "00000000-0000-7000-8000-000000000004", "Erin Ek", "erin", "Wiki editor", "role"
		return n
	}
	text := func(purpose, link string, n RequestNotice) (string, string) {
		return messageText(Message{Purpose: purpose, Link: link, Request: &n}, "")
	}
	approvals := "https://accounts.example.test/account/approvals/00000000-0000-7000-8000-000000000004"
	subject, body := text(NoticeRequestWaiting, approvals, request(RequestNotice{Requester: "Dave Dahl", Service: "Wiki", Duration: "3m", Reason: "For the docs.\nAnd the wiki."}))
	if subject != "Erin Ek asks for Wiki editor" || body != "Erin Ek (erin) asks for Wiki editor, in Wiki.\r\nDave Dahl asked for them.\r\n\r\n"+
		"How long: 3 months, counted from approval.\r\nReason: For the docs.\r\n  And the wiki.\r\n\r\n"+
		"Sign in to My account to decide. Nothing is approved from this email.\r\n\r\n"+approvals+"\r\n\r\nYou get this because you decide requests for Wiki editor.\r\n" {
		t.Fatalf("waiting: %q\n%s", subject, body)
	}
	subject, body = text(NoticeRequestWaiting, approvals, request(RequestNotice{Keep: true, Duration: "none"}))
	if subject != "Erin Ek asks to keep Wiki editor longer" || !strings.HasPrefix(body, "Erin Ek (erin) asks to keep Wiki editor longer.\r\n\r\nHow long: with no end.\r\nNo reason given.\r\n") {
		t.Fatalf("keep: %q\n%s", subject, body)
	}

	mine := "https://accounts.example.test/account/requests/00000000-0000-7000-8000-000000000004"
	subject, body = text(NoticeRequestDecided, mine, request(RequestNotice{Status: "approved", DecidedBy: "Carol Cole", Duration: "6m", EndsOn: &ends, Shortened: true}))
	if subject != "You have Wiki editor" || body != "Carol Cole approved Wiki editor for you, until 18 December 2026.\r\nYou asked for 6 months.\r\n"+
		"It can take a few minutes to reach every service.\r\n\r\nThe request in My account:\r\n\r\n"+mine+"\r\n" {
		t.Fatalf("approved: %q\n%s", subject, body)
	}
	subject, body = text(NoticeRequestDecided, mine, request(RequestNotice{Status: "approved", DecidedBy: "Carol Cole", Requester: "Dave Dahl", Keep: true, Duration: "none"}))
	if subject != "Erin Ek keeps Wiki editor longer" || !strings.HasPrefix(body, "Carol Cole approved keeping Wiki editor for Erin Ek, with no end.\r\nIt can take") {
		t.Fatalf("kept for someone: %q\n%s", subject, body)
	}
	subject, body = text(NoticeRequestDecided, mine, request(RequestNotice{Status: "rejected", DecidedBy: "Carol Cole", Requester: "Dave Dahl", Answer: "Ask for viewer.\nIt is enough."}))
	if subject != "Your request for Wiki editor was rejected" ||
		body != "Carol Cole rejected your request for Wiki editor for Erin Ek:\r\n\r\n  Ask for viewer.\r\n  It is enough.\r\n\r\nThe request in My account:\r\n\r\n"+mine+"\r\n" {
		t.Fatalf("rejected: %q\n%s", subject, body)
	}
}
