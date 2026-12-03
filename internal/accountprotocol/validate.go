package accountprotocol

import (
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

const maxRevision = 1<<53 - 1

// Valid reports whether a selfservice request has the expected shape: known
// credential formats, bounded text and a well-formed browser context. Commands
// still apply their own business rules afterwards.
func Valid(request any) bool {
	switch r := request.(type) {
	case PreauthRequest:
		return validOrigin(r.Origin) && validClientIP(r.ClientIP)
	case BrowserContext:
		return validBrowser(r)
	case EmptyMutation:
		return validBrowser(r.BrowserContext)
	case ProfileUpdate:
		n := utf8.RuneCountInString(r.DisplayName)
		return utf8.ValidString(r.DisplayName) && utf8.ValidString(r.Surname) && n >= 1 && n <= 256 &&
			utf8.RuneCountInString(r.Surname) <= 256 && r.ExpectedRevision.valid() && validBrowser(r.BrowserContext)
	case LDAPSignIn:
		return r.Username.valid() && r.Password.valid() && (r.KnownBrowser == "" || ValidSecret(string(r.KnownBrowser))) && validBrowser(r.BrowserContext)
	case EmailChangeRequest:
		return r.ProposedEmail.valid() && r.CurrentPassword.valid() && validBrowser(r.BrowserContext)
	case EmailProof:
		return ValidSecret(string(r.Token)) && validBrowser(r.BrowserContext)
	case RecoveryRequest:
		return r.Username.valid() && validBrowser(r.BrowserContext)
	case LimitedProof:
		return ValidSecret(string(r.Token)) && validBrowser(r.BrowserContext)
	case ServiceRoleRequest:
		return ValidID(string(r.ServiceID)) && ValidID(string(r.RoleID)) && validBrowser(r.BrowserContext)
	case PasswordChange:
		return r.CurrentPassword.valid() && r.NewPassword.valid() && r.Confirmation.valid() &&
			r.ExpectedPolicyRevision.valid() && validBrowser(r.BrowserContext)
	case PasswordCompletion:
		return r.NewPassword.valid() && r.Confirmation.valid() && r.ExpectedPolicyRevision.valid() && validBrowser(r.BrowserContext)
	}
	return false
}

func validBrowser(b BrowserContext) bool {
	return validOrigin(b.Origin) && ValidSecret(string(b.CSRFToken)) && validClientIP(b.ClientIP)
}

// validOrigin checks shape only; commands compare it with the configured origin.
func validOrigin(origin string) bool {
	_, err := OriginURL(origin)
	return err == nil
}

func validClientIP(ip *ClientIP) bool {
	if ip == nil {
		return true
	}
	addr, err := netip.ParseAddr(string(*ip))
	return err == nil && addr.Zone() == "" && len(*ip) <= 45
}

func (u Username) valid() bool { return usernamePattern.MatchString(string(u)) }

// valid keeps password bytes exactly as submitted: no trimming or
// normalization, only bounds and the characters LDAP cannot carry.
func (p Password) valid() bool {
	s := string(p)
	n := utf8.RuneCountInString(s)
	return utf8.ValidString(s) && n >= 1 && n <= 1024 && len(s) <= 4096 && !strings.ContainsAny(s, "\x00\r\n")
}

func (r Revision) valid() bool { return r >= 1 && r <= maxRevision }

func (e Email) valid() bool {
	s := string(e)
	n := utf8.RuneCountInString(s)
	if n < 3 || n > 254 || strings.ContainsAny(s, "\x00\r\n<>\" ") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}
