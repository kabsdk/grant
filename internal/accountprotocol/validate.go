package accountprotocol

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"

	"grant/internal/profile"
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
		return ValidID(string(r.ServiceID)) && ValidID(string(r.RoleID)) && durationCodes[r.Duration] &&
			utf8.ValidString(r.Reason) && utf8.RuneCountInString(r.Reason) <= MaxReason && validBrowser(r.BrowserContext)
	case PasswordChange:
		return r.CurrentPassword.valid() && r.NewPassword.valid() && r.Confirmation.valid() &&
			r.ExpectedPolicyRevision.valid() && validBrowser(r.BrowserContext)
	case PasswordCompletion:
		return r.NewPassword.valid() && r.Confirmation.valid() && r.ExpectedPolicyRevision.valid() && validBrowser(r.BrowserContext)
	case RequestQuery:
		return requestViews[r.View] && utf8.ValidString(r.Query) && utf8.RuneCountInString(r.Query) <= MaxQuery &&
			r.Offset >= 0 && r.Offset <= MaxOffset
	case RequestDecision:
		reason := utf8.ValidString(r.Reason) && utf8.RuneCountInString(r.Reason) <= MaxReason
		switch r.Decision {
		case "approve":
			return (r.Duration == "" || durationCodes[r.Duration]) && r.Reason == "" && (r.Password == "" || r.Password.valid()) && validBrowser(r.BrowserContext)
		case "reject":
			return r.Duration == "" && r.Password == "" && reason && strings.TrimSpace(r.Reason) != "" && validBrowser(r.BrowserContext)
		}
	}
	return false
}

// MaxQuery is the longest search of a requests list, in characters, and
// MaxOffset how far a list may be paged.
const MaxQuery, MaxOffset = 100, 100000

var requestViews = map[string]bool{"pending": true, "decided": true, "waiting": true, "byme": true}

// MaxReason is the longest reason a request may give, in characters.
const MaxReason = 500

var durationCodes = map[string]bool{"1w": true, "1m": true, "3m": true, "6m": true, "1y": true, "none": true}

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

func (e Email) valid() bool { return profile.Email(string(e)) }
