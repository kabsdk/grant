// Package accountprotocol holds the selfservice request and result types and
// their input rules. It has no database, directory or management dependency.
package accountprotocol

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"regexp"
)

const (
	MaxHeaders = 8 << 10
	MaxRequest = 32 << 10
)

// Family is a selfservice credential kind. A credential of one family never
// authorizes a command meant for another.
type Family string

const (
	PreauthenticationFamily Family = "preauthentication"
	AccountFamily           Family = "account"
	ResetFamily             Family = "reset"
	EnrollmentFamily        Family = "enrollment"
	// OIDCCorrelationFamily ties a provider's callback to the browser that
	// started single sign-on.
	OIDCCorrelationFamily Family = "oidc_correlation"
	// KnownBrowserFamily is the long-lived cookie naming a browser a person
	// has signed in with (accounts.knownBrowser); it carries no session.
	KnownBrowserFamily Family = "known_browser"
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidID(s string) bool { return idPattern.MatchString(s) }

// ValidSecret accepts only the canonical unpadded base64url form of 32 bytes.
func ValidSecret(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}

// CorrelationID returns a random version-4 UUID.
func CorrelationID() ID {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("account correlation entropy unavailable")
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	s := hex.EncodeToString(b[:])
	return ID(s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:])
}

func HeadersWithinBound(r *http.Request) bool {
	n := len(r.Host) + len(r.Method) + len(r.RequestURI) + 32
	for k, values := range r.Header {
		for _, v := range values {
			n += len(k) + len(v) + 4
		}
	}
	return n <= MaxHeaders
}
