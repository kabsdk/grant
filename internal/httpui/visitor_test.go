package httpui

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

// Behind a trusted proxy the visitor is the address X-Forwarded-For names,
// read from the right past other trusted proxies. Anyone else's
// X-Forwarded-For is ignored, and a trusted proxy that sends none leaves
// its own address.
func TestVisitorIsReadBehindTrustedProxiesOnly(t *testing.T) {
	u := &UI{trustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	for _, c := range []struct{ peer, forwarded, want string }{
		{"10.0.0.5:4000", "203.0.113.9, 10.0.0.7", "203.0.113.9"},
		{"10.0.0.5:4000", "198.51.100.1, 203.0.113.9", "203.0.113.9"},
		{"192.0.2.10:4000", "203.0.113.9", "192.0.2.10"},
		{"10.0.0.5:4000", "", "10.0.0.5"},
		{"10.0.0.5:4000", "not an address", "10.0.0.5"},
		{"[::ffff:192.0.2.10]:4000", "", "192.0.2.10"},
	} {
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = c.peer
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := u.visitor(r); got != c.want {
			t.Errorf("peer %s, X-Forwarded-For %q: visitor %s, want %s", c.peer, c.forwarded, got, c.want)
		}
	}
	direct := &UI{}
	r := httptest.NewRequest("POST", "/login", nil)
	r.RemoteAddr = "10.0.0.5:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := direct.visitor(r); got != "10.0.0.5" {
		t.Errorf("without trusted proxies: visitor %s", got)
	}
}
