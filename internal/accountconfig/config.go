// Package accountconfig holds the selfservice settings. It holds no secrets.
package accountconfig

import (
	"errors"
	"fmt"
	"net/netip"

	p "grant/internal/accountprotocol"
	"grant/internal/listen"
)

var ErrConfiguration = errors.New("invalid selfservice configuration")

// invalid names the setting at fault without echoing its value.
func invalid(name, rule string) error {
	return fmt.Errorf("%w: %s %s", ErrConfiguration, name, rule)
}

// Config is the running selfservice site.
type Config struct {
	// SignInMethod is ldap or oidc; ProviderName names the OIDC provider on
	// the sign-in page.
	SignInMethod, ProviderName string
	// Organization is selfservice_ui.mail.organization: the header reads
	// "Example · My account", or "My account" without it.
	Organization string
	// Origin is selfservice_ui.public_url, the address people use.
	Origin string
	Host   string
	// PlainHTTP means public_url is http://: cookies then lack Secure and the
	// __Host- prefix, which browsers allow only over HTTPS.
	PlainHTTP bool
	Listen    listen.Settings
	// TrustedProxies is empty when visitors connect to Grant directly.
	TrustedProxies      []netip.Prefix
	Concurrency         int
	MaxConnections      int
	DatabaseConnections int32
}

// Settings are the selfservice_ui values that shape the public site. Zero
// numbers take their defaults.
type Settings struct {
	PublicURL           string
	Listen              listen.Settings
	TrustedProxies      []string
	Concurrency         int
	MaxConnections      int
	DatabaseConnections int
}

// New checks s and returns the site.
func New(s Settings) (Config, error) {
	c := Config{SignInMethod: "ldap", Origin: s.PublicURL, Listen: s.Listen}
	u, err := p.OriginURL(s.PublicURL)
	if err != nil {
		return c, invalid("selfservice_ui.public_url", "must be an http:// or https:// URL without a path")
	}
	c.Host = u.Host
	c.PlainHTTP = u.Scheme == "http"
	if c.Listen.TLS() && c.PlainHTTP {
		return c, invalid("selfservice_ui.public_url", "must be https:// when Grant serves TLS itself")
	}
	// Without a trusted proxy, visitors connect directly: over Grant's own
	// TLS, or plain HTTP.
	for _, value := range s.TrustedProxies {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return c, invalid("selfservice_ui.trusted_proxies", "must list the reverse proxy's addresses as CIDR prefixes, such as 10.0.0.5/32")
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix)
	}
	if len(c.TrustedProxies) == 0 && !c.Listen.TLS() && !c.PlainHTTP {
		return c, invalid("selfservice_ui.trusted_proxies", "is required unless Grant serves TLS itself (selfservice_ui.tls)")
	}
	number := func(name string, value, def, min, max int) (int, error) {
		if value == 0 {
			return def, nil
		}
		if value < min || value > max {
			return 0, invalid(name, fmt.Sprintf("must be a whole number from %d to %d", min, max))
		}
		return value, nil
	}
	if c.Concurrency, err = number("selfservice_ui.concurrency", s.Concurrency, 4, 1, 32); err != nil {
		return c, err
	}
	if c.MaxConnections, err = number("selfservice_ui.max_connections", s.MaxConnections, 16, 1, 256); err != nil {
		return c, err
	}
	if c.MaxConnections < c.Concurrency {
		return c, invalid("selfservice_ui.max_connections", "must not be below selfservice_ui.concurrency")
	}
	n, err := number("database.selfservice_connections", s.DatabaseConnections, 2, 1, 8)
	if err != nil {
		return c, err
	}
	c.DatabaseConnections = int32(n)
	return c, nil
}
