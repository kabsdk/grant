package listen

import (
	"errors"
	"net/netip"
	"strings"
)

// Proxies reads a site's trusted_proxies: the reverse proxy's addresses, as
// CIDR prefixes.
func Proxies(name string, values []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix != prefix.Masked() || prefix.Bits() == 0 {
			return nil, errors.New(name + " must list the reverse proxy's addresses as CIDR prefixes, such as 10.0.0.5/32")
		}
		out = append(out, prefix)
	}
	return out, nil
}

// Trusted reports whether address is one of the proxies.
func Trusted(address netip.Addr, proxies []netip.Prefix) bool {
	for _, prefix := range proxies {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// Visitor reads X-Forwarded-For, in one header or several, each a
// comma-separated list as proxies that append write them. Read from the
// right, every trusted address is a proxy that passed the request on, so the
// visitor is the last address outside proxies; when all are trusted, the
// visitor is itself a proxy, such as a probe beside it, and is the first.
// ok is false for an empty chain or one with an entry that isn't an
// address: a chain Grant can't read can't be trusted from that point on.
func Visitor(forwardedFor []string, proxies []netip.Prefix) (netip.Addr, bool) {
	var chain []string
	for _, value := range forwardedFor {
		chain = append(chain, strings.Split(value, ",")...)
	}
	var address netip.Addr
	for i := len(chain) - 1; i >= 0; i-- {
		parsed, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil || parsed.Zone() != "" {
			return netip.Addr{}, false
		}
		address = parsed.Unmap()
		if !Trusted(address, proxies) {
			break
		}
	}
	return address, address.IsValid()
}
