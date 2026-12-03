package accountprotocol

import (
	"errors"
	"net/url"
	"strings"
)

// OriginURL checks a configured public URL: http:// or https:// and a host,
// with no path, query or credentials.
func OriginURL(origin string) (*url.URL, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" ||
		u.Fragment != "" || u.Opaque != "" || u.ForceQuery || len(origin) > 256 || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid account origin")
	}
	return u, nil
}
