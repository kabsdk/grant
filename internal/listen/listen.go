// Package listen reads where one of Grant's two sites listens, and serves TLS
// itself when the site has a certificate.
package listen

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
)

// Settings are one site's listener: management or selfservice_ui.
type Settings struct {
	Address  string // IP:port
	CertFile string // empty for plain HTTP
	KeyFile  string
	site     string
}

// TLS reports whether Grant terminates TLS for this site itself.
func (s Settings) TLS() bool { return s.CertFile != "" }

// Loopback reports whether only this machine can connect.
func (s Settings) Loopback() bool {
	host, _, err := net.SplitHostPort(s.Address)
	ip, perr := netip.ParseAddr(host)
	return err == nil && perr == nil && ip.IsLoopback()
}

// URL is how the site is reached on its own address, for log lines.
func (s Settings) URL() string {
	if s.TLS() {
		return "https://" + s.Address
	}
	return "http://" + s.Address
}

// New checks one site's listener settings: site.listen.address,
// site.listen.port and site.tls. Errors name the setting, never its value.
func New(site, address string, port int, certFile, keyFile string) (Settings, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return Settings{}, fmt.Errorf("%s.listen.address must be an IP address, such as 127.0.0.1 or 0.0.0.0", site)
	}
	if port < 1 || port > 65535 {
		return Settings{}, fmt.Errorf("%s.listen.port must be a port number from 1 to 65535", site)
	}
	if (certFile == "") != (keyFile == "") {
		return Settings{}, fmt.Errorf("%s.tls needs both cert_file and key_file", site)
	}
	return Settings{Address: net.JoinHostPort(ip.String(), strconv.Itoa(port)), CertFile: certFile, KeyFile: keyFile, site: site}, nil
}

// Configure prepares server for this site. With a certificate it loads it now,
// so a bad pair stops Grant at startup, and tells browsers to keep using HTTPS.
func (s Settings) Configure(server *http.Server) error {
	if !s.TLS() {
		return nil
	}
	c := &certificate{certFile: s.CertFile, keyFile: s.KeyFile}
	stamps, err := c.stamps()
	if err == nil {
		err = c.load(stamps)
	}
	if err != nil {
		return fmt.Errorf("%s.tls: %w", s.site, err)
	}
	server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: c.get}
	next := server.Handler
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
	return nil
}

// Serve serves on l, over TLS when the site has a certificate.
func (s Settings) Serve(server *http.Server, l net.Listener) error {
	if s.TLS() {
		return server.ServeTLS(l, "", "")
	}
	return server.Serve(l)
}

// certificate is loaded again whenever either file changes, so a renewed
// certificate is used without a restart. A pair that does not load, such as a
// new certificate whose key has not been written yet, keeps the previous one.
type certificate struct {
	certFile, keyFile string
	mu                sync.Mutex
	current           *tls.Certificate
	loaded, failed    [2]stamp
}

type stamp struct{ modified, size int64 }

func (c *certificate) stamps() ([2]stamp, error) {
	var s [2]stamp
	for i, name := range []string{c.certFile, c.keyFile} {
		info, err := os.Stat(name)
		if err != nil {
			return s, err
		}
		s[i] = stamp{info.ModTime().UnixNano(), info.Size()}
	}
	return s, nil
}

func (c *certificate) load(s [2]stamp) error {
	pair, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		return err
	}
	c.current, c.loaded = &pair, s
	return nil
}

func (c *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s, err := c.stamps(); err == nil && s != c.loaded && s != c.failed {
		if err := c.load(s); err != nil {
			c.failed = s
			log.Printf("the changed TLS certificate %s did not load, so the previous one is still served: %v", c.certFile, err)
		}
	}
	return c.current, nil
}
