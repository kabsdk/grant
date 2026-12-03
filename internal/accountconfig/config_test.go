package accountconfig

import (
	"errors"
	"strings"
	"testing"

	"grant/internal/listen"
)

func settings() Settings {
	return Settings{PublicURL: "https://accounts.example.test", TrustedProxies: []string{"127.0.0.1/32"},
		Listen: listen.Settings{Address: "127.0.0.1:8081"}}
}

func TestDefaults(t *testing.T) {
	c, err := New(settings())
	if err != nil {
		t.Fatal(err)
	}
	if c.Concurrency != 4 || c.MaxConnections != 16 || c.DatabaseConnections != 2 || c.Host != "accounts.example.test" {
		t.Fatalf("defaults: %+v", c)
	}
}

func TestPlainHTTPFollowsThePublicURL(t *testing.T) {
	for _, origin := range []string{"http://127.0.0.1:8081", "http://localhost:8081", "http://accounts.example.test"} {
		s := settings()
		s.PublicURL = origin
		c, err := New(s)
		if err != nil || !c.PlainHTTP || c.Origin != origin {
			t.Fatal("http:// public URL refused", origin, err)
		}
	}
	for _, origin := range []string{"ftp://accounts.example.test", "http://127.0.0.1:8081/", "http://127.0.0.1:8081#proof"} {
		s := settings()
		s.PublicURL = origin
		if _, err := New(s); err == nil {
			t.Fatal("invalid public URL accepted", origin)
		}
	}
	if c, err := New(settings()); err != nil || c.PlainHTTP {
		t.Fatal("https:// public URL lost secure cookies", err)
	}
}

func TestMistakesNameTheSettingWithoutItsValue(t *testing.T) {
	for _, tc := range []struct {
		change func(*Settings)
		name   string
	}{
		{func(s *Settings) { s.PublicURL = "https://secret-host.example.test/path" }, "selfservice_ui.public_url"},
		{func(s *Settings) { s.PublicURL = "https://user@accounts.example.test" }, "selfservice_ui.public_url"},
		{func(s *Settings) { s.TrustedProxies = []string{"0.0.0.0/0"} }, "selfservice_ui.trusted_proxies"},
		{func(s *Settings) { s.TrustedProxies = []string{"127.0.0.1/24"} }, "selfservice_ui.trusted_proxies"},
		{func(s *Settings) { s.TrustedProxies = nil }, "selfservice_ui.trusted_proxies"},
		{func(s *Settings) { s.Concurrency = 999 }, "selfservice_ui.concurrency"},
		{func(s *Settings) { s.MaxConnections = 2 }, "selfservice_ui.max_connections"},
		{func(s *Settings) { s.DatabaseConnections = 9 }, "database.selfservice_connections"},
	} {
		s := settings()
		tc.change(&s)
		_, err := New(s)
		if !errors.Is(err, ErrConfiguration) || !strings.Contains(err.Error(), tc.name) || strings.Contains(err.Error(), "secret-host") {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func TestTrustedProxiesOnlyWhenNotDirect(t *testing.T) {
	s := settings()
	s.TrustedProxies = nil
	if _, err := New(s); err == nil {
		t.Fatal("HTTPS origin without TLS or a proxy accepted")
	}
	tls, err := listen.New("selfservice_ui", "0.0.0.0", 8443, "/cert.pem", "/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	s.Listen = tls
	if c, err := New(s); err != nil || len(c.TrustedProxies) != 0 {
		t.Fatal("direct TLS refused:", err)
	}
	s.TrustedProxies = []string{"10.0.0.0/8"}
	if c, err := New(s); err != nil || len(c.TrustedProxies) != 1 {
		t.Fatal("re-encrypting proxy refused:", err)
	}
	s = Settings{PublicURL: "http://127.0.0.1:8081", Listen: listen.Settings{Address: "0.0.0.0:8081"}}
	if c, err := New(s); err != nil || len(c.TrustedProxies) != 0 || !c.PlainHTTP {
		t.Fatal("direct plain HTTP refused:", err)
	}
	s.Listen = tls
	if _, err := New(s); err == nil || !strings.Contains(err.Error(), "selfservice_ui.public_url") {
		t.Fatal("http origin served over TLS accepted:", err)
	}
}
