package listen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	s, err := New("management_ui", "127.0.0.1", 8080, "", "")
	if err != nil || s.Address != "127.0.0.1:8080" || s.TLS() || !s.Loopback() || s.URL() != "http://127.0.0.1:8080" {
		t.Fatal("plain", s, err)
	}
	s, err = New("selfservice_ui", "::", 8443, "/c", "/k")
	if err != nil || s.Address != "[::]:8443" || !s.TLS() || s.Loopback() || s.URL() != "https://[::]:8443" {
		t.Fatal("TLS", s, err)
	}
	for _, tc := range []struct {
		address           string
		port              int
		cert, key, naming string
	}{
		{"localhost", 8080, "", "", "management_ui.listen.address"},
		{"secret-host", 8080, "", "", "management_ui.listen.address"},
		{"127.0.0.1", 0, "", "", "management_ui.listen.port"},
		{"127.0.0.1", 65536, "", "", "management_ui.listen.port"},
		{"127.0.0.1", 8080, "/c", "", "management_ui.tls"},
		{"127.0.0.1", 8080, "", "/k", "management_ui.tls"},
	} {
		_, err := New("management_ui", tc.address, tc.port, tc.cert, tc.key)
		if err == nil || !strings.Contains(err.Error(), tc.naming) || strings.Contains(err.Error(), "secret-host") {
			t.Fatalf("%+v: %v", tc, err)
		}
	}
}

func TestTLSPicksUpARenewedCertificate(t *testing.T) {
	dir := t.TempDir()
	s := Settings{Address: "127.0.0.1:0", CertFile: filepath.Join(dir, "cert.pem"), KeyFile: filepath.Join(dir, "key.pem"), site: "management_ui"}
	when := time.Now()
	write := func(name, content string) {
		when = when.Add(time.Second)
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(name, when, when); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Configure(&http.Server{}); err == nil || !strings.Contains(err.Error(), "management_ui.tls") {
		t.Fatal("missing files accepted, or the error does not name the setting:", err)
	}
	first, firstKey := certificatePEM(t, 1)
	write(s.CertFile, first)
	write(s.KeyFile, firstKey)

	server := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	if err := s.Configure(server); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", s.Address)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(server, l) }()
	t.Cleanup(func() { server.Close() })

	served := func() int64 {
		t.Helper()
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		response, err := client.Get("https://" + l.Addr().String() + "/")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.Header.Get("Strict-Transport-Security") == "" {
			t.Fatal("no HSTS over TLS")
		}
		return response.TLS.PeerCertificates[0].SerialNumber.Int64()
	}
	if served() != 1 {
		t.Fatal("first certificate not served")
	}
	second, secondKey := certificatePEM(t, 2)
	write(s.CertFile, second)
	if served() != 1 {
		t.Fatal("half-written renewal replaced the working certificate")
	}
	write(s.KeyFile, secondKey)
	if served() != 2 {
		t.Fatal("renewed certificate not picked up")
	}
}

func certificatePEM(t *testing.T, serial int64) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "grant.example.test"},
		DNSNames: []string{"grant.example.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}
