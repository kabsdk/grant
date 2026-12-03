package accountmail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

func smtpFixture(t *testing.T, mode, outcome string) (*SMTP, <-chan string) {
	t.Helper()
	https := httptest.NewTLSServer(nil)
	t.Cleanup(https.Close)
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	bodies := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if mode == "implicit" {
			conn = tls.Server(conn, https.TLS)
		}
		reader := textproto.NewConn(conn)
		reader.PrintfLine("220 fixture ready")
		for {
			line, err := reader.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				if mode == "no_tls" || mode == "none" {
					reader.PrintfLine("250 fixture")
				} else {
					reader.PrintfLine("250-fixture")
					reader.PrintfLine("250-STARTTLS")
					reader.PrintfLine("250 AUTH PLAIN")
				}
			case line == "STARTTLS":
				reader.PrintfLine("220 begin TLS")
				conn = tls.Server(conn, https.TLS)
				reader = textproto.NewConn(conn)
			case strings.HasPrefix(line, "AUTH PLAIN "):
				if _, ok := conn.(*tls.Conn); !ok {
					return
				}
				reader.PrintfLine("235 authenticated")
			case strings.HasPrefix(line, "MAIL FROM:"):
				reader.PrintfLine("250 sender ok")
			case strings.HasPrefix(line, "RCPT TO:"):
				if outcome == "reject" {
					reader.PrintfLine("550 unsafe diagnostic fixture-secret-proof")
					return
				}
				reader.PrintfLine("250 recipient ok")
			case line == "DATA":
				reader.PrintfLine("354 begin data")
				body, err := reader.ReadDotBytes()
				if err != nil {
					return
				}
				bodies <- string(body)
				if outcome == "drop" {
					return
				}
				reader.PrintfLine("250 accepted")
			case line == "QUIT":
				reader.PrintfLine("221 bye")
				return
			default:
				return
			}
		}
	}()
	t.Cleanup(func() { listener.Close(); <-done })
	s := &SMTP{Address: listener.Addr().String(), Host: "example.com", TLSMode: map[bool]string{true: "implicit", false: "starttls"}[mode == "implicit"], From: "grant@example.test", Username: "fixture-user", Password: "fixture-password", TLSConfig: &tls.Config{RootCAs: roots}}
	if mode == "none" {
		s.TLSMode, s.Username, s.Password = "none", "", ""
	}
	return s, bodies
}

func TestSMTPTransportsTemplatesAndSanitizedFailures(t *testing.T) {
	for _, mode := range []string{"none", "implicit", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			s, bodies := smtpFixture(t, mode, "normal")
			m := Message{ID: "00000000-0000-7000-8000-000000000001", Recipient: "person@example.test", Link: "https://accounts.example.test/email/confirm#token=" + strings.Repeat("A", 43), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
			if err := s.Send(context.Background(), m); err != nil {
				t.Fatal(err)
			}
			body := <-bodies
			if !strings.Contains(body, m.Link) || !strings.Contains(body, "Subject: Verify your Grant email address") || !strings.Contains(body, "Message-ID: <"+m.ID+"@grant.account>") {
				t.Fatal("wrong template or duplicate-delivery identity")
			}
		})
	}
	for _, outcome := range []string{"reject", "drop", "no_tls", "untrusted"} {
		t.Run(outcome, func(t *testing.T) {
			mode := "implicit"
			if outcome == "no_tls" {
				mode = "no_tls"
			}
			s, _ := smtpFixture(t, mode, outcome)
			if outcome == "untrusted" {
				s.TLSConfig = nil
			}
			err := s.Send(context.Background(), Message{ID: "fixture", Recipient: "person@example.test"})
			var safe *DeliveryError
			if !errors.As(err, &safe) || safe.Permanent != (outcome == "reject") || strings.Contains(err.Error(), "fixture-secret-proof") {
				t.Fatal("unsafe SMTP failure or TLS fallback")
			}
		})
	}
}

func TestSMTPDeadlineClosesBlockedConnection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(time.Second))
		var b [1]byte
		c.Read(b[:])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	s := SMTP{Address: l.Addr().String(), Host: "127.0.0.1", TLSMode: "starttls", From: "grant@example.test"}
	start := time.Now()
	err = s.Send(ctx, Message{Recipient: "person@example.test"})
	if err == nil || time.Since(start) > time.Second {
		t.Fatal("SMTP ignored operation deadline")
	}
	<-done
}

func TestMailShowsTheServersTimeZone(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Copenhagen")
	if err != nil {
		t.Fatal(err)
	}
	defer func(previous *time.Location) { mailZone = previous }(mailZone)
	mailZone = zone
	for at, want := range map[string]string{
		"2026-10-14T22:39:00Z": "15 October 2026 at 00:39 CEST",
		"2026-12-01T12:05:00Z": "1 December 2026 at 13:05 CET",
	} {
		expires, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		for _, purpose := range []string{"recovery", "enrollment", "new_mailbox", "email_change_notice", "current_verification"} {
			if _, body := messageText(Message{Purpose: purpose, ExpiresAt: expires}); !strings.Contains(body, "expires on "+want) || strings.Contains(body, "T22:39") {
				t.Fatalf("%s mail shows %q", purpose, body)
			}
		}
	}
}

// Go won't send a login over plain SMTP, so such a setting could only ever fail
// message by message. It stops Grant instead, except for a relay on localhost.
func TestRelayLoginNeedsTLS(t *testing.T) {
	const from = "grant@example.test"
	if _, err := NewSMTP("smtp.example.org:25", "none", from, "grant", "secret"); err == nil || !strings.Contains(err.Error(), "tls: implicit or starttls") {
		t.Fatal("plain SMTP with a login:", err)
	}
	for _, accepted := range []struct{ address, tlsMode, username, password string }{
		{"smtp.example.org:465", "implicit", "grant", "secret"},
		{"smtp.example.org:587", "starttls", "grant", "secret"},
		{"smtp.example.org:25", "none", "", ""},
		{"localhost:25", "none", "grant", "secret"},
		{"127.0.0.1:25", "none", "grant", "secret"},
		{"[::1]:25", "none", "grant", "secret"},
	} {
		if _, err := NewSMTP(accepted.address, accepted.tlsMode, from, accepted.username, accepted.password); err != nil {
			t.Errorf("%+v: %v", accepted, err)
		}
	}
}

// The notice after a password change goes through the local capture fixture
// only. It names what happened and what to do if it wasn't the person, and
// holds no link, token or password.
func TestPasswordChangedNotice(t *testing.T) {
	s, bodies := smtpFixture(t, "starttls", "normal")
	m := Message{ID: "00000000-0000-7000-8000-000000000002", Recipient: "person@example.test", Purpose: "password_changed", Username: "person", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour)}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	// The fixture reads the message as text lines, so line ends arrive as \n.
	for _, want := range []string{"To: person@example.test\n", "Subject: Your Grant password was changed\n", "Message-ID: <" + m.ID + "@grant.account>",
		"Your Grant password was changed in My account", "signed out of Grant in every browser", "API tokens didn't change",
		"If you didn't do this", "Forgot password?", "contact your Grant administrator"} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q:\n%s", want, body)
		}
	}
	for _, unwanted := range []string{"http://", "https://", "#token=", "expires on", "Do not open the link"} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("notice contains %q:\n%s", unwanted, body)
		}
	}
	if !completionNotice("password_changed") || completionNotice("email_change_notice") || completionNotice("recovery") {
		t.Fatal("password_changed must be a notice without a link, and only notices are")
	}
}

// The notice Forgot password sends a blocked person explains why and has
// no link. It goes only to the local capture fixture.
func TestResetBlockedNoticeExplainsAndHasNoLink(t *testing.T) {
	s, bodies := smtpFixture(t, "none", "normal")
	m := Message{ID: "00000000-0000-7000-8000-000000000002", Recipient: "person@example.test", Purpose: NoticeResetBlocked, Username: "person",
		BlockedBy: []string{"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)"}, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	for _, want := range []string{"Subject: Your Grant password was not reset", "Self-service password reset is turned off for your account, because you are a member of:",
		"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)", "ask a Grant administrator for a reset link"} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "http") || strings.Contains(body, "token") {
		t.Fatalf("the notice has a link: %s", body)
	}
}

// The notice about a handed reset link says who made it and when, and has
// no link. It goes only to the local capture fixture.
func TestResetLinkNoticeNamesTheAdministratorAndHasNoLink(t *testing.T) {
	zone := mailZone
	mailZone = time.UTC
	t.Cleanup(func() { mailZone = zone })
	s, bodies := smtpFixture(t, "none", "normal")
	made := time.Date(2026, 11, 26, 14, 5, 0, 0, time.UTC)
	m := Message{ID: "00000000-0000-7000-8000-000000000003", Recipient: "person@example.test", Purpose: NoticeResetLink, Username: "person",
		MadeBy: "Admin Person, admin_person", CreatedAt: made, ExpiresAt: made.Add(24 * time.Hour)}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	body := <-bodies
	for _, want := range []string{"Subject: A password reset link was made for your Grant account",
		"An administrator (Admin Person, admin_person) made a password reset link for your Grant account (username person) on 26 November 2026 at 14:05 UTC.",
		"If you didn't ask for it, tell your Grant administrator."} {
		if !strings.Contains(body, want) {
			t.Fatalf("notice lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "http") || strings.Contains(body, "token") {
		t.Fatalf("the notice has a link: %s", body)
	}
}
