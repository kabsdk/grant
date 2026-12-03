package ldapreconcile

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	ldap "github.com/go-ldap/ldap/v3"
	"net"
	"net/url"
	"strings"
	"time"
)

// Dial opens an LDAP connection bounded by ctx and OperationTimeout. It
// covers the TCP connect, the LDAPS handshake and StartTLS.
func Dial(ctx context.Context, config Config) (*ldap.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var tlsConfig *tls.Config
	if config.StartTLS || strings.HasPrefix(config.URL, "ldaps://") {
		var err error
		tlsConfig, err = config.TLSConfig()
		if err != nil {
			return nil, err
		}
	}
	timeout := config.OperationTimeout
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
		timeout = time.Until(deadline)
	}
	if timeout <= 0 {
		return nil, context.DeadlineExceeded
	}
	endpoint, err := url.Parse(config.URL)
	if err != nil || endpoint.Hostname() == "" || endpoint.Scheme != "ldap" && endpoint.Scheme != "ldaps" {
		return nil, errors.New("invalid LDAP endpoint")
	}
	port := endpoint.Port()
	if port == "" {
		port = "389"
		if endpoint.Scheme == "ldaps" {
			port = "636"
		}
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(endpoint.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	// go-ldap's StartTLS performs a synchronous TLS handshake. A deadline
	// on the underlying connection bounds that handshake as well as the
	// initial LDAP upgrade exchange; cancellation closes the raw connection.
	deadline, _ := dialCtx.Deadline()
	if err = raw.SetDeadline(deadline); err != nil {
		raw.Close()
		return nil, err
	}
	stopDial := context.AfterFunc(dialCtx, func() { raw.Close() })
	defer stopDial()
	var wire net.Conn = raw
	if endpoint.Scheme == "ldaps" {
		encrypted := tls.Client(raw, tlsConfig)
		if err = encrypted.HandshakeContext(dialCtx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("TLS handshake: %w", err)
		}
		wire = encrypted
	}
	conn := ldap.NewConn(wire, endpoint.Scheme == "ldaps")
	conn.Start()
	conn.SetTimeout(timeout)
	if config.StartTLS {
		if err := conn.StartTLS(tlsConfig); err != nil {
			conn.Close()
			return nil, fmt.Errorf("start TLS: %w", err)
		}
	}
	if err = dialCtx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	if err = raw.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
