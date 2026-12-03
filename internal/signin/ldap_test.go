package signin

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	ldap "github.com/go-ldap/ldap/v3"
	"grant/internal/application"
	"grant/internal/ldapreconcile"
)

func TestLDAPVerificationCancellationClosesStalledConnections(t *testing.T) {
	for _, stage := range []string{"bind", "start_tls", "ldaps"} {
		t.Run(stage, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				if stage == "start_tls" {
					request, err := ber.ReadPacket(conn)
					if err != nil {
						return
					}
					response := ber.NewSequence("LDAP response")
					response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, request.Children[0].Value, "ID"))
					result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedResponse, nil, "StartTLS accepted")
					result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "result"))
					result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched DN"))
					result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
					response.AppendChild(result)
					conn.Write(response.Bytes())
				}
				// Read the client's bind or TLS ClientHello without answering.
				io.Copy(io.Discard, conn)
			}()
			scheme := "ldap"
			if stage == "ldaps" {
				scheme = "ldaps"
			}
			verifier := NewLDAPPasswordVerifier(ldapreconcile.Config{URL: scheme + "://" + listener.Addr().String(), StartTLS: stage == "start_tls", OperationTimeout: 2 * time.Second, UsersBaseDN: "ou=people,dc=test"})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			started := time.Now()
			if err = verifier.VerifyPassword(ctx, "fixture", "fixture password"); err == nil {
				t.Fatal("stalled directory authenticated")
			}
			if time.Since(started) > time.Second {
				t.Fatal("verification exceeded cancellation budget")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("cancellation left directory connection open")
			}
		})
	}
}

// recordingLDAPServer accepts the service bind, answers each search with
// entries, refuses every other bind as wrong credentials, and records the
// binds made on each connection.
type recordingLDAPServer struct {
	serviceDN string
	entries   map[string]string // DN to its uid
	mu        sync.Mutex
	binds     [][]string
}

func (s *recordingLDAPServer) serve(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.binds = append(s.binds, nil)
		index := len(s.binds) - 1
		s.mu.Unlock()
		go func() {
			defer conn.Close()
			for {
				request, err := ber.ReadPacket(conn)
				if err != nil || len(request.Children) < 2 {
					return
				}
				id, operation := request.Children[0].Value, request.Children[1]
				switch operation.Tag {
				case ldap.ApplicationBindRequest:
					dn := operation.Children[1].Data.String()
					s.mu.Lock()
					s.binds[index] = append(s.binds[index], dn)
					s.mu.Unlock()
					code := ldap.LDAPResultInvalidCredentials
					if dn == s.serviceDN {
						code = ldap.LDAPResultSuccess
					}
					conn.Write(ldapResult(id, ldap.ApplicationBindResponse, int(code)))
				case ldap.ApplicationSearchRequest:
					for dn, uid := range s.entries {
						conn.Write(ldapEntry(id, dn, uid))
					}
					conn.Write(ldapResult(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess))
				default: // unbind, or anything this test doesn't expect
					return
				}
			}
		}()
	}
}

func ldapEnvelope(id any, operation *ber.Packet) []byte {
	envelope := ber.NewSequence("LDAP message")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "ID"))
	envelope.AppendChild(operation)
	return envelope.Bytes()
}

func ldapResult(id any, tag ber.Tag, code int) []byte {
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched DN"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	return ldapEnvelope(id, result)
}

func ldapEntry(id any, dn, uid string) []byte {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "entry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "DN"))
	attribute := ber.NewSequence("attribute")
	attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "uid", "type"))
	values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
	values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, uid, "value"))
	attribute.AppendChild(values)
	attributes := ber.NewSequence("attributes")
	attributes.AppendChild(attribute)
	entry.AppendChild(attributes)
	return ldapEnvelope(id, entry)
}

// Whatever the search finds, the person's connection makes exactly one bind:
// as the person for an exact match, and otherwise as the sign-in timing
// entry, so an unknown username costs the directory the same password check.
func TestLDAPVerificationAlwaysBindsOnceAsThePersonOrTheTimingEntry(t *testing.T) {
	const people = "ou=people,dc=test"
	timing := ldapreconcile.SignInTimingDN(people)
	if timing != "uid="+application.SignInTimingUsername+","+people {
		t.Fatalf("SignInTimingDN = %q", timing)
	}
	for _, test := range []struct {
		name, username string
		entries        map[string]string
		bindDN         string
	}{
		{name: "unknown", username: "nobody", bindDN: timing},
		{name: "case differs", username: "Alice", entries: map[string]string{"uid=alice," + people: "alice"}, bindDN: timing},
		{name: "two entries", username: "alice", entries: map[string]string{"uid=alice," + people: "alice", "uid=alice,ou=old," + people: "alice"}, bindDN: timing},
		{name: "the timing entry", username: application.SignInTimingUsername, entries: map[string]string{timing: application.SignInTimingUsername}, bindDN: timing},
		{name: "a person", username: "alice", entries: map[string]string{"uid=alice," + people: "alice"}, bindDN: "uid=alice," + people},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			server := &recordingLDAPServer{serviceDN: "cn=grant,dc=test", entries: test.entries}
			go server.serve(listener)
			verifier := NewLDAPPasswordVerifier(ldapreconcile.Config{URL: "ldap://" + listener.Addr().String(), OperationTimeout: 2 * time.Second,
				BindDN: server.serviceDN, BindPassword: "service password", UsersBaseDN: people,
				UsernameAttribute: "uid", UserFilter: "(objectClass=person)"})
			if err := verifier.VerifyPassword(context.Background(), test.username, "wrong password"); err == nil {
				t.Fatal("a refused bind signed in")
			}
			server.mu.Lock()
			defer server.mu.Unlock()
			want := [][]string{{server.serviceDN}, {test.bindDN}}
			if len(server.binds) != 2 || !slices.Equal(server.binds[0], want[0]) || !slices.Equal(server.binds[1], want[1]) {
				t.Fatalf("binds by connection = %q, want %q", server.binds, want)
			}
		})
	}
}
