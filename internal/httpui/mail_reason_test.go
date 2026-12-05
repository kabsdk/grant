package httpui

import "testing"

// The Activity email table says why in a few words; the relay's reply opens
// under it.
func TestMailReason(t *testing.T) {
	for detail, want := range map[string]string{
		"the relay could not be reached":                                                             "Can't reach the relay",
		"connecting to the relay: dial tcp 192.0.2.1:587: connect: connection refused":               "Can't reach the relay",
		"the stored message is not valid":                                                            "Grant couldn't make the email",
		"STARTTLS: tls: failed to verify certificate: x509: certificate signed by unknown authority": "TLS with the relay failed",
		"greeting: read tcp 192.0.2.2:41234->192.0.2.1:587: i/o timeout":                             "The connection to the relay failed",
		"signing in to the relay: 535 5.7.8 Username and Password not accepted":                      "The relay refused Grant's sign-in",
		"RCPT TO: 550 5.1.1 <address>: Recipient address rejected: User unknown":                     "The relay refused the address",
		"RCPT TO: 450 4.2.0 <address>: Recipient address rejected: Greylisted":                       "The relay asked to try later",
		"MAIL FROM: 421 4.7.0 Try again later, closing connection":                                   "The relay asked to try later",
		"end of DATA: 554 5.7.1 Message rejected as spam":                                            "The relay refused it",
	} {
		if got := mailReason(detail); got != want {
			t.Errorf("%q: %q, want %q", detail, got, want)
		}
	}
}
