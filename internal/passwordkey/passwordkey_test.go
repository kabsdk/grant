package passwordkey

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func newKey(t *testing.T) *Key {
	t.Helper()
	raw := make([]byte, Size)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	key, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSealAndOpen(t *testing.T) {
	key := newKey(t)
	associated := []byte("row|user")
	nonce, ciphertext, err := key.Seal([]byte("secret"), associated)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, []byte("secret")) {
		t.Fatal("ciphertext contains the plaintext")
	}
	plaintext, err := key.Open(nonce, ciphertext, associated)
	if err != nil || string(plaintext) != "secret" {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	again, againCiphertext, err := key.Seal([]byte("secret"), associated)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nonce, again) || bytes.Equal(ciphertext, againCiphertext) {
		t.Fatal("two encryptions of the same password are identical")
	}
}

func TestOpenRefusesAnythingChanged(t *testing.T) {
	key := newKey(t)
	nonce, ciphertext, err := key.Seal([]byte("secret"), []byte("row-1|user-1"))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(value []byte) []byte {
		out := append([]byte(nil), value...)
		out[0] ^= 1
		return out
	}
	cases := map[string]func() ([]byte, error){
		"another key":             func() ([]byte, error) { return newKey(t).Open(nonce, ciphertext, []byte("row-1|user-1")) },
		"changed ciphertext":      func() ([]byte, error) { return key.Open(nonce, flip(ciphertext), []byte("row-1|user-1")) },
		"changed nonce":           func() ([]byte, error) { return key.Open(flip(nonce), ciphertext, []byte("row-1|user-1")) },
		"short nonce":             func() ([]byte, error) { return key.Open(nonce[:4], ciphertext, []byte("row-1|user-1")) },
		"another user":            func() ([]byte, error) { return key.Open(nonce, ciphertext, []byte("row-1|user-2")) },
		"another row of the user": func() ([]byte, error) { return key.Open(nonce, ciphertext, []byte("row-2|user-1")) },
	}
	for name, open := range cases {
		plaintext, err := open()
		if !errors.Is(err, ErrDamaged) || plaintext != nil {
			t.Errorf("%s: Open = %q, %v", name, plaintext, err)
		}
	}
}

func TestParse(t *testing.T) {
	raw := bytes.Repeat([]byte{7}, Size)
	want, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"standard": base64.StdEncoding.EncodeToString(raw) + "\n",
		"url":      base64.RawURLEncoding.EncodeToString(raw),
	} {
		key, err := Parse(text)
		if err != nil || key.ID() != want.ID() {
			t.Fatalf("%s: Parse = %v, %v", name, key, err)
		}
	}
	if len(want.ID()) != 16 || strings.Contains(want.ID(), base64.StdEncoding.EncodeToString(raw)[:8]) {
		t.Fatalf("ID = %q", want.ID())
	}
	for name, text := range map[string]string{
		"short":      base64.StdEncoding.EncodeToString(raw[:16]),
		"not base64": "this is not a key!",
	} {
		if _, err := Parse(text); err == nil || strings.Contains(err.Error(), text) {
			t.Errorf("%s: Parse accepted it, or echoed it: %v", name, err)
		}
	}
}
