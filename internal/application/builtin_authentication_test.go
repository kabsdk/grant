package application

import (
	"strings"
	"testing"
)

func TestArgon2idPasswordHash(t *testing.T) {
	password := "a sufficiently long test password"
	first, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	second, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if first == second || !strings.HasPrefix(first, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected password encodings: first=%q second=%q", first, second)
	}
	valid, err := verifyPassword(first, password)
	if err != nil || !valid {
		t.Fatalf("correct password: valid=%v err=%v", valid, err)
	}
	valid, err = verifyPassword(first, "an incorrect but sufficiently long password")
	if err != nil || valid {
		t.Fatalf("incorrect password: valid=%v err=%v", valid, err)
	}
	normalized, err := hashPassword("a sufficiently long caf\u00e9 passphrase")
	if err != nil {
		t.Fatal(err)
	}
	valid, err = verifyPassword(normalized, "a sufficiently long cafe\u0301 passphrase")
	if err != nil || !valid {
		t.Fatalf("NFC-equivalent password: valid=%v err=%v", valid, err)
	}
}

func TestBuiltinPasswordPolicy(t *testing.T) {
	for _, password := range []string{"", "x", "sevenCh", "passwordpassword", strings.Repeat("x", MaximumBuiltinPasswordLength+1)} {
		if err := ValidateBuiltinPassword(password); !IsKind(err, KindValidation) {
			t.Fatalf("password %q: got %v", password, err)
		}
	}
	for _, password := range []string{"eightChr", "a valid and memorable passphrase"} {
		if err := ValidateBuiltinPassword(password); err != nil {
			t.Fatalf("password %q: %v", password, err)
		}
	}
	strict, err := NewBuiltinPasswordPolicy(15, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateBuiltinPassword("short", strict); !IsKind(err, KindValidation) {
		t.Fatalf("deployment minimum of 15 accepted a short password: %v", err)
	}

	permissive, err := NewBuiltinPasswordPolicy(1, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"x", "passwordpassword"} {
		if err := validateBuiltinPassword(password, permissive); err != nil {
			t.Fatalf("deployment-permitted password %q: %v", password, err)
		}
	}
	for _, minimum := range []int{0, MaximumBuiltinPasswordLength + 1} {
		if _, err := NewBuiltinPasswordPolicy(minimum, false); err == nil {
			t.Fatalf("minimum length %d unexpectedly accepted", minimum)
		}
	}
}

func TestGeneratedSessionTokenShape(t *testing.T) {
	first, err := generateSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	second, err := generateSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if first == second || !validateSessionToken(first) || validateSessionToken("grant_session_not-random") {
		t.Fatalf("unexpected generated session tokens")
	}
}
