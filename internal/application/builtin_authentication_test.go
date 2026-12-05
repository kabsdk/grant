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
	// 15 characters by default, and not on the common-password list people's
	// passwords are checked against.
	for _, password := range []string{"", "x", "fourteen chars", "passwordpassword", "Films+Pic+Galeries", strings.Repeat("x", MaximumBuiltinPasswordLength+1)} {
		if err := ValidateBuiltinPassword(password); !IsKind(err, KindValidation) {
			t.Fatalf("password %q: got %v", password, err)
		}
	}
	for _, password := range []string{"fifteen chars!!", "a valid and memorable passphrase"} {
		if err := ValidateBuiltinPassword(password); err != nil {
			t.Fatalf("password %q: %v", password, err)
		}
	}
	strict, err := NewBuiltinPasswordPolicy(20, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateBuiltinPassword("fifteen chars!!", strict); !IsKind(err, KindValidation) {
		t.Fatalf("deployment minimum of 20 accepted a 15-character password: %v", err)
	}

	permissive, err := NewBuiltinPasswordPolicy(LowestBuiltinPasswordMinimumLength, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"eightChr", "passwordpassword"} {
		if err := validateBuiltinPassword(password, permissive); err != nil {
			t.Fatalf("deployment-permitted password %q: %v", password, err)
		}
	}
	for _, minimum := range []int{0, 1, LowestBuiltinPasswordMinimumLength - 1, MaximumBuiltinPasswordLength + 1} {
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
