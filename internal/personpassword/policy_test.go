package personpassword

import (
	"errors"
	"strings"
	"testing"
)

func TestPasswordRequirementsAndExactBytes(t *testing.T) {
	p := Policy{MinimumLength: MinimumLength, MaximumLength: 64, MaximumBytes: 256, RequireMix: true, RequireSpecial: true}
	for _, value := range []string{"Abcd12!x", "Abcdef12!x", "  É 🔑 Exact password 7!  ", "E\u0301xact password 7!", "Aa7!" + strings.Repeat("🔑", 60)} {
		if err := Validate(value, value, p); err != nil {
			t.Fatalf("valid password rejected: %v", err)
		}
	}
	for _, value := range []string{"Abc12!x", "lowercase7!", "UPPERCASE7!", "NoNumbersHere!", "NoSpecialsHere7", "WhitespaceOnly7 ", "Password1!", "long\npassword value", "Long\x00password7!", string([]byte{255})} {
		if Validate(value, value, p) == nil {
			t.Fatalf("invalid/common password accepted: %q", value)
		}
	}
	relaxed := p
	relaxed.RequireSpecial = false
	if Validate("NoSpecialsHere7", "NoSpecialsHere7", relaxed) != nil || Validate("nospecialshere7", "nospecialshere7", relaxed) == nil {
		t.Fatal("turning off the special character changed the other rules")
	}
	plain := relaxed
	plain.RequireMix = false
	if Validate("nospecialshere", "nospecialshere", plain) != nil || Validate("password1!", "password1!", plain) == nil {
		t.Fatal("without character rules, length and the common-password check must still decide")
	}
	if Validate("Exact password 7!", "Exact password 7! ", p) == nil {
		t.Fatal("confirmation was normalized")
	}
	for _, value := range []string{"Aa7!" + strings.Repeat("a", 61), "Aa7!" + strings.Repeat("🔑", 61)} {
		if !errors.Is(Validate(value, value, p), ErrTooLong) {
			t.Fatal("65-character password did not get the length error")
		}
	}
	// Existing passwords remain usable even if they predate the new policy.
	if !ValidCurrent("old") || !ValidCurrent(strings.Repeat("a", 100)) || ValidCurrent("") {
		t.Fatal("current password inherited new requirements")
	}
}
