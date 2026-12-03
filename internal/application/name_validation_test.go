package application

import (
	"strings"
	"testing"
)

func TestValidateTypedName(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		kind, value string
		valid       bool
	}{
		{kind: "role", value: "r_kubernetes_operator", valid: true},
		{kind: "group", value: "g_docker_users", valid: true},
		{kind: "role", value: "r_" + strings.Repeat("a", 61), valid: true},
		{kind: "group", value: "g_" + strings.Repeat("a", 30), valid: true},
		{kind: "group", value: "g_" + strings.Repeat("a", 31)},
		{kind: "group", value: "docker_users"},
		{kind: "role", value: "g_kubernetes_operator"},
		{kind: "group", value: "r_docker_users"},
		{kind: "group", value: "g_"},
		{kind: "group", value: "g_-docker"},
		{kind: "group", value: "G_DOCKER"},
		{kind: "role", value: "r_" + strings.Repeat("a", 62)},
	} {
		test := test
		t.Run(test.kind+"/"+test.value, func(t *testing.T) {
			err := validateTypedName("name", test.value, test.kind)
			if test.valid && err != nil {
				t.Fatalf("valid name rejected: %v", err)
			}
			if !test.valid && !IsKind(err, KindValidation) {
				t.Fatalf("invalid name accepted: %q", test.value)
			}
		})
	}
}

func TestValidateDomainName(t *testing.T) {
	t.Parallel()
	for value, valid := range map[string]bool{
		"kubernetes": true, "example.org": true, "customer-1": true,
		"": false, "d_": true, "Kubernetes": false, "-infra": false, "a/b": false,
	} {
		if err := validateDomainName("name", value); (err == nil) != valid {
			t.Errorf("validateDomainName(%q) = %v, want valid=%v", value, err, valid)
		}
	}
}

// No person or service account may take the name of the entry that LDAP
// sign-in binds as for unknown usernames, in any spelling.
func TestValidateUsernameRefusesTheSignInTimingName(t *testing.T) {
	t.Parallel()
	for _, value := range []string{SignInTimingUsername, strings.ToUpper(SignInTimingUsername)} {
		err := validateUsername(value)
		if !IsKind(err, KindValidation) || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("validateUsername(%q) = %v, want it refused as reserved", value, err)
		}
	}
	if err := validateUsername("grant_sign_in_timing"); err != nil {
		t.Fatalf("a similar valid name was refused: %v", err)
	}
}
