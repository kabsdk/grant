// Package testenv decides what an integration test does when its fixture is
// not configured. Everyday `go test` skips it. The test scripts and CI set
// GRANT_REQUIRE_INTEGRATION=1, and then a missing setting fails the test, so
// a suite can never pass by silently skipping its database or LDAP checks.
package testenv

import (
	"os"
	"testing"
)

// Require returns the value of the environment variable name, or skips or
// fails the test when it is empty.
func Require(t testing.TB, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		if os.Getenv("GRANT_REQUIRE_INTEGRATION") == "1" {
			t.Fatalf("%s is not set, and GRANT_REQUIRE_INTEGRATION=1 requires it", name)
		}
		t.Skipf("set %s to run this integration test", name)
	}
	return value
}
