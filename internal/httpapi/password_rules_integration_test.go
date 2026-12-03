package httpapi

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"grant/internal/personpassword"
)

type projectorFunc func(context.Context, personpassword.Policy) error

func (f projectorFunc) ProjectPolicy(ctx context.Context, p personpassword.Policy) error {
	return f(ctx, p)
}

// A copy taken while LDAP was catching up must not be confirmed as current
// once it has, and an edit must not fail just because LDAP caught up.
func TestPasswordRulesETagFollowsLDAPStatus(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	get := func(ifNoneMatch string) (int, string, string) {
		t.Helper()
		w := f.do(http.MethodGet, "/api/v1/password-rules", "", "If-None-Match", ifNoneMatch)
		if w.Code == http.StatusNotModified {
			return w.Code, w.Header().Get("ETag"), ""
		}
		return w.Code, w.Header().Get("ETag"), decode[passwordRulesJSON](t, w).LDAPStatus
	}
	project := func(err error) {
		t.Helper()
		got := f.app.ReconcilePersonPasswordPolicy(ctx, projectorFunc(func(context.Context, personpassword.Policy) error { return err }))
		if !errors.Is(got, err) {
			t.Fatal("project:", got)
		}
	}

	code, pending, status := get("")
	if code != http.StatusOK || status != "pending" {
		t.Fatal("before LDAP:", code, status)
	}
	if code, _, _ := get(pending); code != http.StatusNotModified {
		t.Fatal("unchanged rules:", code)
	}
	project(nil)
	code, applied, status := get(pending)
	if code != http.StatusOK || status != "applied" || applied == pending {
		t.Fatal("after LDAP applied them:", code, status, applied)
	}

	// The ETag from before LDAP caught up still allows an edit.
	w := f.do(http.MethodPatch, "/api/v1/password-rules", `{"minimum_length":12}`,
		"Content-Type", "application/merge-patch+json", "If-Match", pending)
	if w.Code != http.StatusOK {
		t.Fatal("edit:", w.Code, w.Body.String())
	}
	edited := w.Header().Get("ETag")
	project(errors.New("directory refused"))
	code, failed, status := get(edited)
	if code != http.StatusOK || status != "failed" || failed == edited {
		t.Fatal("after LDAP failed:", code, status, failed)
	}

	// An ETag from an older revision is refused.
	w = f.do(http.MethodPatch, "/api/v1/password-rules", `{"minimum_length":14}`,
		"Content-Type", "application/merge-patch+json", "If-Match", applied)
	if w.Code != http.StatusPreconditionFailed {
		t.Fatal("stale edit:", w.Code, w.Body.String())
	}
}
