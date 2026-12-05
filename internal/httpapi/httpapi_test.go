package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/identity"
)

func TestHealthAndUnknownRouteAreJSON(t *testing.T) {
	handler := New((*application.Service)(nil))
	for _, path := range []string{"/api/v1/health", "/api/v1/missing"} {
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if got := rr.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/") || !strings.Contains(got, "json") {
			t.Fatalf("%s content type = %q", path, got)
		}
	}
}

func TestCreateRequiresIdempotencyKey(t *testing.T) {
	handler := New((*application.Service)(nil))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{"type":"user","username":"alice","display_name":"Alice"}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "missing-idempotency-key") {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestIdempotencyKeyFormat(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		valid bool
	}{
		{"plain", "create-alice", true},
		{"domain path", "create-domain-infra/kubernetes", true},
		{"every allowed character", "Az09._:/-", true},
		{"longest", strings.Repeat("k", 255), true},
		{"too long", strings.Repeat("k", 256), false},
		{"space", "create alice", false},
		{"quote", `create"alice`, false},
		{"non-ASCII", "create-blåbær", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/domains", nil)
			req.Header.Set("Idempotency-Key", test.key)
			rr := httptest.NewRecorder()
			_, ok := requireIdempotencyKey(rr, req)
			if ok != test.valid {
				t.Fatalf("ok=%v, want %v: status=%d body=%s", ok, test.valid, rr.Code, rr.Body.String())
			}
			if !ok && (rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid-idempotency-key")) {
				t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestWrongMethodUsesProblemDetailsAndAllow(t *testing.T) {
	handler := New((*application.Service)(nil))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequest(http.MethodDelete, "/api/v1/users", nil))
	if rr.Code != http.StatusMethodNotAllowed || rr.Header().Get("Allow") == "" {
		t.Fatalf("status=%d allow=%q body=%s", rr.Code, rr.Header().Get("Allow"), rr.Body.String())
	}
	if got := rr.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("content type=%q", got)
	}
}

func TestPatchRequiresIfMatchBeforeApplication(t *testing.T) {
	handler := New((*application.Service)(nil))
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/roles/r_reader", strings.NewReader(`{"description":"x"}`))
	req.Header.Set("Content-Type", "application/merge-patch+json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusPreconditionRequired {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestLinkMutationsRejectBodiesBeforeApplication(t *testing.T) {
	handler := New((*application.Service)(nil))
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/groups/g_one/memberships/alice", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "request-body-not-allowed") {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestOversizedJSONIs413(t *testing.T) {
	handler := New((*application.Service)(nil))
	body := `{"type":"user","username":"alice","display_name":"` + strings.Repeat("x", maxRequestBytes) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "large-request")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestUnknownJSONFieldIs422(t *testing.T) {
	handler := New((*application.Service)(nil))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{"type":"user","username":"alice","display_name":"Alice","id":"internal"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "unknown-field")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), `"pointer":"/id"`) {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestCreateRejectsMissingOrWrongResourceTypeBeforeApplication(t *testing.T) {
	handler := New((*application.Service)(nil))
	tests := []struct {
		name string
		path string
		body string
	}{
		{"role sent to groups", "/api/v1/groups", `{"type":"role","name":"r_reader","display_name":"Reader"}`},
		{"group sent to roles", "/api/v1/roles", `{"type":"group","name":"g_reader","display_name":"Readers"}`},
		{"missing type", "/api/v1/groups", `{"name":"g_reader","display_name":"Readers"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "wrong-resource-type")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != http.StatusUnprocessableEntity ||
				!strings.Contains(rr.Body.String(), "resource-type-mismatch") ||
				!strings.Contains(rr.Body.String(), `"pointer":"/type"`) {
				t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestGovernanceWritesRejectInternalUIDReferences(t *testing.T) {
	handler := New((*application.Service)(nil))
	tests := []struct {
		path string
		body string
	}{
		{"/api/v1/delegations", `{"type":"delegation","domain":"","role":"r_test","actions":["manage_members"],"targets":[{"type":"role","name":"r_test","uid":"internal"}]}`},
		{"/api/v1/access-requests", `{"type":"access_request","subject":"alice","target":{"type":"role","name":"r_test","uid":"internal"},"reason":"test"}`},
	}
	for _, test := range tests {
		req := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "reject-internal-uid")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnprocessableEntity || !strings.Contains(rr.Body.String(), `"pointer":"/uid"`) {
			t.Fatalf("%s status=%d body=%s", test.path, rr.Code, rr.Body.String())
		}
	}
}

func TestInvalidPageAndAcceptAreRejectedBeforeApplication(t *testing.T) {
	handler := New((*application.Service)(nil))
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/api/v1/users?page_size=201", nil))
	if page.Code != http.StatusBadRequest {
		t.Fatalf("page status=%d body=%s", page.Code, page.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("Accept", "text/plain")
	accept := httptest.NewRecorder()
	handler.ServeHTTP(accept, req)
	if accept.Code != http.StatusNotAcceptable {
		t.Fatalf("accept status=%d body=%s", accept.Code, accept.Body.String())
	}
}

func TestJSONMutationRejectsWrongMediaTypeBeforeApplication(t *testing.T) {
	handler := New((*application.Service)(nil))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/users", strings.NewReader(`{"username":"alice"}`))
	req.Header.Set("Content-Type", "text/plain")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

// A person whose details were withheld comes back with nulls, never with UID 0,
// which is root's; the break-glass account has a null UID only.
func TestWithheldDetailsAreNull(t *testing.T) {
	for _, c := range []struct {
		user identity.User
		want map[string]any
	}{
		{identity.User{Kind: "person", Withheld: true}, map[string]any{"email": nil, "uid_number": nil, "home_directory": nil, "login_shell": nil}},
		{identity.User{Kind: "person", UIDNumber: 0}, map[string]any{"email": "", "uid_number": nil, "home_directory": "", "login_shell": ""}},
		{identity.User{Kind: "person", Email: "a@example.test", UIDNumber: 10001, HomeDirectory: "/home/a", LoginShell: "/bin/bash"},
			map[string]any{"email": "a@example.test", "uid_number": float64(10001), "home_directory": "/home/a", "login_shell": "/bin/bash"}},
	} {
		raw, err := json.Marshal(userOut(c.user))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		for key, want := range c.want {
			if value, ok := got[key]; !ok || value != want {
				t.Errorf("%s for %+v: %v, want %v", key, c.user, value, want)
			}
		}
	}
}
