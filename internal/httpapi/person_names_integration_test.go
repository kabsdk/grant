package httpapi

import (
	"net/http"
	"strings"
	"testing"
)

// The API reaches people's names through the same commands as management,
// so it refuses invisible characters with 422 and stores names in NFC. The
// bodies use JSON escapes, so this file holds no invisible characters itself.
func TestAPIPersonNamesAreNFCWithoutInvisibleCharacters(t *testing.T) {
	f := newAPIFixture(t)
	create := func(key, body string) map[string]any {
		t.Helper()
		w := f.do(http.MethodPost, "/api/v1/users", body, "Content-Type", jsonMediaType, "Idempotency-Key", key)
		if w.Code == http.StatusCreated {
			return decode[map[string]any](t, w)
		}
		return map[string]any{"status": float64(w.Code), "problem": w.Body.String()}
	}
	for i, body := range []string{
		`{"type":"user","username":"mallory","display_name":"Alice\u202eecilA","email":"mallory@example.test"}`,
		`{"type":"user","username":"mallory","display_name":"Mallory","surname":"Al\u200bice","email":"mallory@example.test"}`,
		`{"type":"user","username":"mallory","display_name":"Mallory\udb40\udc41","email":"mallory@example.test"}`,
	} {
		out := create("names-refused-"+string(rune('a'+i)), body)
		if out["status"] != float64(http.StatusUnprocessableEntity) || !strings.Contains(out["problem"].(string), "invisible characters") {
			t.Fatalf("%s: %v", body, out)
		}
	}
	jose := create("names-jose", `{"type":"user","username":"jose","display_name":"Jose\u0301","surname":"Nu\u0301n\u0303ez","email":"jose@example.test"}`)
	if jose["display_name"] != "Jos\u00e9" || jose["surname"] != "N\u00fa\u00f1ez" {
		t.Fatalf("created %+v", jose)
	}
	get := f.do(http.MethodGet, "/api/v1/users/jose", "")
	w := f.do(http.MethodPatch, "/api/v1/users/jose", `{"display_name":"Jos\u00e9\u2066"}`,
		"Content-Type", mergePatchMediaType, "If-Match", get.Header().Get("ETag"))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "invisible characters") {
		t.Fatalf("patch with an isolate: %d %s", w.Code, w.Body.String())
	}
	w = f.do(http.MethodPatch, "/api/v1/users/jose", `{"display_name":"\u212bse"}`,
		"Content-Type", mergePatchMediaType, "If-Match", get.Header().Get("ETag"))
	if w.Code != http.StatusOK || decode[map[string]any](t, w)["display_name"] != "\u00c5se" {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
}
