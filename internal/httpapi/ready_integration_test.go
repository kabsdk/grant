package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Health says the process is up; ready also needs PostgreSQL with this
// release's schema. Neither needs a token, so probes can call them.
func TestReadyNeedsTheDatabaseAndThisSchema(t *testing.T) {
	f := newAPIFixture(t)
	probe := func(path string) int {
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w.Code
	}
	if code := probe("/api/v1/ready"); code != http.StatusOK {
		t.Fatal("ready:", code)
	}
	if _, err := f.pool.Exec(context.Background(), `DELETE FROM goose_db_version WHERE version_id=(SELECT max(version_id) FROM goose_db_version)`); err != nil {
		t.Fatal(err)
	}
	if code := probe("/api/v1/ready"); code != http.StatusServiceUnavailable {
		t.Fatal("ready with an older schema:", code)
	}
	f.pool.Close()
	if code := probe("/api/v1/ready"); code != http.StatusServiceUnavailable {
		t.Fatal("ready without a database:", code)
	}
	if code := probe("/api/v1/health"); code != http.StatusOK {
		t.Fatal("health without a database:", code)
	}
}
