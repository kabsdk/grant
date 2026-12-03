package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
	grantpostgres "grant/internal/postgres"
	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// apiFixture is the management API on its own disposable database, signed
// in as the recovery administrator.
type apiFixture struct {
	t       *testing.T
	app     *application.Service
	pool    *pgxpool.Pool
	handler http.Handler
	token   string
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	base := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(admin.Config().Database, "_test") {
		admin.Close(ctx)
		t.Fatal("API integration tests require disposable test storage")
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	name := "grant_api_" + hex.EncodeToString(suffix) + "_test"
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		admin.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(ctx)
	})
	target, err := neturl.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	target.Path = "/" + name
	if err := grantpostgres.Migrate(ctx, target.String()); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, target.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	app := application.NewWithPool(pool, change.PostgresRecorder{})
	cli := change.WithSource(ctx, "cli")
	if _, err := app.BootstrapBreakGlass(cli); err != nil {
		t.Fatal(err)
	}
	issued, err := app.CreateAdministratorToken(cli)
	if err != nil {
		t.Fatal(err)
	}
	return &apiFixture{t: t, app: app, pool: pool, handler: New(app), token: issued.Token}
}

// do sends one request. headers alternate names and values.
func (f *apiFixture) do(method, path, body string, headers ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, reader)
	r.Header.Set("Authorization", "Bearer "+f.token)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("status %d: %v: %s", w.Code, err, w.Body.String())
	}
	return v
}
