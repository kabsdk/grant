package httpapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"grant/internal/application"
)

// A time limit is set and removed with PATCH; a membership's last day comes
// from the limit, or from the PUT body, which also changes it later.
func TestAPITimeLimitsAndEnds(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	for _, create := range []func() error{
		func() error {
			_, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_api", DisplayName: "API"})
			return err
		},
		func() error {
			_, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_api", DisplayName: "API"})
			return err
		},
	} {
		if err := create(); err != nil {
			t.Fatal(err)
		}
	}
	today := application.Today()
	day := func(t time.Time) string { return t.Format(time.DateOnly) }
	month := day(application.LimitEnd("1m", today))
	patch := func(body string) map[string]any {
		t.Helper()
		etag := f.do(http.MethodGet, "/api/v1/groups/g_api", "").Header().Get("ETag")
		w := f.do(http.MethodPatch, "/api/v1/groups/g_api", body, "Content-Type", mergePatchMediaType, "If-Match", etag)
		if w.Code != http.StatusOK {
			t.Fatalf("PATCH %s: %d %s", body, w.Code, w.Body.String())
		}
		return decode[map[string]any](t, w)
	}
	put := func(path, body string) int {
		t.Helper()
		if body == "" {
			return f.do(http.MethodPut, path, "").Code
		}
		return f.do(http.MethodPut, path, body, "Content-Type", jsonMediaType).Code
	}
	endOf := func(path string) any {
		t.Helper()
		page := decode[struct {
			Users []map[string]any `json:"users"`
		}](t, f.do(http.MethodGet, path, ""))
		if len(page.Users) != 1 {
			t.Fatalf("%s: %+v", path, page)
		}
		return page.Users[0]["ends_on"]
	}

	if group := patch(`{"time_limit":"1m"}`); group["time_limit"] != "1m" {
		t.Fatalf("time limit: %v", group["time_limit"])
	}
	membership := "/api/v1/groups/g_api/memberships/alice"
	if code := put(membership, ""); code != http.StatusCreated {
		t.Fatalf("add for the limit: %d", code)
	}
	if end := endOf("/api/v1/groups/g_api/memberships"); end != month {
		t.Fatalf("ends %v, want %s", end, month)
	}
	for _, body := range []string{`{"ends_on":"` + day(application.LimitEnd("1m", today).AddDate(0, 0, 1)) + `"}`, `{"ends_on":null}`, `{"ends_on":"soon"}`} {
		if code := put(membership, body); code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d", body, code)
		}
	}
	if code := put(membership, `{"ends_on":"`+day(today.AddDate(0, 0, 5))+`"}`); code != http.StatusNoContent {
		t.Fatalf("an earlier end: %d", code)
	}
	if end := endOf("/api/v1/groups/g_api/memberships"); end != day(today.AddDate(0, 0, 5)) {
		t.Fatalf("ends %v after the change", end)
	}
	if group := patch(`{"time_limit":null}`); group["time_limit"] != nil {
		t.Fatalf("time limit after null: %v", group["time_limit"])
	}
	if code := put(membership, `{"ends_on":null}`); code != http.StatusNoContent {
		t.Fatalf("no end: %d", code)
	}
	if end := endOf("/api/v1/groups/g_api/memberships"); end != nil {
		t.Fatalf("still ends %v", end)
	}
	if code := put("/api/v1/roles/r_api/assignments/alice", `{"ends_on":"`+day(today.AddDate(0, 0, 3))+`"}`); code != http.StatusCreated {
		t.Fatalf("assign for three days: %d", code)
	}
	if end := endOf("/api/v1/roles/r_api/assignments"); end != day(today.AddDate(0, 0, 3)) {
		t.Fatalf("role ends %v", end)
	}
}
