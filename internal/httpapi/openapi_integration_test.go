package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/passwordkey"

	"github.com/jackc/pgx/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

const specURL = "https://grant.invalid/openapi.json"

// contract checks real API responses against documentation/openapi.yaml:
// the status is documented for the operation, and a JSON body matches the
// documented schema completely (types, required fields, enums, formats and
// no undocumented fields where the schema forbids them).
type contract struct {
	t         *testing.T
	paths     map[string]any
	responses map[string]any
	compiler  *jsonschema.Compiler
	schemas   map[string]*jsonschema.Schema
	mux       *http.ServeMux
	seen      map[string]bool
}

func newContract(t *testing.T) *contract {
	t.Helper()
	data, err := os.ReadFile("../../documentation/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	resource, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource(specURL, resource); err != nil {
		t.Fatal(err)
	}
	c := &contract{t: t, paths: document["paths"].(map[string]any), compiler: compiler,
		responses: document["components"].(map[string]any)["responses"].(map[string]any),
		schemas:   map[string]*jsonschema.Schema{}, mux: http.NewServeMux(), seen: map[string]bool{}}
	for path := range c.paths {
		c.mux.HandleFunc("/api/v1"+routerPath(path), func(http.ResponseWriter, *http.Request) {})
	}
	return c
}

// routerPath writes a documented path the way the router registers it: a
// domain path may contain slashes.
func routerPath(path string) string {
	return strings.Replace(path, "{domain}", "{domain...}", 1)
}

func pointer(parts ...string) string {
	escaped := make([]string, len(parts))
	for i, part := range parts {
		escaped[i] = strings.NewReplacer("~", "~0", "/", "~1").Replace(part)
	}
	return "/" + strings.Join(escaped, "/")
}

func (c *contract) check(r *http.Request, w *httptest.ResponseRecorder) {
	c.t.Helper()
	_, pattern := c.mux.Handler(r)
	if pattern == "" {
		c.t.Errorf("%s %s is not documented", r.Method, r.URL.Path)
		return
	}
	path := strings.Replace(strings.TrimPrefix(pattern, "/api/v1"), "{domain...}", "{domain}", 1)
	method := strings.ToLower(r.Method)
	operation, ok := c.paths[path].(map[string]any)[method].(map[string]any)
	if !ok {
		c.t.Errorf("%s %s is not documented", r.Method, path)
		return
	}
	c.seen[r.Method+" "+path] = true
	status := strconv.Itoa(w.Code)
	response, ok := operation["responses"].(map[string]any)[status].(map[string]any)
	if !ok {
		c.t.Errorf("%s %s returned undocumented status %s: %s", r.Method, path, status, w.Body.String())
		return
	}
	location := pointer("paths", path, method, "responses", status)
	if ref, ok := response["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/components/responses/")
		location = pointer("components", "responses", name)
		response = c.responses[name].(map[string]any)
	}
	content, _ := response["content"].(map[string]any)
	if w.Body.Len() == 0 {
		if len(content) != 0 {
			c.t.Errorf("%s %s %s: documented a body, sent none", r.Method, path, status)
		}
		return
	}
	mediaType, _, _ := mime.ParseMediaType(w.Header().Get("Content-Type"))
	if _, ok := content[mediaType]; !ok {
		c.t.Errorf("%s %s %s: undocumented content type %q", r.Method, path, status, mediaType)
		return
	}
	if mediaType == "text/plain" {
		return
	}
	location += pointer("content", mediaType, "schema")
	schema, ok := c.schemas[location]
	if !ok {
		var err error
		if schema, err = c.compiler.Compile(specURL + "#" + location); err != nil {
			c.t.Fatal(err)
		}
		c.schemas[location] = schema
	}
	body, err := jsonschema.UnmarshalJSON(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		c.t.Errorf("%s %s %s: %v", r.Method, path, status, err)
		return
	}
	if err := schema.Validate(body); err != nil {
		c.t.Errorf("%s %s %s does not match the specification: %v\n%s", r.Method, path, status, err, w.Body.String())
	}
}

// unexercised lists the documented operations no request reached.
func (c *contract) unexercised() []string {
	var out []string
	for path, item := range c.paths {
		for method := range item.(map[string]any) {
			switch method {
			case "get", "post", "put", "patch", "delete":
				if key := strings.ToUpper(method) + " " + path; !c.seen[key] {
					out = append(out, key)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// TestAPIResponsesMatchOpenAPI walks every documented operation against a
// real database and checks each response against the specification.
func TestAPIResponsesMatchOpenAPI(t *testing.T) {
	f := newAPIFixture(t)
	raw := make([]byte, passwordkey.Size)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	key, err := passwordkey.New(raw)
	if err != nil {
		t.Fatal(err)
	}
	f.app.ConfigureServicePasswords(key)
	c := newContract(t)
	keys := 0
	call := func(method, path, body string, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, reader)
		if body != "" {
			r.Header.Set("Content-Type", jsonMediaType)
		}
		if method == http.MethodPost {
			keys++
			r.Header.Set("Idempotency-Key", "contract-"+strconv.Itoa(keys))
		}
		r.Header.Set("Authorization", "Bearer "+f.token)
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, r)
		c.check(r, w)
		return w
	}
	expect := func(w *httptest.ResponseRecorder, status int) map[string]any {
		t.Helper()
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body.String())
		}
		var out map[string]any
		if w.Body.Len() > 0 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	patch := func(path, body string) map[string]any {
		t.Helper()
		w := call(http.MethodGet, path, "")
		expect(w, http.StatusOK)
		return expect(call(http.MethodPatch, path, body, "Content-Type", mergePatchMediaType, "If-Match", w.Header().Get("ETag")), http.StatusOK)
	}
	get := func(path string) map[string]any {
		t.Helper()
		return expect(call(http.MethodGet, path, ""), http.StatusOK)
	}

	get("/api/v1/health")
	get("/api/v1/ready")
	metrics := call(http.MethodGet, "/api/v1/metrics", "", "Authorization", "", "Accept", "text/plain")
	head := httptest.NewRecorder()
	f.handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/api/v1/metrics", nil))
	if head.Code != http.StatusOK {
		t.Fatalf("metrics without a token, by HEAD: %d", head.Code)
	}
	if metrics.Code != http.StatusOK || !strings.HasPrefix(metrics.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics: %d %s", metrics.Code, metrics.Header().Get("Content-Type"))
	}
	for _, line := range []string{"grant_ldap_sync_status{status=\"idle\"} 1", "grant_ldap_sync_status{status=\"failed\"} 0",
		"grant_ldap_sync_last_success_timestamp_seconds 0", "grant_account_mail_waiting 0", "grant_account_mail_failed 0", "grant_account_mail_failed_total 0",
		"grant_build_info{version=\"development\"} 1"} {
		if !strings.Contains(metrics.Body.String(), line+"\n") {
			t.Errorf("metrics lack %q:\n%s", line, metrics.Body.String())
		}
	}
	// Other tests here may sign in as administrator, so only the name is sure.
	if !strings.Contains(metrics.Body.String(), "\ngrant_break_glass_sign_ins_total ") {
		t.Errorf("metrics lack grant_break_glass_sign_ins_total:\n%s", metrics.Body.String())
	}
	if strings.Contains(metrics.Body.String(), "grant_ldap_sync_duration_seconds") {
		t.Error("a sync duration is reported before any run")
	}
	if strings.Contains(metrics.Body.String(), "grant_password_rules_applied") {
		t.Error("password rules are reported without My account, which applies them")
	}

	// Domains, people, a service account, groups and roles.
	expect(call(http.MethodPost, "/api/v1/domains", `{"type":"domain","name":"matrix","display_name":"Matrix"}`), http.StatusCreated)
	get("/api/v1/domains")
	w := call(http.MethodGet, "/api/v1/domains/matrix", "")
	expect(call(http.MethodGet, "/api/v1/domains/matrix", "", "If-None-Match", w.Header().Get("ETag")), http.StatusNotModified)
	for _, body := range []string{
		`{"type":"user","username":"alice","display_name":"Alice","email":"alice@example.test"}`,
		`{"type":"user","username":"bob","display_name":"Bob","email":"bob@example.test"}`,
		`{"type":"user","username":"su_bot","display_name":"Bot","kind":"service","domain":"matrix"}`,
	} {
		expect(call(http.MethodPost, "/api/v1/users", body), http.StatusCreated)
	}
	expect(call(http.MethodPost, "/api/v1/users", `{"type":"user","username":"alice","display_name":"Alice again","email":"alice@example.test"}`), http.StatusConflict)
	// This Grant has no selfservice_ui, so it can't email a set-password link,
	// and asking for one creates nobody.
	expect(call(http.MethodPost, "/api/v1/users", `{"type":"user","username":"linked","display_name":"Linked","email":"linked@example.test","send_password_link":true}`), http.StatusServiceUnavailable)
	expect(call(http.MethodGet, "/api/v1/users/linked", ""), http.StatusNotFound)
	get("/api/v1/users")
	patch("/api/v1/users/alice", `{"display_name":"Alice Liddell"}`)
	expect(call(http.MethodGet, "/api/v1/users/nobody", ""), http.StatusNotFound)
	for _, body := range []string{
		`{"type":"group","name":"g_matrix_user","domain":"matrix","display_name":"Matrix users"}`,
		`{"type":"group","name":"g_matrix_admin","domain":"matrix","display_name":"Matrix admins"}`,
	} {
		expect(call(http.MethodPost, "/api/v1/groups", body), http.StatusCreated)
	}
	get("/api/v1/groups")
	patch("/api/v1/groups/g_matrix_user", `{"description":"Everyone who uses Matrix."}`)
	for _, body := range []string{
		`{"type":"role","name":"r_matrix_user","domain":"matrix","display_name":"Matrix user"}`,
		`{"type":"role","name":"r_matrix_admin","domain":"matrix","display_name":"Matrix admin"}`,
	} {
		expect(call(http.MethodPost, "/api/v1/roles", body), http.StatusCreated)
	}
	get("/api/v1/roles")
	patch("/api/v1/roles/r_matrix_user", `{"description":"Uses Matrix."}`)

	// Links between them.
	for _, path := range []string{
		"/api/v1/groups/g_matrix_admin/granted-groups/g_matrix_user",
		"/api/v1/groups/g_matrix_user/memberships/bob",
		"/api/v1/roles/r_matrix_user/granted-groups/g_matrix_user",
		"/api/v1/roles/r_matrix_admin/assignments/alice",
		"/api/v1/users/alice/owned-domains/matrix",
	} {
		expect(call(http.MethodPut, path, ""), http.StatusCreated)
		expect(call(http.MethodPut, path, ""), http.StatusNoContent)
	}
	for _, path := range []string{
		"/api/v1/groups/g_matrix_admin/granted-groups", "/api/v1/groups/g_matrix_user/memberships",
		"/api/v1/roles/r_matrix_user/granted-groups", "/api/v1/roles/r_matrix_admin/assignments",
		"/api/v1/users/alice/owned-domains", "/api/v1/users/alice/effective-roles", "/api/v1/users/bob/effective-groups",
		"/api/v1/impact?group=g_matrix_user", "/api/v1/impact?domain=matrix",
	} {
		get(path)
	}

	// Services offer requestable roles.
	expect(call(http.MethodPost, "/api/v1/services", `{"type":"service","name":"matrix","domain":"matrix","display_name":"Matrix","url":"https://matrix.example.test"}`), http.StatusCreated)
	get("/api/v1/services")
	expect(call(http.MethodPut, "/api/v1/services/matrix/roles/r_matrix_user", ""), http.StatusCreated)
	expect(call(http.MethodPut, "/api/v1/services/matrix/roles/r_matrix_admin", ""), http.StatusCreated)
	expect(call(http.MethodDelete, "/api/v1/services/matrix/roles/r_matrix_admin", ""), http.StatusNoContent)
	patch("/api/v1/services/matrix", `{"description":"Chat and calls."}`)
	expect(call(http.MethodPut, "/api/v1/services/matrix/audience/g_matrix_user", ""), http.StatusCreated)
	expect(call(http.MethodPut, "/api/v1/services/matrix/audience/g_matrix_user", ""), http.StatusNoContent)
	if audience, _ := get("/api/v1/services/matrix")["audience"].([]any); len(audience) != 1 || audience[0] != "g_matrix_user" {
		t.Fatalf("the service doesn't name who can ask: %v", audience)
	}
	expect(call(http.MethodDelete, "/api/v1/services/matrix/audience/g_matrix_user", ""), http.StatusNoContent)
	get("/api/v1/services/matrix/history")

	// Delegations.
	delegation := expect(call(http.MethodPost, "/api/v1/delegations", `{"type":"delegation","domain":"matrix","role":"r_matrix_admin","actions":["manage_members"],
		"targets":[{"type":"group","name":"g_matrix_user"}]}`), http.StatusCreated)
	id, _ := delegation["uid"].(string)
	get("/api/v1/delegations/" + id)
	get("/api/v1/delegations/" + id + "/history")
	expect(call(http.MethodDelete, "/api/v1/delegations/"+id, ""), http.StatusNoContent)

	// Access requests: one decided, one cancelled.
	aliceID := userIDOf(t, f, "alice")
	decided, _, err := f.app.CreateAccessRequest(context.Background(), application.CreateAccessRequest{RequesterUserID: aliceID,
		TargetType: "role", TargetName: "r_matrix_user", IdempotencyKey: "contract-request", RequestHash: "contract-request"})
	if err != nil {
		t.Fatal(err)
	}
	get("/api/v1/access-requests")
	get("/api/v1/access-requests?view=approvals")
	get("/api/v1/access-requests/" + decided.ID)
	approved := expect(call(http.MethodPost, "/api/v1/access-requests/"+decided.ID+"/decisions", `{"type":"approval_decision","decision":"approve","duration":"1m"}`), http.StatusOK)
	if approved["gives"] != "1m" || approved["ends_on"] != application.LimitEnd("1m", application.Today()).Format(time.DateOnly) || approved["service"] != nil {
		t.Fatalf("approved for a month: %v", approved)
	}
	cancelled := expect(call(http.MethodPost, "/api/v1/access-requests", `{"type":"access_request","subject":"bob","target":{"type":"role","name":"r_matrix_admin"},"reason":"On call.","duration":"1w"}`), http.StatusCreated)
	if cancelled["duration"] != "1w" || cancelled["ends_on"] != nil || cancelled["keep_longer"] != false {
		t.Fatalf("asked for a week: %v", cancelled)
	}
	cancelledID, _ := cancelled["uid"].(string)
	expect(call(http.MethodPost, "/api/v1/access-requests/"+cancelledID+"/cancellation", ""), http.StatusOK)
	get("/api/v1/access-requests/" + cancelledID + "/history")

	// History.
	for _, path := range []string{"/api/v1/users/alice/history", "/api/v1/groups/g_matrix_user/history", "/api/v1/roles/r_matrix_user/history", "/api/v1/audit-events"} {
		get(path)
	}

	// Passwords. Selfservice mail is not configured here, so password-reset
	// and verification emails are unavailable; that answer is documented too.
	patch("/api/v1/password-rules", `{"history_count":6}`)
	get("/api/v1/users/su_bot/service-password")
	// A new service account's first password waits for LDAP, so neither a
	// change nor a reveal is possible yet.
	expect(call(http.MethodPost, "/api/v1/users/su_bot/service-password/changes", ""), http.StatusConflict)
	expect(call(http.MethodPost, "/api/v1/users/su_bot/service-password/reveal", ""), http.StatusConflict)
	expect(call(http.MethodPost, "/api/v1/users/alice/password-resets", ""), http.StatusServiceUnavailable)
	expect(call(http.MethodPost, "/api/v1/users/alice/email-verifications", ""), http.StatusServiceUnavailable)
	expect(call(http.MethodPost, "/api/v1/users/alice/reset-links", ""), http.StatusServiceUnavailable)
	// With selfservice, a reset link is made and shown once; a fixture
	// stands in for selfservice.
	f.app.ConfigurePersonOnboarding(contractResetLinks{})
	if made := expect(call(http.MethodPost, "/api/v1/users/alice/reset-links", ""), http.StatusCreated); made["link"] != contractResetLink {
		t.Fatalf("reset link: %v", made)
	}
	f.app.ConfigurePersonOnboarding(nil)

	// Someone with no rights can read the catalog, and gets a documented 403
	// wherever a right is needed.
	expect(call(http.MethodPost, "/api/v1/users", `{"type":"user","username":"carol","display_name":"Carol","email":"carol@example.test"}`), http.StatusCreated)
	issued, err := f.app.IssueAPIToken(change.WithActor(change.WithSource(context.Background(), "api"), userIDOf(t, f, "carol")), "carol", "no-rights", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	carol := "Bearer " + issued.Token
	for _, path := range []string{
		"/api/v1/users", "/api/v1/users/alice", "/api/v1/users/carol/effective-roles", "/api/v1/users/carol/effective-groups",
		"/api/v1/users/carol/owned-domains", "/api/v1/domains", "/api/v1/domains/matrix", "/api/v1/groups", "/api/v1/groups/g_matrix_user",
		"/api/v1/groups/g_matrix_user/memberships", "/api/v1/groups/g_matrix_admin/granted-groups", "/api/v1/roles", "/api/v1/roles/r_matrix_user",
		"/api/v1/roles/r_matrix_admin/assignments", "/api/v1/roles/r_matrix_user/granted-groups", "/api/v1/password-rules",
		"/api/v1/services", "/api/v1/services/matrix", "/api/v1/access-requests",
		"/api/v1/users/su_bot/service-password", "/api/v1/users/alice/effective-roles", "/api/v1/users/alice/effective-groups",
		"/api/v1/users/alice/owned-domains",
	} {
		expect(call(http.MethodGet, path, "", "Authorization", carol), http.StatusOK)
	}
	expect(call(http.MethodGet, "/api/v1/access-requests/"+cancelledID, "", "Authorization", carol), http.StatusNotFound)
	// Repeating someone else's create doesn't return its response without the
	// right to make that request.
	for _, create := range []struct{ path, body string }{
		{"/api/v1/groups", `{"type":"group","name":"g_matrix_replay","domain":"matrix","display_name":"Replay"}`},
		{"/api/v1/roles", `{"type":"role","name":"r_matrix_replay","domain":"matrix","display_name":"Replay"}`},
		{"/api/v1/domains", `{"type":"domain","name":"replay","display_name":"Replay"}`},
		{"/api/v1/users", `{"type":"user","username":"replay","display_name":"Replay","email":"replay@example.test"}`},
		{"/api/v1/services", `{"type":"service","name":"replay","domain":"matrix","display_name":"Replay","url":"https://replay.example.test"}`},
		{"/api/v1/delegations", `{"type":"delegation","domain":"matrix","role":"r_matrix_admin","actions":["manage_members"]}`},
	} {
		key := "Idempotency-Key"
		expect(call(http.MethodPost, create.path, create.body, key, "replay"), http.StatusCreated)
		expect(call(http.MethodPost, create.path, create.body, key, "replay"), http.StatusCreated)
		expect(call(http.MethodPost, create.path, create.body, key, "replay", "Authorization", carol), http.StatusForbidden)
	}
	for _, denied := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/users", `{"type":"user","username":"erin","display_name":"Erin","email":"erin@example.test"}`},
		{http.MethodPost, "/api/v1/domains", `{"type":"domain","name":"wiki","display_name":"Wiki"}`},
		{http.MethodPost, "/api/v1/groups", `{"type":"group","name":"g_matrix_other","domain":"matrix","display_name":"Other"}`},
		{http.MethodPost, "/api/v1/roles", `{"type":"role","name":"r_matrix_other","domain":"matrix","display_name":"Other"}`},
		{http.MethodPut, "/api/v1/groups/g_matrix_user/memberships/carol", ""},
		{http.MethodDelete, "/api/v1/groups/g_matrix_user/memberships/bob", ""},
		{http.MethodPut, "/api/v1/groups/g_matrix_admin/granted-groups/g_iam_user", ""},
		{http.MethodDelete, "/api/v1/groups/g_matrix_admin/granted-groups/g_matrix_user", ""},
		{http.MethodPut, "/api/v1/roles/r_matrix_user/assignments/carol", ""},
		{http.MethodDelete, "/api/v1/roles/r_matrix_admin/assignments/alice", ""},
		{http.MethodPut, "/api/v1/roles/r_matrix_admin/granted-groups/g_matrix_user", ""},
		{http.MethodDelete, "/api/v1/roles/r_matrix_user/granted-groups/g_matrix_user", ""},
	} {
		expect(call(denied.method, denied.path, denied.body, "Authorization", carol), http.StatusForbidden)
	}
	for path, body := range map[string]string{
		"/api/v1/users/alice":          `{"display_name":"Not Alice"}`,
		"/api/v1/groups/g_matrix_user": `{"description":"Changed."}`,
		"/api/v1/roles/r_matrix_user":  `{"description":"Changed."}`,
	} {
		w := call(http.MethodGet, path, "", "Authorization", carol)
		expect(w, http.StatusOK)
		expect(call(http.MethodPatch, path, body, "Content-Type", mergePatchMediaType, "If-Match", w.Header().Get("ETag"), "Authorization", carol), http.StatusForbidden)
	}

	// Taking things apart.
	for _, path := range []string{
		"/api/v1/groups/g_matrix_admin/granted-groups/g_matrix_user",
		"/api/v1/groups/g_matrix_user/memberships/bob",
		"/api/v1/roles/r_matrix_user/granted-groups/g_matrix_user",
		"/api/v1/roles/r_matrix_admin/assignments/alice",
		"/api/v1/users/alice/owned-domains/matrix",
	} {
		expect(call(http.MethodDelete, path, ""), http.StatusNoContent)
	}
	patch("/api/v1/domains/matrix", `{"status":"retired","retire_contents":true}`)

	if missing := c.unexercised(); len(missing) > 0 {
		t.Errorf("no request reached these documented operations:\n%s", strings.Join(missing, "\n"))
	}
}

const contractResetLink = "https://accounts.example.test/reset-password#token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// contractResetLinks is selfservice's reset links without selfservice.
type contractResetLinks struct{}

func (contractResetLinks) QueueNewPersonInvitation(context.Context, pgx.Tx, string) error { return nil }
func (contractResetLinks) SendPasswordSetup(context.Context, string) error                { return nil }
func (contractResetLinks) MakeResetLink(context.Context, string) (string, time.Time, bool, error) {
	return contractResetLink, time.Now().Add(30 * time.Minute), false, nil
}

func userIDOf(t *testing.T, f *apiFixture, username string) string {
	t.Helper()
	var id string
	if err := f.pool.QueryRow(context.Background(), `SELECT id::text FROM users WHERE username=$1`, username).Scan(&id); err != nil {
		t.Fatal(fmt.Errorf("user %s: %w", username, err))
	}
	return id
}
