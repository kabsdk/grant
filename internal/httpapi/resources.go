package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"grant/internal/accountmail"
	"grant/internal/application"
	"grant/internal/buildinfo"
	"grant/internal/groups"
	"grant/internal/identity"
	"grant/internal/roles"
)

var idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,255}$`)

func (a *API) health(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ready is health plus Grant's dependencies: PostgreSQL answers within a
// second and has this release's schema. LDAP is not checked: management works
// while LDAP is away, and its sync status page shows the backlog.
func (a *API) ready(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	if err := a.app.Ready(r.Context()); err != nil {
		log.Printf("readiness: %v", err)
		writeProblem(w, r, http.StatusServiceUnavailable, "not-ready", "Not ready",
			"Grant cannot reach PostgreSQL, or the database schema does not match this release.", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

// metrics answers Prometheus in its text format, hand-written because Grant
// reports only these few values.
func (a *API) metrics(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	m, err := a.app.Monitoring(r.Context())
	if err != nil {
		log.Printf("metrics: %v", err)
		writeProblem(w, r, http.StatusServiceUnavailable, "not-ready", "Not ready", "Grant cannot read its state from PostgreSQL.", nil)
		return
	}
	var b strings.Builder
	metric := func(name, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	metric("grant_build_info", "1, labelled with the version Grant was built as.")
	fmt.Fprintf(&b, "grant_build_info{version=%q} 1\n", buildinfo.Version)
	metric("grant_ldap_sync_status", "1 for the current state of LDAP sync.")
	for _, status := range []string{"idle", "running", "succeeded", "degraded", "failed", "waiting"} {
		value := 0
		if status == m.SyncStatus {
			value = 1
		}
		fmt.Fprintf(&b, "grant_ldap_sync_status{status=%q} %d\n", status, value)
	}
	metric("grant_ldap_sync_last_success_timestamp_seconds", "When LDAP sync last succeeded, or 0 if it never has.")
	var lastSuccess int64
	if m.SyncLastSuccess != nil {
		lastSuccess = m.SyncLastSuccess.Unix()
	}
	fmt.Fprintf(&b, "grant_ldap_sync_last_success_timestamp_seconds %d\n", lastSuccess)
	if m.SyncLastDuration != nil {
		metric("grant_ldap_sync_duration_seconds", "How long the last finished LDAP sync run took.")
		fmt.Fprintf(&b, "grant_ldap_sync_duration_seconds %.3f\n", *m.SyncLastDuration)
	}
	if m.PasswordRulesApplied != nil {
		metric("grant_password_rules_applied", "1 when the directory has the current password rules.")
		value := 0
		if *m.PasswordRulesApplied {
			value = 1
		}
		fmt.Fprintf(&b, "grant_password_rules_applied %d\n", value)
	}
	metric("grant_account_mail_waiting", "Account emails waiting to be sent.")
	fmt.Fprintf(&b, "grant_account_mail_waiting %d\n", m.MailWaiting)
	metric("grant_account_mail_failed", "Account emails Grant gave up on in the last seven days.")
	fmt.Fprintf(&b, "grant_account_mail_failed %d\n", m.MailFailed)
	// A counter, for alerts: it rises at each give-up and never falls back
	// as failures age out, unlike the seven-day gauge above.
	fmt.Fprintf(&b, "# HELP grant_account_mail_failed_total Account emails this process gave up on.\n# TYPE grant_account_mail_failed_total counter\n")
	fmt.Fprintf(&b, "grant_account_mail_failed_total %d\n", accountmail.FailedTotal())
	fmt.Fprintf(&b, "# HELP grant_break_glass_sign_ins_total Sign-ins as administrator through this process.\n# TYPE grant_break_glass_sign_ins_total counter\n")
	fmt.Fprintf(&b, "grant_break_glass_sign_ins_total %d\n", m.BreakGlassSignIns)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, b.String())
}

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, "users")
	if !ok {
		return
	}
	result, err := a.app.ListUsersPage(r.Context(), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]userJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, userOut(value))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": values, "next_page_token": nextPageToken(result.HasMore, lastUserName(result.Values), "users")})
}

func (a *API) listGroups(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, "groups")
	if !ok {
		return
	}
	result, err := a.app.ListGroupsPage(r.Context(), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]groupJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, groupOut(value))
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": values, "next_page_token": nextPageToken(result.HasMore, lastGroupName(result.Values), "groups")})
}

func (a *API) listRoles(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, "roles")
	if !ok {
		return
	}
	result, err := a.app.ListRolesPage(r.Context(), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]roleJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, roleOut(value))
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": values, "next_page_token": nextPageToken(result.HasMore, lastRoleName(result.Values), "roles")})
}

func lastUserName(values []identity.User) string {
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1].Username
}
func lastGroupName(values []groups.Group) string {
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1].Name
}
func lastRoleName(values []roles.Role) string {
	if len(values) == 0 {
		return ""
	}
	return values[len(values)-1].Name
}

type createUserBody struct {
	Type          string `json:"type"`
	Username      string `json:"username"`
	Domain        string `json:"domain"`
	DisplayName   string `json:"display_name"`
	Email         string `json:"email"`
	Kind          string `json:"kind"`
	Surname       string `json:"surname"`
	UIDNumber     int    `json:"uid_number"`
	HomeDirectory string `json:"home_directory"`
	LoginShell    string `json:"login_shell"`
	// omitempty keeps the request hash of a body without it unchanged.
	SendPasswordLink bool `json:"send_password_link,omitempty"`
}
type createGroupBody struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Domain      string `json:"domain"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	GIDNumber   int    `json:"gid_number"`
}
type createResourceBody struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Domain      string `json:"domain"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body createUserBody
	if !decodeJSON(w, r, jsonMediaType, &body) {
		return
	}
	if !requireResourceType(w, r, body.Type, "user") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	v, err := a.app.CreateUser(r.Context(), application.CreateUser{Username: body.Username, Domain: body.Domain, DisplayName: body.DisplayName, Email: body.Email,
		Kind: body.Kind, Surname: body.Surname, UIDNumber: body.UIDNumber, HomeDirectory: body.HomeDirectory, LoginShell: body.LoginShell,
		SendPasswordLink: body.SendPasswordLink, IdempotencyKey: key, RequestHash: requestHash(body)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/users/"+v.Username)
	w.Header().Set("ETag", etag("user", v.Revision))
	writeJSON(w, http.StatusCreated, userOut(v))
}

func (a *API) createGroup(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body createGroupBody
	if !decodeJSON(w, r, jsonMediaType, &body) {
		return
	}
	if !requireResourceType(w, r, body.Type, "group") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	v, err := a.app.CreateGroup(r.Context(), application.CreateGroup{Name: body.Name, Domain: body.Domain, DisplayName: body.DisplayName, Description: body.Description, GIDNumber: body.GIDNumber, IdempotencyKey: key, RequestHash: requestHash(body)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/groups/"+escapedCatalogPath(v.Name))
	w.Header().Set("ETag", etag("group", v.Revision))
	writeJSON(w, http.StatusCreated, groupOut(v))
}

func (a *API) createRole(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	var body createResourceBody
	if !decodeJSON(w, r, jsonMediaType, &body) {
		return
	}
	if !requireResourceType(w, r, body.Type, "role") {
		return
	}
	key, ok := requireIdempotencyKey(w, r)
	if !ok {
		return
	}
	v, err := a.app.CreateRole(r.Context(), application.CreateRole{Name: body.Name, Domain: body.Domain, DisplayName: body.DisplayName, Description: body.Description, IdempotencyKey: key, RequestHash: requestHash(body)})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/roles/"+escapedCatalogPath(v.Name))
	w.Header().Set("ETag", etag("role", v.Revision))
	writeJSON(w, http.StatusCreated, roleOut(v))
}

func (a *API) getUser(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	v, err := a.app.FindUserByUsername(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if conditionalNotModified(w, r, etag("user", v.Revision)) {
		return
	}
	writeJSON(w, http.StatusOK, userOut(v))
}
func (a *API) getGroup(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	v, err := a.app.FindGroupByName(r.Context(), r.PathValue("group"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if conditionalNotModified(w, r, etag("group", v.Revision)) {
		return
	}
	writeJSON(w, http.StatusOK, groupOut(v))
}
func (a *API) getRole(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	v, err := a.app.FindRoleByName(r.Context(), r.PathValue("role"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if conditionalNotModified(w, r, etag("role", v.Revision)) {
		return
	}
	writeJSON(w, http.StatusOK, roleOut(v))
}

// optional is a merge-patch field: absent, null, or a value.
type optional[T any] struct {
	Present, Null bool
	Value         T
}

func (v *optional[T]) UnmarshalJSON(data []byte) error {
	v.Present = true
	if string(data) == "null" {
		v.Null = true
		return nil
	}
	return json.Unmarshal(data, &v.Value)
}

func (v optional[T]) null() bool { return v.Present && v.Null }

type optionalString = optional[string]

type userPatch struct {
	DisplayName   optionalString `json:"display_name"`
	Email         optionalString `json:"email"`
	Surname       optionalString `json:"surname"`
	HomeDirectory optionalString `json:"home_directory"`
	LoginShell    optionalString `json:"login_shell"`
	Status        optionalString `json:"status"`
	Domain        optionalString `json:"domain"`
}

// catalogPatch changes a group or role. Status "active" restores a retired
// one; domain moves it.
type catalogPatch struct {
	DisplayName       optionalString `json:"display_name"`
	Description       optionalString `json:"description"`
	Status            optionalString `json:"status"`
	Domain            optionalString `json:"domain"`
	Requestable       optional[bool] `json:"requestable"`
	ApprovalsRequired optional[int]  `json:"approvals_required"`
	DirectAdd         optional[bool] `json:"direct_add"`
	// TimeLimit null removes the limit. A shorter one moves the end of
	// longer direct access to the new limit from today.
	TimeLimit optionalString `json:"time_limit"`
}

// limit is the patch's time limit, "" for none, or nil when absent.
func (body catalogPatch) limit() *string {
	if !body.TimeLimit.Present {
		return nil
	}
	limit := body.TimeLimit.Value
	if body.TimeLimit.Null {
		limit = ""
	}
	return &limit
}

func (body catalogPatch) nullable() map[string]nullable {
	return map[string]nullable{"display_name": body.DisplayName, "status": body.Status, "domain": body.Domain,
		"requestable": body.Requestable, "approvals_required": body.ApprovalsRequired, "direct_add": body.DirectAdd}
}

// groupPatch is catalogPatch plus the group's self-service password reset
// setting, which only root owners change.
type groupPatch struct {
	catalogPatch
	SelfServicePasswordReset optional[bool] `json:"self_service_password_reset"`
}

func (body groupPatch) nullable() map[string]nullable {
	fields := body.catalogPatch.nullable()
	fields["self_service_password_reset"] = body.SelfServicePasswordReset
	return fields
}

func (a *API) patchUser(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	revision, ok := requireIfMatch(w, r, "user")
	if !ok {
		return
	}
	var body userPatch
	if !decodeJSON(w, r, mergePatchMediaType, &body) || !rejectNulls(w, r, map[string]nullable{"display_name": body.DisplayName, "status": body.Status,
		"home_directory": body.HomeDirectory, "login_shell": body.LoginShell, "domain": body.Domain}) {
		return
	}
	v, err := a.app.PatchUser(r.Context(), application.UserPatch{Username: r.PathValue("username"), DisplayName: value(body.DisplayName), Email: value(body.Email),
		Surname: value(body.Surname), HomeDirectory: value(body.HomeDirectory), LoginShell: value(body.LoginShell),
		Status: value(body.Status), Domain: value(body.Domain), ExpectedRevision: revision})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag("user", v.Revision))
	writeJSON(w, http.StatusOK, userOut(v))
}
func (a *API) patchGroup(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	revision, ok := requireIfMatch(w, r, "group")
	if !ok {
		return
	}
	var body groupPatch
	if !decodeJSON(w, r, mergePatchMediaType, &body) || !rejectNulls(w, r, body.nullable()) {
		return
	}
	v, err := a.app.PatchGroup(r.Context(), application.GroupPatch{Name: r.PathValue("group"), DisplayName: value(body.DisplayName), Description: value(body.Description),
		Status: value(body.Status), Domain: value(body.Domain), Requestable: value(body.Requestable), ApprovalsRequired: value(body.ApprovalsRequired),
		DirectAdd: value(body.DirectAdd), SelfServicePasswordReset: value(body.SelfServicePasswordReset), TimeLimit: body.limit(), ExpectedRevision: revision})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag("group", v.Revision))
	writeJSON(w, http.StatusOK, groupOut(v))
}
func (a *API) patchRole(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	revision, ok := requireIfMatch(w, r, "role")
	if !ok {
		return
	}
	var body catalogPatch
	if !decodeJSON(w, r, mergePatchMediaType, &body) || !rejectNulls(w, r, body.nullable()) {
		return
	}
	v, err := a.app.PatchRole(r.Context(), application.RolePatch{Name: r.PathValue("role"), DisplayName: value(body.DisplayName), Description: value(body.Description),
		Status: value(body.Status), Domain: value(body.Domain), Requestable: value(body.Requestable), ApprovalsRequired: value(body.ApprovalsRequired),
		DirectAdd: value(body.DirectAdd), TimeLimit: body.limit(), ExpectedRevision: revision})
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("ETag", etag("role", v.Revision))
	writeJSON(w, http.StatusOK, roleOut(v))
}

// value is a present field's value, or nil when the field was absent.
func value[T any](field optional[T]) *T {
	if !field.Present {
		return nil
	}
	return &field.Value
}

type nullable interface{ null() bool }

func rejectNulls(w http.ResponseWriter, r *http.Request, values map[string]nullable) bool {
	for field, value := range values {
		if value.null() {
			writeProblem(w, r, http.StatusUnprocessableEntity, "invalid-field", "Invalid field", field+" cannot be null.", []fieldProblem{{Code: "null-not-allowed", Pointer: "/" + field, Detail: "This field cannot be null."}})
			return false
		}
	}
	return true
}

type pageToken struct {
	Scope string `json:"scope"`
	After string `json:"after"`
}

// parsePage reads page_size and page_token, and allows only the extra query
// parameters named, once each.
func parsePage(w http.ResponseWriter, r *http.Request, scope string, extra ...string) (application.Page, bool) {
	query := r.URL.Query()
	for key, values := range query {
		if (key != "page_size" && key != "page_token" && !slices.Contains(extra, key)) || len(values) != 1 {
			writeProblem(w, r, http.StatusBadRequest, "invalid-query", "Invalid query", "Only page_size, page_token, and the parameters this collection defines are allowed, once each.", nil)
			return application.Page{}, false
		}
	}
	limit := defaultPageSize
	if raw := query.Get("page_size"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > maximumPageSize {
			writeProblem(w, r, http.StatusBadRequest, "invalid-page-size", "Invalid page size", "page_size must be an integer from 1 through 200.", nil)
			return application.Page{}, false
		}
		limit = value
	}
	after := ""
	if token := query.Get("page_token"); token != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(token)
		var value pageToken
		if err != nil || json.Unmarshal(decoded, &value) != nil || value.Scope != scope || validatePageCursor(scope, value.After) != nil {
			writeProblem(w, r, http.StatusBadRequest, "invalid-page-token", "Invalid page token", "page_token is malformed or incompatible with this collection.", nil)
			return application.Page{}, false
		}
		after = value.After
	}
	return application.Page{After: after, Limit: limit}, true
}

func validatePageCursor(scope, value string) error {
	switch scope {
	case "groups":
		return application.ValidateCatalogPath("page_token", value, "group")
	case "roles":
		return application.ValidateCatalogPath("page_token", value, "role")
	default:
		return application.ValidateCanonicalName("page_token", value)
	}
}
func nextPageToken(more bool, last, scope string) any {
	if !more || last == "" {
		return nil
	}
	value, _ := json.Marshal(pageToken{Scope: scope, After: last})
	return base64.RawURLEncoding.EncodeToString(value)
}
func requireIdempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	key := r.Header.Get("Idempotency-Key")
	if key == "" {
		writeProblem(w, r, http.StatusBadRequest, "missing-idempotency-key", "Missing idempotency key", "Idempotency-Key is required for create requests.", nil)
		return "", false
	}
	if !idempotencyKeyPattern.MatchString(key) {
		writeProblem(w, r, http.StatusBadRequest, "invalid-idempotency-key", "Invalid idempotency key", "Idempotency-Key must be 1-255 visible letters, digits, dots, underscores, colons, slashes, or hyphens.", nil)
		return "", false
	}
	return key, true
}
func requestHash(value any) string {
	data, _ := json.Marshal(value)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func requireResourceType(w http.ResponseWriter, r *http.Request, got, want string) bool {
	if got == want {
		return true
	}
	detail := "type must be " + want + " for this collection."
	writeProblem(w, r, http.StatusUnprocessableEntity, "resource-type-mismatch", "Resource type mismatch", detail, []fieldProblem{{Code: "resource-type-mismatch", Pointer: "/type", Detail: detail}})
	return false
}
