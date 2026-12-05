package httpapi

import (
	"context"
	"encoding/json"
	"log"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/groups"
	"grant/internal/identity"
	"grant/internal/roles"
)

const (
	jsonMediaType       = "application/json"
	mergePatchMediaType = "application/merge-patch+json"
	problemMediaType    = "application/problem+json"
	maxRequestBytes     = 64 << 10
	defaultPageSize     = 50
	maximumPageSize     = 200
)

type API struct {
	app *application.Service
	// routes is every path and the methods it allows, as registered; the
	// OpenAPI contract test compares it with the specification.
	routes map[string]string
}

type principalContextKey struct{}

func New(app *application.Service) http.Handler {
	a := &API{app: app}
	mux := a.register()
	handler := http.Handler(mux)
	if app != nil {
		handler = a.authenticate(handler)
	}
	return headers(handler)
}

func (a *API) register() *http.ServeMux {
	mux := http.NewServeMux()
	a.routes = map[string]string{}
	a.route(mux, "/api/v1/health", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.health})
	a.route(mux, "/api/v1/ready", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.ready})
	a.route(mux, "/api/v1/metrics", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.metrics})
	a.route(mux, "/api/v1/users", "GET, HEAD, POST", map[string]http.HandlerFunc{http.MethodGet: a.listUsers, http.MethodPost: a.createUser})
	a.route(mux, "/api/v1/users/{username}", "GET, HEAD, PATCH", map[string]http.HandlerFunc{http.MethodGet: a.getUser, http.MethodPatch: a.patchUser})
	a.route(mux, "/api/v1/users/{username}/effective-roles", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.userEffectiveRoles})
	a.route(mux, "/api/v1/users/{username}/effective-groups", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.userEffectiveGroups})
	a.route(mux, "/api/v1/users/{username}/owned-domains", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.listOwnedDomains})
	a.route(mux, "/api/v1/users/{username}/owned-domains/{domain...}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putOwnedDomain, http.MethodDelete: a.deleteOwnedDomain})
	a.route(mux, "/api/v1/users/{username}/history", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.userHistory})
	a.route(mux, "/api/v1/users/{username}/service-password", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.getServicePassword})
	a.route(mux, "/api/v1/users/{username}/service-password/reveal", "POST", map[string]http.HandlerFunc{http.MethodPost: a.revealServicePassword})
	a.route(mux, "/api/v1/users/{username}/service-password/changes", "POST", map[string]http.HandlerFunc{http.MethodPost: a.changeServicePassword})
	a.route(mux, "/api/v1/users/{username}/password-resets", "POST", map[string]http.HandlerFunc{http.MethodPost: a.sendPasswordReset})
	a.route(mux, "/api/v1/users/{username}/reset-links", "POST", map[string]http.HandlerFunc{http.MethodPost: a.makeResetLink})
	a.route(mux, "/api/v1/users/{username}/email-verifications", "POST", map[string]http.HandlerFunc{http.MethodPost: a.sendEmailVerification})

	a.route(mux, "/api/v1/domains", "GET, HEAD, POST", map[string]http.HandlerFunc{http.MethodGet: a.listDomains, http.MethodPost: a.createDomain})
	a.route(mux, "/api/v1/domains/{domain...}", "GET, HEAD, PATCH", map[string]http.HandlerFunc{http.MethodGet: a.getDomain, http.MethodPatch: a.patchDomain})

	a.route(mux, "/api/v1/groups", "GET, HEAD, POST", map[string]http.HandlerFunc{http.MethodGet: a.listGroups, http.MethodPost: a.createGroup})
	a.route(mux, "/api/v1/groups/{group}", "GET, HEAD, PATCH", map[string]http.HandlerFunc{http.MethodGet: a.getGroup, http.MethodPatch: a.patchGroup})
	a.route(mux, "/api/v1/groups/{group}/memberships", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.listGroupMemberships})
	a.route(mux, "/api/v1/groups/{group}/memberships/{username}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putGroupMembership, http.MethodDelete: a.deleteGroupMembership})
	a.route(mux, "/api/v1/groups/{group}/granted-groups", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.listGroupGrants})
	a.route(mux, "/api/v1/groups/{group}/granted-groups/{granted_group}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putGroupGrant, http.MethodDelete: a.deleteGroupGrant})
	a.route(mux, "/api/v1/groups/{group}/history", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.groupHistory})

	a.route(mux, "/api/v1/roles", "GET, HEAD, POST", map[string]http.HandlerFunc{http.MethodGet: a.listRoles, http.MethodPost: a.createRole})
	a.route(mux, "/api/v1/roles/{role}", "GET, HEAD, PATCH", map[string]http.HandlerFunc{http.MethodGet: a.getRole, http.MethodPatch: a.patchRole})
	a.route(mux, "/api/v1/roles/{role}/assignments", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.listRoleAssignments})
	a.route(mux, "/api/v1/roles/{role}/assignments/{username}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putRoleAssignment, http.MethodDelete: a.deleteRoleAssignment})
	a.route(mux, "/api/v1/roles/{role}/granted-groups", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.listGrantedGroups})
	a.route(mux, "/api/v1/roles/{role}/granted-groups/{granted_group}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putGrantedGroup, http.MethodDelete: a.deleteGrantedGroup})
	a.route(mux, "/api/v1/roles/{role}/history", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.roleHistory})

	a.route(mux, "/api/v1/password-rules", "GET, HEAD, PATCH", map[string]http.HandlerFunc{http.MethodGet: a.getPasswordRules, http.MethodPatch: a.patchPasswordRules})

	a.route(mux, "/api/v1/services", "GET, HEAD, POST", map[string]http.HandlerFunc{http.MethodGet: a.listServices, http.MethodPost: a.createService})
	a.route(mux, "/api/v1/services/{service}", "GET, HEAD, PATCH", map[string]http.HandlerFunc{http.MethodGet: a.getService, http.MethodPatch: a.patchService})
	a.route(mux, "/api/v1/services/{service}/roles/{role}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putServiceRole, http.MethodDelete: a.deleteServiceRole})
	a.route(mux, "/api/v1/services/{service}/audience/{group}", "PUT, DELETE", map[string]http.HandlerFunc{http.MethodPut: a.putServiceAudience, http.MethodDelete: a.deleteServiceAudience})
	a.route(mux, "/api/v1/services/{service}/history", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.serviceHistory})

	a.route(mux, "/api/v1/delegations", "POST", map[string]http.HandlerFunc{http.MethodPost: a.createDelegation})
	a.route(mux, "/api/v1/delegations/{delegation}", "GET, HEAD, DELETE", map[string]http.HandlerFunc{http.MethodGet: a.getDelegation, http.MethodDelete: a.endDelegation})
	a.route(mux, "/api/v1/delegations/{delegation}/history", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.delegationHistory})
	a.route(mux, "/api/v1/impact", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.impact})

	a.route(mux, "/api/v1/access-requests", "GET, HEAD, POST", map[string]http.HandlerFunc{http.MethodGet: a.listAccessRequests, http.MethodPost: a.createAccessRequest})
	a.route(mux, "/api/v1/access-requests/{request_id}", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.getAccessRequest})
	a.route(mux, "/api/v1/access-requests/{request_id}/decisions", "POST", map[string]http.HandlerFunc{http.MethodPost: a.decideAccessRequest})
	a.route(mux, "/api/v1/access-requests/{request_id}/cancellation", "POST", map[string]http.HandlerFunc{http.MethodPost: a.cancelAccessRequest})
	a.route(mux, "/api/v1/access-requests/{request_id}/history", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.accessRequestHistory})
	a.route(mux, "/api/v1/audit-events", "GET, HEAD", map[string]http.HandlerFunc{http.MethodGet: a.auditHistory})

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeProblem(w, r, http.StatusNotFound, "not-found", "Resource not found", "The requested API resource does not exist.", nil)
	})
	return mux
}

func principal(ctx context.Context) (application.Principal, bool) {
	value, ok := ctx.Value(principalContextKey{}).(application.Principal)
	return value, ok
}

func (a *API) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(change.WithSource(r.Context(), "api"))
		if r.URL.Path == "/api/v1/health" || r.URL.Path == "/api/v1/ready" || r.URL.Path == "/api/v1/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		parts := strings.Fields(r.Header.Get("Authorization"))
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeAuthenticationRequired(w, r)
			return
		}
		actor, err := a.app.AuthenticateAPIToken(r.Context(), parts[1])
		if err != nil {
			if application.IsKind(err, application.KindUnauthorized) {
				writeAuthenticationRequired(w, r)
				return
			}
			a.writeError(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), principalContextKey{}, actor)
		ctx = change.WithActor(ctx, actor.UserID)
		ctx = change.WithCredential(ctx, "api_token", actor.CredentialID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeAuthenticationRequired(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="grant"`)
	writeProblem(w, r, http.StatusUnauthorized, "authentication-required", "Authentication required", "A valid bearer token is required.", nil)
}

func (a *API) route(mux *http.ServeMux, path, allow string, handlers map[string]http.HandlerFunc) {
	a.routes[path] = allow
	for method, handler := range handlers {
		mux.HandleFunc(method+" "+path, handler)
	}
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		writeProblem(w, r, http.StatusMethodNotAllowed, "method-not-allowed", "Method not allowed", "The target resource does not support this HTTP method.", nil)
	})
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		if r.Method == http.MethodPatch {
			w.Header().Set("Accept-Patch", mergePatchMediaType)
		}
		if r.URL.Path != "/api/v1/metrics" && !acceptsJSON(r.Header.Get("Accept")) {
			writeProblem(w, r, http.StatusNotAcceptable, "not-acceptable", "Not acceptable", "This endpoint only produces JSON.", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func acceptsJSON(value string) bool {
	if strings.TrimSpace(value) == "" {
		return true
	}
	for _, part := range strings.Split(value, ",") {
		mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err != nil {
			continue
		}
		quality := 1.0
		if raw := params["q"]; raw != "" {
			quality, err = strconv.ParseFloat(raw, 64)
		}
		if err == nil && quality > 0 && (mediaType == "*/*" || mediaType == "application/*" || mediaType == jsonMediaType) {
			return true
		}
	}
	return false
}

type userJSON struct {
	Type        string `json:"type"`
	UID         string `json:"uid"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	// Email, UIDNumber, HomeDirectory and LoginShell are null for a person
	// whose details the caller may not read.
	Email         *string   `json:"email"`
	Status        string    `json:"status"`
	Revision      int64     `json:"revision"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Kind          string    `json:"kind"`
	Surname       string    `json:"surname"`
	UIDNumber     *int      `json:"uid_number"`
	HomeDirectory *string   `json:"home_directory"`
	LoginShell    *string   `json:"login_shell"`
	// Domain is null for people, who belong to no domain.
	Domain *string `json:"domain"`
}

// requestSettingsJSON says how a group or role takes requests.
type requestSettingsJSON struct {
	Requestable       bool `json:"requestable"`
	ApprovalsRequired int  `json:"approvals_required"`
	DirectAdd         bool `json:"direct_add"`
	// TimeLimit is the longest it is given for, such as "3m"; null for no limit.
	TimeLimit *string `json:"time_limit"`
}

func limitOut(limit string) *string {
	if limit == "" {
		return nil
	}
	return &limit
}

type groupJSON struct {
	Type        string    `json:"type"`
	UID         string    `json:"uid"`
	Name        string    `json:"name"`
	Domain      string    `json:"domain"`
	DisplayName string    `json:"display_name"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	Revision    int64     `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	GIDNumber   int       `json:"gid_number"`
	Builtin     bool      `json:"builtin"`
	Protected   bool      `json:"protected"`
	requestSettingsJSON
	// SelfServicePasswordReset is false when the group turns Forgot password
	// off for its members.
	SelfServicePasswordReset bool `json:"self_service_password_reset"`
}

type roleJSON struct {
	Type        string    `json:"type"`
	UID         string    `json:"uid"`
	Name        string    `json:"name"`
	Domain      string    `json:"domain"`
	DisplayName string    `json:"display_name"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	Revision    int64     `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Builtin     bool      `json:"builtin"`
	requestSettingsJSON
}
type namedRefJSON struct {
	UID  string `json:"uid"`
	Name string `json:"name"`
}
type pathNodeJSON struct {
	Type string `json:"type"`
	Name string `json:"name"`
}
type accessJSON struct {
	UID    string         `json:"uid"`
	Name   string         `json:"name"`
	Direct bool           `json:"direct"`
	Path   []pathNodeJSON `json:"path"`
}

func userOut(v identity.User) userJSON {
	var email, home, shell *string
	var uidNumber *int
	if !v.Withheld {
		email, home, shell = &v.Email, &v.HomeDirectory, &v.LoginShell
		// The break-glass account has no UID number; it is never a
		// directory account.
		if !v.IsBreakGlass() {
			uidNumber = &v.UIDNumber
		}
	}
	var domain *string
	if v.Kind == application.UserKindService {
		domain = &v.Domain
	}
	return userJSON{"user", v.ID, v.Username, v.DisplayName, email, v.Status, v.Revision, v.CreatedAt, v.UpdatedAt,
		v.Kind, v.Surname, uidNumber, home, shell, domain}
}
func groupOut(v groups.Group) groupJSON {
	return groupJSON{"group", v.ID, v.Name, v.Domain, v.DisplayName, v.Description, v.Status, v.Revision, v.CreatedAt, v.UpdatedAt,
		v.GIDNumber, v.Builtin, v.Protected, requestSettingsJSON{v.Requestable, v.ApprovalsRequired, v.DirectAdd, limitOut(v.TimeLimit)}, v.SelfServicePasswordReset}
}
func roleOut(v roles.Role) roleJSON {
	return roleJSON{"role", v.ID, v.Name, v.Domain, v.DisplayName, v.Description, v.Status, v.Revision, v.CreatedAt, v.UpdatedAt,
		v.Builtin, requestSettingsJSON{v.Requestable, v.ApprovalsRequired, v.DirectAdd, limitOut(v.TimeLimit)}}
}

func escapedCatalogPath(value string) string { return url.PathEscape(value) }
func accessOut(values []application.AccessPath) []accessJSON {
	out := make([]accessJSON, 0, len(values))
	for _, value := range values {
		path := make([]pathNodeJSON, 0, len(value.Path))
		for i, name := range value.Path {
			kind := "unknown"
			if i < len(value.PathTypes) {
				kind = value.PathTypes[i]
			}
			path = append(path, pathNodeJSON{Type: kind, Name: name})
		}
		out = append(out, accessJSON{UID: value.ID, Name: value.Name, Direct: value.Direct, Path: path})
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", jsonMediaType+"; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("encode API response: %v", err)
	}
}
