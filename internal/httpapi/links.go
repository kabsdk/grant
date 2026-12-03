package httpapi

import (
	"net/http"

	"grant/internal/application"
)

func (a *API) userEffectiveRoles(w http.ResponseWriter, r *http.Request) {
	a.userEffectiveAccess(w, r, "roles")
}

func (a *API) userEffectiveGroups(w http.ResponseWriter, r *http.Request) {
	a.userEffectiveAccess(w, r, "groups")
}

func (a *API) userEffectiveAccess(w http.ResponseWriter, r *http.Request, kind string) {
	page, ok := parsePage(w, r, r.URL.Path)
	if !ok {
		return
	}
	v, err := a.app.FindUserByUsername(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	result, err := a.app.ResolveUserAccessPage(r.Context(), v.ID, kind, page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	last := ""
	if len(result.Values) > 0 {
		last = result.Values[len(result.Values)-1].Name
	}
	writeJSON(w, http.StatusOK, map[string]any{kind: accessOut(result.Values), "next_page_token": nextPageToken(result.HasMore, last, r.URL.Path)})
}

func (a *API) listGroupMemberships(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, r.URL.Path)
	if !ok {
		return
	}
	result, err := a.app.ListGroupMemberships(r.Context(), r.PathValue("group"), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]userRefJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, userRefJSON{UID: value.OtherID, Username: value.OtherName})
	}
	last := ""
	if len(values) > 0 {
		last = values[len(values)-1].Username
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": values, "next_page_token": nextPageToken(result.HasMore, last, r.URL.Path)})
}

func (a *API) listGroupGrants(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, r.URL.Path)
	if !ok {
		return
	}
	result, err := a.app.ListGroupGrants(r.Context(), r.PathValue("group"), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]namedRefJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, namedRefJSON{UID: value.OtherID, Name: value.OtherName})
	}
	last := ""
	if len(values) > 0 {
		last = values[len(values)-1].Name
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": values, "next_page_token": nextPageToken(result.HasMore, last, r.URL.Path)})
}

func (a *API) listRoleAssignments(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, r.URL.Path)
	if !ok {
		return
	}
	result, err := a.app.ListRoleAssignments(r.Context(), r.PathValue("role"), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]userRefJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, userRefJSON{UID: value.OtherID, Username: value.OtherName})
	}
	last := ""
	if len(values) > 0 {
		last = values[len(values)-1].Username
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": values, "next_page_token": nextPageToken(result.HasMore, last, r.URL.Path)})
}

func (a *API) listGrantedGroups(w http.ResponseWriter, r *http.Request) {
	page, ok := parsePage(w, r, r.URL.Path)
	if !ok {
		return
	}
	result, err := a.app.ListGrantedGroups(r.Context(), r.PathValue("role"), page)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	values := make([]namedRefJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, namedRefJSON{UID: value.OtherID, Name: value.OtherName})
	}
	last := ""
	if len(values) > 0 {
		last = values[len(values)-1].Name
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": values, "next_page_token": nextPageToken(result.HasMore, last, r.URL.Path)})
}

func (a *API) putGroupMembership(w http.ResponseWriter, r *http.Request) {
	a.groupMembership(w, r, true)
}
func (a *API) deleteGroupMembership(w http.ResponseWriter, r *http.Request) {
	a.groupMembership(w, r, false)
}
func (a *API) groupMembership(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	cmd := application.UserGroupNameCommand{Username: r.PathValue("username"), GroupName: r.PathValue("group")}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = a.app.AddUserToGroupByName(r.Context(), cmd)
	} else {
		result, err = a.app.RemoveUserFromGroupByName(r.Context(), cmd)
	}
	a.writeLinkResult(w, r, add, result, err)
}

func (a *API) putGroupGrant(w http.ResponseWriter, r *http.Request)    { a.groupGrant(w, r, true) }
func (a *API) deleteGroupGrant(w http.ResponseWriter, r *http.Request) { a.groupGrant(w, r, false) }
func (a *API) groupGrant(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	cmd := application.GroupGrantNameCommand{GroupName: r.PathValue("group"), GrantedGroupName: r.PathValue("granted_group")}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = a.app.AddGroupGrantByName(r.Context(), cmd)
	} else {
		result, err = a.app.RemoveGroupGrantByName(r.Context(), cmd)
	}
	a.writeLinkResult(w, r, add, result, err)
}

func (a *API) putRoleAssignment(w http.ResponseWriter, r *http.Request) {
	a.roleAssignment(w, r, true)
}
func (a *API) deleteRoleAssignment(w http.ResponseWriter, r *http.Request) {
	a.roleAssignment(w, r, false)
}
func (a *API) roleAssignment(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	cmd := application.UserRoleNameCommand{Username: r.PathValue("username"), RoleName: r.PathValue("role")}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = a.app.AssignRoleToUserByName(r.Context(), cmd)
	} else {
		result, err = a.app.RemoveRoleFromUserByName(r.Context(), cmd)
	}
	a.writeLinkResult(w, r, add, result, err)
}

func (a *API) putGrantedGroup(w http.ResponseWriter, r *http.Request)    { a.grantedGroup(w, r, true) }
func (a *API) deleteGrantedGroup(w http.ResponseWriter, r *http.Request) { a.grantedGroup(w, r, false) }
func (a *API) grantedGroup(w http.ResponseWriter, r *http.Request, add bool) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	cmd := application.RoleGroupNameCommand{RoleName: r.PathValue("role"), GroupName: r.PathValue("granted_group")}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = a.app.AddRoleGroupGrantByName(r.Context(), cmd)
	} else {
		result, err = a.app.RemoveRoleGroupGrantByName(r.Context(), cmd)
	}
	a.writeLinkResult(w, r, add, result, err)
}

func (a *API) writeLinkResult(w http.ResponseWriter, r *http.Request, add bool, result application.RelationshipResult, err error) {
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	if add && result.Status == application.Added {
		w.Header().Set("Location", r.URL.Path)
		w.WriteHeader(http.StatusCreated)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
