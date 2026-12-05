package httpapi

import (
	"net/http"
	"time"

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
	values := make([]memberJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, memberJSON{UID: value.OtherID, Username: value.OtherName, EndsOn: endOut(value.EndsOn)})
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
	values := make([]memberJSON, 0, len(result.Values))
	for _, value := range result.Values {
		values = append(values, memberJSON{UID: value.OtherID, Username: value.OtherName, EndsOn: endOut(value.EndsOn)})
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
	if !requireNoQuery(w, r) || !add && !requireEmptyBody(w, r) {
		return
	}
	cmd := application.UserGroupNameCommand{Username: r.PathValue("username"), GroupName: r.PathValue("group")}
	var result application.RelationshipResult
	var err error
	if add {
		chosen, end, ok := a.readLinkEnd(w, r)
		if !ok {
			return
		}
		cmd.EndsOn = end
		result, err = a.app.AddUserToGroupByName(r.Context(), cmd)
		if err == nil && chosen && result.Status != application.Added {
			err = a.changeEnd(r, "group", cmd.Username, cmd.GroupName, end)
		}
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
	if !requireNoQuery(w, r) || !add && !requireEmptyBody(w, r) {
		return
	}
	cmd := application.UserRoleNameCommand{Username: r.PathValue("username"), RoleName: r.PathValue("role")}
	var result application.RelationshipResult
	var err error
	if add {
		chosen, end, ok := a.readLinkEnd(w, r)
		if !ok {
			return
		}
		cmd.EndsOn = end
		result, err = a.app.AssignRoleToUserByName(r.Context(), cmd)
		if err == nil && chosen && result.Status != application.Added {
			err = a.changeEnd(r, "role", cmd.Username, cmd.RoleName, end)
		}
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

// linkEnd is the optional body of a PUT on a membership or role assignment:
// its last day, or null for no end. Without a body a new one gets the time
// limit from today, and one that exists stays as it is.
type linkEnd struct {
	EndsOn optionalString `json:"ends_on"`
}

// readLinkEnd reads linkEnd, reporting whether it chose an end.
func (a *API) readLinkEnd(w http.ResponseWriter, r *http.Request) (bool, *time.Time, bool) {
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return false, nil, true
	}
	var body linkEnd
	if !decodeJSON(w, r, jsonMediaType, &body) {
		return false, nil, false
	}
	if !body.EndsOn.Present || body.EndsOn.Null {
		return body.EndsOn.Present, nil, true
	}
	day, err := time.Parse(time.DateOnly, body.EndsOn.Value)
	if err != nil {
		a.writeError(w, r, &application.AppError{Kind: application.KindValidation, Field: "ends_on", Message: "ends_on must be a date such as 2027-01-31"})
		return false, nil, false
	}
	return true, &day, true
}

// changeEnd gives existing direct access the chosen last day.
func (a *API) changeEnd(r *http.Request, kind, username, name string, end *time.Time) error {
	user, err := a.app.FindUserByUsername(r.Context(), username)
	if err != nil {
		return err
	}
	targetID := ""
	if kind == "group" {
		group, err := a.app.FindGroupByName(r.Context(), name)
		if err != nil {
			return err
		}
		targetID = group.ID
	} else {
		role, err := a.app.FindRoleByName(r.Context(), name)
		if err != nil {
			return err
		}
		targetID = role.ID
	}
	_, err = a.app.SetAccessEnd(r.Context(), application.AccessEnd{UserID: user.ID, Kind: kind, TargetID: targetID, EndsOn: end})
	return err
}

// memberJSON is an account given a group or role directly, and its last day:
// null for no end.
type memberJSON struct {
	UID      string  `json:"uid"`
	Username string  `json:"username"`
	EndsOn   *string `json:"ends_on"`
}

func endOut(end *time.Time) *string {
	if end == nil {
		return nil
	}
	day := end.Format(time.DateOnly)
	return &day
}
