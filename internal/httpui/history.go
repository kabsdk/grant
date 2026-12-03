package httpui

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"grant/internal/application"
)

type historyEntityView struct {
	application.HistoryEntity
	URL string
}

type historyEventView struct {
	application.HistoryEvent
	Entities []historyEntityView
	// Via describes how the actor authenticated. IssuedBy is set when the
	// actor used an API token that another person created.
	Via      string
	IssuedBy *application.HistoryActor
}

type historyData struct {
	Events  []historyEventView
	FullURL string
	NextURL string
}

type historyPageData struct {
	Heading string
	BackURL string
	History historyData
}

func (u *UI) recentHistory(ctx context.Context, entityType, entityID, fullURL string) (historyData, error) {
	result, err := u.app.ListEntityHistoryPage(ctx, entityType, entityID, application.Page{Limit: 10})
	if err != nil {
		return historyData{}, err
	}
	return historyData{Events: historyEventViews(result.Values), FullURL: fullURL}, nil
}

func historyEventViews(events []application.HistoryEvent) []historyEventView {
	out := make([]historyEventView, 0, len(events))
	for _, event := range events {
		view := historyEventView{HistoryEvent: event}
		view.Via, view.IssuedBy = historyCredential(event)
		for _, entity := range event.Entities {
			view.Entities = append(view.Entities, historyEntityView{HistoryEntity: entity, URL: historyEntityURL(entity)})
		}
		out = append(out, view)
	}
	return out
}

func historyCredential(event application.HistoryEvent) (string, *application.HistoryActor) {
	credential := event.Credential
	if credential == nil {
		return "", nil
	}
	switch credential.Type {
	case "api_token":
		issuedBy := credential.IssuedBy
		if issuedBy != nil && event.Actor != nil && issuedBy.UID == event.Actor.UID {
			issuedBy = nil
		}
		return "API token " + strconv.Quote(credential.Name), issuedBy
	case "web_session":
		return "browser session", nil
	case "account_session":
		return "account session", nil
	case "builtin_password":
		return "password sign-in", nil
	case "ldap_password":
		return "LDAP password sign-in", nil
	case "oidc":
		return "single sign-on", nil
	case "cli":
		return "command line", nil
	default:
		return credential.Type, nil
	}
}

func historyEntityURL(entity application.HistoryEntity) string {
	switch entity.Type {
	case "user":
		return "/users/" + url.PathEscape(entity.UID)
	case "group":
		return "/groups/" + url.PathEscape(entity.UID)
	case "role":
		return "/roles/" + url.PathEscape(entity.UID)
	case "domain":
		return "/domains/" + url.PathEscape(entity.UID)
	case "service":
		return "/services/" + url.PathEscape(entity.UID)
	case "access_request":
		return "/requests/" + url.PathEscape(entity.UID)
	default:
		return ""
	}
}

func (u *UI) renderEntityHistory(w http.ResponseWriter, r *http.Request, entityType, entityID, heading, backURL, baseURL string) {
	result, err := u.app.ListEntityHistoryPage(r.Context(), entityType, entityID, application.Page{
		After: r.URL.Query().Get("after"), Limit: 50,
	})
	if err != nil {
		u.appError(w, r, err, backURL)
		return
	}
	history := historyData{Events: historyEventViews(result.Values)}
	if result.HasMore && len(result.Values) > 0 {
		history.NextURL = baseURL + "?after=" + url.QueryEscape(result.Values[len(result.Values)-1].UID)
	}
	u.render(w, r, http.StatusOK, "history_page", page{
		Title: "History for " + heading,
		Data:  historyPageData{Heading: "History for " + heading, BackURL: backURL, History: history},
	})
}

func (u *UI) userHistory(w http.ResponseWriter, r *http.Request) {
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	base := "/users/" + user.ID
	u.renderEntityHistory(w, r, "user", user.ID, user.Username, base, base+"/history")
}

func (u *UI) groupHistory(w http.ResponseWriter, r *http.Request) {
	group, err := u.app.GetGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	base := "/groups/" + group.ID
	u.renderEntityHistory(w, r, "group", group.ID, group.Name, base, base+"/history")
}

func (u *UI) roleHistory(w http.ResponseWriter, r *http.Request) {
	role, err := u.app.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	base := "/roles/" + role.ID
	u.renderEntityHistory(w, r, "role", role.ID, role.Name, base, base+"/history")
}

func (u *UI) accessRequestHistory(w http.ResponseWriter, r *http.Request) {
	request, err := u.app.FindAccessRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/requests")
		return
	}
	base := "/requests/" + url.PathEscape(request.ID)
	u.renderEntityHistory(w, r, "access_request", request.ID, request.ID, base, base+"/history")
}
