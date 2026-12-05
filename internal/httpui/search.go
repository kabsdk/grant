package httpui

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"grant/internal/application"
)

// The search page and the search window show the same results: the window
// reads them from this page. An empty search offers places and actions.

type searchItem struct {
	URL, Main, Sub, Kind, Icon string
}

type searchGroup struct {
	Label string
	Items []searchItem
	// More counts the hits not shown.
	More int
}

type searchPage struct {
	Query  string
	Groups []searchGroup
}

type place struct {
	label, url, icon string
	// also holds other words people look for it by, such as the names of
	// the buttons that lead there.
	also string
	// need is the action the viewer must have somewhere; admin marks root
	// owners' pages.
	need  string
	admin bool
}

var places = []place{
	{label: "People", url: "/people", icon: "account", also: "users persons reset password unlock"},
	{label: "Service accounts", url: "/service-accounts", icon: "key", also: "bots tokens"},
	{label: "Groups", url: "/groups", icon: "account", also: "add member members"}, {label: "Roles", url: "/roles", icon: "key", also: "add member members"},
	{label: "Services", url: "/services", icon: "send", also: "applications apps"}, {label: "Domains", url: "/domains", icon: "archive", also: "owners delegations"},
	{label: "Requests waiting for me", url: "/requests?view=waiting", icon: "send", also: "approvals approve decide"},
	{label: "All requests", url: "/requests?view=all", icon: "send"},
	{label: "Activity", url: "/activity", icon: "monitor", also: "history log changes sign-ins email", admin: true},
	{label: "Directory sync", url: "/operations/ldap", icon: "monitor", also: "ldap sync now", admin: true},
	{label: "Directory explorer", url: "/operations/ldap/explorer", icon: "monitor", also: "ldap browse entries", admin: true},
	{label: "Password rules", url: "/settings/password-rules", icon: "key", also: "password policy", admin: true},
}

var actions = []place{
	{label: "Request access", url: "/requests/new", icon: "plus", also: "new request ask give"},
	{label: "Add person", url: "/users/new?kind=person", icon: "plus", also: "new user add user create person", need: application.ActionManageUsers},
	{label: "Create service account", url: "/users/new?kind=service", icon: "plus", also: "new service account bot", need: application.ActionManageUsers},
	{label: "Create group", url: "/groups/new", icon: "plus", also: "new group", need: application.ActionManageCatalog},
	{label: "Create role", url: "/roles/new", icon: "plus", also: "new role", need: application.ActionManageCatalog},
	{label: "Create service", url: "/services/new", icon: "plus", also: "new service", need: application.ActionManageCatalog},
	{label: "Create domain", url: "/domains/new", icon: "plus", also: "new domain", need: application.ActionManageDomains},
}

func (u *UI) search(w http.ResponseWriter, r *http.Request) {
	identity, ok := uiIdentity(r.Context())
	if !ok {
		u.redirectToLogin(w, r)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	data := searchPage{Query: q}
	allowed := func(p place) bool {
		return (!p.admin || identity.IsAdmin) && (p.need == "" || identity.Anywhere[p.need])
	}
	pick := func(list []place) []searchItem {
		var out []searchItem
		for _, p := range list {
			if allowed(p) && (q == "" || strings.Contains(strings.ToLower(p.label+" "+p.also), strings.ToLower(q))) {
				out = append(out, searchItem{URL: p.url, Main: p.label, Icon: p.icon})
			}
		}
		return out
	}
	if q != "" {
		answers, err := u.app.Answers(r.Context(), q)
		if err != nil {
			u.appError(w, r, err, "/")
			return
		}
		var items []searchItem
		for _, a := range answers {
			kind := map[string]string{"yes": "Has it", "no": "Doesn't have it", "off": "Has nothing"}[a.Has]
			// Each answer opens what comes next: how they have it, the
			// request waiting for it, or a request for it filled in.
			link := "/users/" + url.PathEscape(a.Username) + "/access"
			switch {
			case a.Has == "off":
				link = "/users/" + url.PathEscape(a.Username)
			case a.PendingRequest != "":
				link = "/requests/" + url.PathEscape(a.PendingRequest)
			case a.Requestable:
				link = "/requests/new?subject=" + url.QueryEscape(a.Username) + "&target=" + url.QueryEscape(a.Target)
			case a.Has == "yes" && a.TargetType == "group":
				link += "?view=every&q=" + url.QueryEscape(a.Target)
			}
			items = append(items, searchItem{URL: link, Main: a.DisplayName + " › " + a.Target, Sub: a.How, Kind: kind})
		}
		if len(items) > 0 {
			data.Groups = append(data.Groups, searchGroup{Label: "Answer", Items: items})
		}
	}
	// What can be done comes first: with nothing typed, the places mostly
	// repeat the menu.
	if acts := pick(actions); len(acts) > 0 {
		data.Groups = append(data.Groups, searchGroup{Label: "Actions", Items: acts})
	}
	if q != "" {
		hits, total, err := u.app.Search(r.Context(), q, 8)
		if err != nil {
			u.appError(w, r, err, "/")
			return
		}
		var items []searchItem
		for _, h := range hits {
			item := searchItem{Main: h.Main, Sub: h.Sub}
			switch h.Kind {
			case "person":
				item.URL, item.Kind = "/users/"+url.PathEscape(h.Name), "Person"
			case "service_account":
				item.URL, item.Kind = "/users/"+url.PathEscape(h.Name), "Service account"
			case "group":
				item.URL, item.Kind = "/groups/"+url.PathEscape(h.Name), "Group"
			case "role":
				item.URL, item.Kind = "/roles/"+url.PathEscape(h.Name), "Role"
			case "domain":
				item.URL, item.Kind = "/domains/"+url.PathEscape(h.Name), "Domain"
			case "service":
				item.URL, item.Kind = "/services/"+url.PathEscape(h.Name), "Service"
			}
			items = append(items, item)
		}
		if len(items) > 0 {
			data.Groups = append(data.Groups, searchGroup{Label: "Items", Items: items, More: total - len(items)})
		}
	}
	if go_ := pick(places); len(go_) > 0 {
		data.Groups = append(data.Groups, searchGroup{Label: "Go to", Items: go_})
	}
	u.render(w, r, http.StatusOK, "search", page{Title: "Search", Data: data})
}

// suggest answers a name field's suggestions as JSON: {items: [{v, l}], total}.
func (u *UI) suggest(w http.ResponseWriter, r *http.Request) {
	if _, ok := uiIdentity(r.Context()); !ok {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	items, total, err := u.app.Suggest(r.Context(), r.URL.Query().Get("kind"), r.URL.Query().Get("q"), 20)
	if err != nil {
		http.Error(w, errorMessage(err), statusFor(err))
		return
	}
	if items == nil {
		items = []application.Suggestion{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"items": items, "total": total})
}
