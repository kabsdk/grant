package httpui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"grant/internal/application"
)

// A domain's page: the way up, and a tab for each kind of thing in it, then
// its owners, delegations and history. It opens on the first tab that holds
// something.

type crumb struct{ Label, URL string }

type domainPage struct {
	application.DomainDetail
	// Parent holds what the viewer may do in the domain above: changing the
	// owners and retiring happen there. For the root domain it is the root.
	Parent map[string]bool
	Head   itemHead
	Crumbs []crumb
	Tab    string
	Base   string
	// The open tab's rows.
	Tree     []treeRow
	Catalog  []application.CatalogRow
	Accounts []application.AccountRow
	Services []application.ServiceRow
	Subs     []application.DomainRow
	Managers []application.Manager
	History  historyData
	Query    string
}

var domainTabs = []string{"groups", "roles", "accounts", "services", "subdomains", "owners", "delegations", "history"}

func (u *UI) domainPageTab(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	detail, err := u.app.GetDomainDetailByID(ctx, r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	d := detail.Domain
	parent := d.ParentID
	if parent == "" {
		parent = application.RootDomainID
	}
	can := u.permissions(r, "domain", d.ID)
	data := domainPage{DomainDetail: detail, Parent: u.permissions(r, "domain", parent), Base: "/domains/" + d.ID, Query: r.URL.Query().Get("q")}

	services, err := u.app.ListServiceRows(ctx, application.ListFilter{})
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	for _, s := range services {
		if s.Domain == d.Path {
			data.Services = append(data.Services, s)
		}
	}
	data.Managers, err = u.app.DomainManagers(ctx, d.Path)
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	activeIn := func(list []application.DomainResource) int {
		n := 0
		for _, x := range list {
			if x.Status != "retired" {
				n++
			}
		}
		return n
	}
	counts := map[string]int{"groups": activeIn(detail.Groups), "roles": activeIn(detail.Roles), "accounts": activeIn(detail.Users),
		"services": len(data.Services), "subdomains": activeIn(subdomainResources(detail.Subdomains)), "owners": len(data.Managers), "delegations": len(detail.Delegations)}
	tab := r.PathValue("tab")
	if tab == "" {
		tab = "owners"
		for _, t := range domainTabs[:5] {
			if counts[t] > 0 {
				tab = t
				break
			}
		}
	}
	data.Tab = tab
	labels := map[string]string{"groups": "Groups", "roles": "Roles", "accounts": "Service accounts", "services": "Services", "subdomains": "Subdomains",
		"owners": "Owners", "delegations": "Delegations", "history": "History"}
	head := itemHead{Kind: "Domain", Title: d.DisplayName, Name: d.Path, Status: d.Status, Builtin: d.Builtin}
	for _, t := range domainTabs {
		c := ""
		if t != "history" {
			c = count(counts[t])
		}
		head.Tabs = append(head.Tabs, tab_(data.Base+"/"+t, labels[t], c, t == tab))
	}
	// Making things here belongs in the domain's More menu; so do retiring and restoring.
	active := d.Status == "active" && d.Path != "ldap"
	if active && can[application.ActionManageDomains] {
		head.More = append(head.More, menuItem{Label: "Create subdomain", Icon: "plus", URL: "/domains/new?parent=" + url.QueryEscape(d.Path)})
	}
	if active && can[application.ActionManageCatalog] {
		head.More = append(head.More, menuItem{Label: "Create group here", Icon: "plus", URL: "/groups/new?domain=" + url.QueryEscape(d.Path)},
			menuItem{Label: "Create role here", Icon: "plus", URL: "/roles/new?domain=" + url.QueryEscape(d.Path)},
			menuItem{Label: "Create service here", Icon: "plus", URL: "/services/new?domain=" + url.QueryEscape(d.Path)})
	}
	if active && can[application.ActionManageUsers] {
		head.More = append(head.More, menuItem{Label: "Create service account here", Icon: "plus", URL: "/users/new?kind=service&domain=" + url.QueryEscape(d.Path)})
	}
	if d.Path != "" && !d.Builtin && data.Parent[application.ActionManageDomains] {
		var item menuItem
		if d.Status == "active" {
			item = menuItem{Label: "Retire…", Icon: "archive", URL: data.Base + "/status", Danger: true}
		} else {
			item = menuItem{Label: "Restore", Icon: "archive", URL: data.Base + "/status", Post: true,
				Fields: map[string]string{"status": "active", "revision": strconv.FormatInt(d.Revision, 10)}}
		}
		item.Line = len(head.More) > 0
		head.More = append(head.More, item)
	}
	if can[application.ActionManageDomains] && d.Status == "active" && !d.Builtin {
		head.EditURL = data.Base + "/edit"
	}
	data.Head = head
	data.Crumbs = []crumb{{"Domains", "/domains"}}
	if d.Path != "" {
		parts := strings.Split(d.Path, "/")
		for i := range parts {
			p := strings.Join(parts[:i], "/")
			label := "Root"
			if p != "" {
				if x, err := u.app.FindDomainByPath(ctx, p); err == nil {
					label = x.DisplayName
				}
			}
			data.Crumbs = append(data.Crumbs, crumb{label, "/domain/" + p})
		}
	}

	switch tab {
	case "groups":
		rows, err := u.app.ListGroupRows(ctx, application.ListFilter{Query: data.Query})
		if err == nil {
			var domains []application.DomainRow
			if domains, err = u.app.ListDomainRows(ctx); err == nil {
				in := map[string][]any{}
				for _, g := range rows {
					in[g.Domain] = append(in[g.Domain], g)
				}
				data.Tree = newDomainTree(domains).layout(d.Path, false, func(p string) []any { return in[p] }, "group", "groups", 0, data.Query != "", true)
			}
		}
		if err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
	case "roles":
		rows, err := u.app.ListRoleRows(ctx, application.ListFilter{})
		if err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
		for _, x := range rows {
			if x.Domain == d.Path {
				data.Catalog = append(data.Catalog, x)
			}
		}
	case "accounts":
		list, err := u.app.ListServiceAccounts(ctx, application.ListFilter{})
		if err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
		for _, a := range list.Rows {
			if a.Domain == d.Path {
				data.Accounts = append(data.Accounts, a)
			}
		}
	case "subdomains":
		rows, err := u.app.ListDomainRows(ctx)
		if err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
		for _, x := range rows {
			if x.Path != d.Path && x.Path != "" && parentOf(x.Path) == d.Path {
				data.Subs = append(data.Subs, x)
			}
		}
	case "history":
		if data.History, err = u.fullHistory(r, "domain", d.ID, d.Path, data.Base); err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
	case "services", "owners", "delegations":
	default:
		u.notFound(w, r)
		return
	}
	u.render(w, r, http.StatusOK, "domain_page", page{Title: d.DisplayName, Data: data, Can: can, Nav: "domains"})
}

func tab_(url, label, count string, on bool) tab {
	return tab{Label: label, URL: url, Count: count, On: on}
}

func parentOf(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[:i]
	}
	return ""
}

func subdomainResources(list []application.Domain) []application.DomainResource {
	out := make([]application.DomainResource, 0, len(list))
	for _, d := range list {
		out = append(out, application.DomainResource{ID: d.ID, Name: d.Path, DisplayName: d.DisplayName, Status: d.Status})
	}
	return out
}
