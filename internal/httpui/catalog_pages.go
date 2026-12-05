package httpui

import (
	"net/http"
	"net/url"
	"sort"

	"grant/internal/application"
	"grant/internal/groups"
	"grant/internal/roles"
)

// The pages of a group and a role. Tabs: Overview, Members (who has it and
// how), Access (what it gives, and what gives it), History and Settings.

const memberPage = 50

// catalogPage is the shared part of a group's and a role's page.
type catalogPage struct {
	Head      itemHead
	Tab, Base string
	// The object's ID for forms, its name and settings.
	ID, Name, Domain, DomainID, DomainName, Description string
	Requestable, DirectAdd, Builtin                     bool
	ApprovalsRequired                                   int
	// Fixed is a built-in group or role, or g_ldap_reader: its settings
	// never change, though g_ldap_reader's members do.
	Fixed bool
	// TimeLimit is the longest anyone may have it directly or through a
	// request; Longer are the groups and roles that give it for longer.
	TimeLimit string
	Longer    []application.Giver
	// HowLong is the choice of how long a new member has it.
	HowLong howLongData
	// Members: holders of the open page, the filter, and paging.
	Holders application.HolderPage
	Query   string
	Direct  bool
	Pager   pager
	// Access: what it gives, what gives it, and counts for the overview.
	Gives, GivenBy               []giveNode
	GivesAll, GivesDirect, Given int
	// Settings: who manages it.
	Managers []application.Manager
	History  historyData
}

type groupPage struct {
	catalogPage
	Group groups.Group
}

type rolePage struct {
	catalogPage
	Role        roles.Role
	Services    []application.ServiceRow
	Delegations []application.Delegation
}

// descendants counts the groups below name, each once.
func descendants(inc application.Inclusions, kids []string, seen map[string]bool) int {
	for _, k := range kids {
		if !seen[k] {
			seen[k] = true
			descendants(inc, inc.GroupIncludes[k], seen)
		}
	}
	return len(seen)
}

// givers lays out what gives a group, upward: the roles and groups that give
// it, and what gives those.
func givers(inc application.Inclusions, idx map[string]application.CatalogEntry, name string) []giveNode {
	byRole := map[string][]string{}
	byGroup := map[string][]string{}
	for role, list := range inc.RoleGives {
		for _, g := range list {
			byRole[g] = append(byRole[g], role)
		}
	}
	for group, list := range inc.GroupIncludes {
		for _, g := range list {
			byGroup[g] = append(byGroup[g], group)
		}
	}
	var out []giveNode
	var walk func(name string, depth int, parent string, seen map[string]bool)
	walk = func(name string, depth int, parent string, seen map[string]bool) {
		roles, groups := byRole[name], byGroup[name]
		sort.Strings(roles)
		sort.Strings(groups)
		for _, r := range roles {
			out = append(out, giveNode{Role: true, Name: r, Entry: idx["r:"+r], Depth: depth, Parent: parent, Key: parent + "/r" + r, Open: true})
		}
		for _, g := range groups {
			if seen[g] {
				continue
			}
			seen[g] = true
			key := parent + "/" + g
			n := len(byRole[g]) + len(byGroup[g])
			out = append(out, giveNode{Name: g, Entry: idx["g:"+g], Depth: depth, Parent: parent, Key: key, Kids: n, Open: n > 0})
			walk(g, depth+1, key, seen)
		}
	}
	walk(name, 0, "", map[string]bool{name: true})
	return out
}

// loadCatalogTab fills what the open tab needs.
func (u *UI) loadCatalogTab(r *http.Request, p *catalogPage, kind string, members func(application.HolderFilter) (application.HolderPage, error), gives []string) error {
	ctx := r.Context()
	inc, err := u.app.ListInclusions(ctx)
	if err != nil {
		return err
	}
	idx, err := u.app.CatalogIndex(ctx)
	if err != nil {
		return err
	}
	p.GivesDirect = len(gives)
	p.GivesAll = descendants(inc, gives, map[string]bool{})
	if kind == "group" {
		p.Given = len(givers(inc, idx, p.Name))
	}
	if d, err := u.app.FindDomainByPath(ctx, p.Domain); err == nil {
		p.DomainID, p.DomainName = d.ID, d.DisplayName
	}
	p.HowLong = howLongChoice(p.TimeLimit, nil, false)
	if kind == "group" && (p.Tab == "" || p.Tab == "settings") {
		if p.Longer, err = u.app.LongerGivers(ctx, p.ID, p.TimeLimit); err != nil {
			return err
		}
	}
	q := r.URL.Query()
	f := application.HolderFilter{Limit: memberPage}
	if p.Tab == "members" {
		p.Query, p.Direct = q.Get("q"), q.Get("view") == "direct"
		f = application.HolderFilter{Query: p.Query, Direct: p.Direct, Offset: pageNumber(r) * memberPage, Limit: memberPage}
	}
	if p.Holders, err = members(f); err != nil {
		return err
	}
	switch p.Tab {
	case "members":
		total := p.Holders.Total
		if p.Direct {
			total = p.Holders.Direct
		}
		p.Pager = newPagerSized(r, pageNumber(r), total, memberPage)
	case "access":
		var roots []string
		for _, g := range gives {
			roots = append(roots, "g:"+g)
		}
		p.Gives = giveTree(roots, inc, idx, kind[:1]+"g", func(depth, kids int) bool { return depth == 0 && kids <= 12 })
		if kind == "group" {
			p.GivenBy = givers(inc, idx, p.Name)
		}
	case "settings":
		if p.Managers, err = u.app.DomainManagers(ctx, p.Domain); err != nil {
			return err
		}
	case "history":
		if p.History, err = u.fullHistory(r, kind, p.ID, p.Name, p.Base); err != nil {
			return err
		}
	}
	return nil
}

func catalogHead(p *catalogPage, kind, kindLabel, list, listLabel, title, status string, revision int64, can map[string]bool, requestable bool) itemHead {
	h := itemHead{BackURL: list, BackLabel: listLabel, Kind: kindLabel, Title: title, Name: p.Name, Status: status, Builtin: p.Fixed}
	members := p.Holders.Total
	h.Tabs = tabs(p.Base, p.Tab, [3]string{"", "Overview", ""}, [3]string{"members", "Members", count(members)},
		[3]string{"access", "Access", count(p.GivesAll)}, [3]string{"history", "History", ""}, [3]string{"settings", "Settings", ""})
	if p.Fixed {
		return h
	}
	if can[application.ActionManageCatalog] && status != "retired" {
		h.EditURL = p.Base + "/edit"
	}
	if requestable && status == "active" {
		h.More = append(h.More, menuItem{Label: "Request access", Icon: "send", URL: "/requests/new?target=" + url.QueryEscape(p.Name)})
	}
	if can[application.ActionManageCatalog] {
		more := statusMenu("/"+kind+"s/"+p.ID, status, revision)
		if len(h.More) > 0 {
			more[0].Line = true
		}
		h.More = append(h.More, more...)
	}
	return h
}

func (u *UI) groupPage(w http.ResponseWriter, r *http.Request, tab string) {
	g, err := u.app.GetGroup(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	can := u.permissions(r, "group", g.ID)
	data := groupPage{Group: g, catalogPage: catalogPage{Tab: tab, Base: "/groups/" + g.Name, ID: g.ID, Name: g.Name, Domain: g.Domain, Description: g.Description,
		Requestable: g.Requestable, DirectAdd: g.DirectAdd, ApprovalsRequired: g.ApprovalsRequired, Builtin: g.Builtin, Fixed: g.Builtin || g.Protected,
		TimeLimit: g.TimeLimit}}
	inc, err := u.app.ListInclusions(r.Context())
	if err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	if err := u.loadCatalogTab(r, &data.catalogPage, "group", func(f application.HolderFilter) (application.HolderPage, error) {
		return u.app.GroupHolders(r.Context(), g.ID, f)
	}, inc.GroupIncludes[g.Name]); err != nil {
		u.appError(w, r, err, "/groups")
		return
	}
	data.Head = catalogHead(&data.catalogPage, "group", "Group", "/groups", "Groups", g.DisplayName, g.Status, g.Revision, can, g.Requestable)
	u.render(w, r, http.StatusOK, "group_page", page{Title: g.DisplayName, Data: data, Can: can})
}

func (u *UI) rolePage(w http.ResponseWriter, r *http.Request, tab string) {
	role, err := u.app.GetRole(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	can := u.permissions(r, "role", role.ID)
	data := rolePage{Role: role, catalogPage: catalogPage{Tab: tab, Base: "/roles/" + role.Name, ID: role.ID, Name: role.Name, Domain: role.Domain, Description: role.Description,
		Requestable: role.Requestable, DirectAdd: role.DirectAdd, ApprovalsRequired: role.ApprovalsRequired, Builtin: role.Builtin, Fixed: role.Builtin,
		TimeLimit: role.TimeLimit}}
	inc, err := u.app.ListInclusions(r.Context())
	if err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	if err := u.loadCatalogTab(r, &data.catalogPage, "role", func(f application.HolderFilter) (application.HolderPage, error) {
		return u.app.RoleHolders(r.Context(), role.ID, f)
	}, inc.RoleGives[role.Name]); err != nil {
		u.appError(w, r, err, "/roles")
		return
	}
	if tab == "" || tab == "access" {
		if data.Services, err = u.app.ServicesOffering(r.Context(), role.ID); err != nil {
			u.appError(w, r, err, "/roles")
			return
		}
	}
	if tab == "access" {
		if data.Delegations, err = u.app.RoleDelegations(r.Context(), role.ID); err != nil {
			u.appError(w, r, err, "/roles")
			return
		}
	}
	data.Head = catalogHead(&data.catalogPage, "role", "Role", "/roles", "Roles", role.DisplayName, role.Status, role.Revision, can, role.Requestable)
	u.render(w, r, http.StatusOK, "role_page", page{Title: role.DisplayName, Data: data, Can: can})
}

func (u *UI) groupOverview(w http.ResponseWriter, r *http.Request) { u.groupPage(w, r, "") }
func (u *UI) groupMembers(w http.ResponseWriter, r *http.Request)  { u.groupPage(w, r, "members") }
func (u *UI) groupAccess(w http.ResponseWriter, r *http.Request)   { u.groupPage(w, r, "access") }
func (u *UI) groupHistoryTab(w http.ResponseWriter, r *http.Request) {
	u.groupPage(w, r, "history")
}
func (u *UI) groupSettings(w http.ResponseWriter, r *http.Request) { u.groupPage(w, r, "settings") }
func (u *UI) roleOverview(w http.ResponseWriter, r *http.Request)  { u.rolePage(w, r, "") }
func (u *UI) roleMembers(w http.ResponseWriter, r *http.Request)   { u.rolePage(w, r, "members") }
func (u *UI) roleAccess(w http.ResponseWriter, r *http.Request)    { u.rolePage(w, r, "access") }
func (u *UI) roleHistoryTab(w http.ResponseWriter, r *http.Request) {
	u.rolePage(w, r, "history")
}
func (u *UI) roleSettings(w http.ResponseWriter, r *http.Request) { u.rolePage(w, r, "settings") }
