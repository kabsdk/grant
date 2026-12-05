package httpui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"grant/internal/application"
)

// An item page: the way back to its list, its name and status, its actions,
// and tabs that are each their own address, so a tab is a link.

type tab struct {
	Label, URL string
	Count      string
	On         bool
}

// menuItem is an entry of an item's More menu: a link, or a form that posts
// Fields to URL. Line puts a separator above it.
type menuItem struct {
	Label, Icon, URL string
	Post             bool
	Fields           map[string]string
	Danger, Line     bool
	// Confirm asks before a posting item acts.
	Confirm string
}

// badge is a pill beside an item's name; Class is ok, warn, err or empty.
type badge struct{ Text, Class string }

type itemHead struct {
	BackURL, BackLabel, Kind string
	Title, Name, Status      string
	Builtin                  bool
	// Badges are extra pills beside the status.
	Badges  []badge
	EditURL string
	More    []menuItem
	Tabs    []tab
}

// tabs builds the tab row of base; keys are "" for the first tab, which is
// base itself.
func tabs(base, current string, list ...[3]string) []tab {
	out := make([]tab, 0, len(list))
	for _, t := range list {
		url := base
		if t[0] != "" {
			url += "/" + t[0]
		}
		out = append(out, tab{Label: t[1], URL: url, Count: t[2], On: t[0] == current})
	}
	return out
}

func count(n int) string { return strconv.Itoa(n) }

// statusMenu is what a disable-retire-restore lifecycle offers: a disabled
// item is enabled again, a retired one restored; disabling and retiring ask
// first on a page that shows who loses what.
func statusMenu(base, status string, revision int64) []menuItem {
	post := func(label, icon string) menuItem {
		return menuItem{Label: label, Icon: icon, URL: base + "/status", Post: true,
			Fields: map[string]string{"status": "active", "revision": strconv.FormatInt(revision, 10)}}
	}
	switch status {
	case "retired":
		return []menuItem{post("Restore", "archive")}
	case "disabled":
		return []menuItem{post("Enable", "ban"), {Label: "Retire…", Icon: "archive", URL: base + "/status?to=retired", Danger: true}}
	}
	return []menuItem{{Label: "Disable…", Icon: "ban", URL: base + "/status?to=disabled"}, {Label: "Retire…", Icon: "archive", URL: base + "/status?to=retired", Danger: true}}
}

// named lets an item's address use its name, which never changes, as well as
// its ID: the handler always sees the ID.
func (u *UI) named(kind string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := u.resolveID(r.Context(), kind, r.PathValue("id"))
		if err != nil {
			u.appError(w, r, err, "/")
			return
		}
		r.SetPathValue("id", id)
		h(w, r)
	}
}

// fullHistory is an item's whole history, a page at a time. A root owner
// also gets a link to Activity filtered by the item's name, when it has one.
func (u *UI) fullHistory(r *http.Request, entityType, entityID, name, base string) (historyData, error) {
	result, err := u.app.ListEntityHistoryPage(r.Context(), entityType, entityID, application.Page{After: r.URL.Query().Get("after"), Limit: 50})
	if application.IsKind(err, application.KindForbidden) {
		return historyData{}, nil
	}
	if err != nil {
		return historyData{}, err
	}
	data := historyData{Events: historyEventViews(result.Values)}
	if identity, ok := uiIdentity(r.Context()); ok && identity.IsAdmin && name != "" {
		data.ActivityURL = "/activity?q=" + url.QueryEscape(name)
	}
	if result.HasMore && len(result.Values) > 0 {
		data.NextURL = base + "/history?after=" + url.QueryEscape(result.Values[len(result.Values)-1].UID)
	}
	return data, nil
}

// giveNode is a row of a tree of what gives what: a role gives groups, a
// group includes groups. Root rows have no Parent.
type giveNode struct {
	Role         bool
	Name         string
	Entry        application.CatalogEntry
	Depth, Kids  int
	Key, Parent  string
	Open, Folded bool
	// EndsOn is when what was given directly ends, for a root on a
	// person's page.
	EndsOn *time.Time
}

// giveTree lays out roots ("r:name" or "g:name") with what each gives below
// it. open says whether a row with kids starts open.
func giveTree(roots []string, inc application.Inclusions, idx map[string]application.CatalogEntry, prefix string, open func(depth, kids int) bool) []giveNode {
	var out []giveNode
	var walk func(role bool, name string, depth int, parent string, path map[string]bool)
	walk = func(role bool, name string, depth int, parent string, path map[string]bool) {
		kids := inc.GroupIncludes[name]
		entry := idx["g:"+name]
		if role {
			kids, entry = inc.RoleGives[name], idx["r:"+name]
		}
		var shown []string
		for _, k := range kids {
			if !path[k] {
				shown = append(shown, k)
			}
		}
		key := prefix + "/" + name
		if parent != "" {
			key = parent + "/" + name
		}
		out = append(out, giveNode{Role: role, Name: name, Entry: entry, Depth: depth, Kids: len(shown), Key: key, Parent: parent, Open: len(shown) > 0 && open(depth, len(shown))})
		if !role {
			path[name] = true
		}
		for _, k := range shown {
			walk(false, k, depth+1, key, path)
		}
		delete(path, name)
	}
	for _, r := range roots {
		walk(r[:2] == "r:", r[2:], 0, "", map[string]bool{})
	}
	closed := map[string]bool{}
	for i := range out {
		n := &out[i]
		for p := n.Parent; p != ""; p = p[:max(0, strings.LastIndex(p, "/"))] {
			if closed[p] {
				n.Folded = true
				break
			}
		}
		if !n.Open {
			closed[n.Key] = true
		}
	}
	return out
}
