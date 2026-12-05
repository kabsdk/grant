package httpui

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"grant/internal/application"
)

// The lists in the top bar. Each takes its filters from the query string, so
// a filtered list is a link; the page script fetches the same page as you
// type and swaps the parts marked data-live-part.

const listPage = 50

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// resolveID takes a path value that is an ID or a name (names never change,
// so links may use them) and returns the ID.
func (u *UI) resolveID(ctx context.Context, kind, value string) (string, error) {
	if uuidPattern.MatchString(value) {
		return value, nil
	}
	switch kind {
	case "user":
		v, err := u.app.FindUserByUsername(ctx, value)
		return v.ID, err
	case "group":
		v, err := u.app.FindGroupByName(ctx, value)
		return v.ID, err
	case "role":
		v, err := u.app.FindRoleByName(ctx, value)
		return v.ID, err
	case "service":
		v, err := u.app.FindServiceByName(ctx, value)
		return v.ID, err
	}
	return value, nil
}

// pager is the Previous and Next of a paged list.
type pager struct {
	From, To, Total  int
	PrevURL, NextURL string
}

func newPager(r *http.Request, page, total int) pager {
	return newPagerSized(r, page, total, listPage)
}

func newPagerSized(r *http.Request, page, total, listPage int) pager {
	p := pager{Total: total, From: page*listPage + 1, To: min(total, (page+1)*listPage)}
	if total <= listPage {
		return pager{}
	}
	link := func(n int) string {
		q := r.URL.Query()
		if n == 0 {
			q.Del("page")
		} else {
			q.Set("page", strconv.Itoa(n))
		}
		return r.URL.Path + queryString(q)
	}
	if page > 0 {
		p.PrevURL = link(page - 1)
	}
	if p.To < total {
		p.NextURL = link(page + 1)
	}
	return p
}

func queryString(q url.Values) string {
	for k, v := range q {
		if len(v) == 0 || v[0] == "" {
			q.Del(k)
		}
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// withQuery is the page's own address with one filter changed.
func withQuery(r *http.Request, pairs ...string) string {
	q := r.URL.Query()
	q.Del("page")
	for i := 0; i+1 < len(pairs); i += 2 {
		q.Set(pairs[i], pairs[i+1])
	}
	return r.URL.Path + queryString(q)
}

func pageNumber(r *http.Request) int {
	n, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// statusFilter is one choice of the status filter: its label, count and link.
type statusFilter struct {
	Value, Label, URL string
	Count             int
	On                bool
}

func statusFilters(r *http.Request, current string, counts map[string]int, values ...string) []statusFilter {
	all := 0
	for _, v := range values {
		if v != "retired" {
			all += counts[v]
		}
	}
	out := []statusFilter{{Value: "", Label: "Every status", URL: withQuery(r, "status", ""), On: current == ""}}
	for _, v := range values {
		out = append(out, statusFilter{Value: v, Label: strings.ToUpper(v[:1]) + v[1:], Count: counts[v], URL: withQuery(r, "status", v), On: current == v})
	}
	return out
}

func validStatus(v string) string {
	switch v {
	case "active", "disabled", "retired":
		return v
	}
	return ""
}

type peopleData struct {
	application.PeoplePage
	Query, Status string
	Owners        bool
	Statuses      []statusFilter
	Pager         pager
}

func (u *UI) people(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := application.ListFilter{Query: q.Get("q"), Status: validStatus(q.Get("status")), Owners: q.Get("owners") != "", Limit: listPage}
	n := pageNumber(r)
	f.Offset = n * listPage
	result, err := u.app.ListPeople(r.Context(), f)
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	data := peopleData{PeoplePage: result, Query: f.Query, Status: f.Status, Owners: f.Owners,
		Statuses: statusFilters(r, f.Status, result.ByStatus, "active", "disabled", "retired"), Pager: newPager(r, n, result.Total)}
	u.render(w, r, http.StatusOK, "people", page{Title: "People", Data: data})
}

// A tree of domains with the items in each, for the lists of groups, roles
// and service accounts. Domains hold their items, then their subdomains.
type treeRow struct {
	// Domain rows have a path and a summary; item rows an item.
	Domain                *application.DomainRow
	Summary               string
	Item                  any
	Depth                 int
	Key, Parent           string
	HasKids, Open, Folded bool
	Top                   bool
}

type domainTree struct {
	byPath   map[string]*application.DomainRow
	children map[string][]string
}

func newDomainTree(domains []application.DomainRow) domainTree {
	t := domainTree{byPath: map[string]*application.DomainRow{}, children: map[string][]string{}}
	for i := range domains {
		d := &domains[i]
		t.byPath[d.Path] = d
		if d.Path != "" {
			parent := ""
			if at := strings.LastIndex(d.Path, "/"); at >= 0 {
				parent = d.Path[:at]
			}
			t.children[parent] = append(t.children[parent], d.Path)
		}
	}
	for _, kids := range t.children {
		sort.Slice(kids, func(i, j int) bool {
			return strings.ToLower(t.byPath[kids[i]].DisplayName) < strings.ToLower(t.byPath[kids[j]].DisplayName)
		})
	}
	return t
}

// rows lays out the tree. items(path) are the items directly in a domain;
// noun names them. openDepth is how many levels start open; filtering opens
// everything and leaves out domains with nothing that matches; hideEmpty
// leaves them out always.
func (t domainTree) rows(items func(path string) []any, noun, nouns string, openDepth int, filtering, hideEmpty bool) []treeRow {
	return t.layout("", true, items, noun, nouns, openDepth, filtering, hideEmpty)
}

// layout is rows from the domain at start. Without rootRow, start's own items
// and its subdomains are the top rows.
func (t domainTree) layout(start string, rootRow bool, items func(path string) []any, noun, nouns string, openDepth int, filtering, hideEmpty bool) []treeRow {
	deep := map[string]int{}
	var count func(path string) int
	count = func(path string) int {
		if n, ok := deep[path]; ok {
			return n
		}
		n := len(items(path))
		for _, c := range t.children[path] {
			if t.byPath[c].Status == "retired" {
				continue
			}
			n += count(c)
		}
		deep[path] = n
		return n
	}
	var out []treeRow
	var walk func(path string, depth int, parentKey string)
	walk = func(path string, depth int, parentKey string) {
		d := t.byPath[path]
		if d == nil {
			return
		}
		list := items(path)
		var subs []string
		for _, c := range t.children[path] {
			if t.byPath[c].Status == "retired" || ((filtering || hideEmpty) && count(c) == 0) {
				continue
			}
			subs = append(subs, c)
		}
		key := parentKey + "/" + strings.ReplaceAll(path, "/", ".")
		if path == "" {
			key = "t"
		}
		var parts []string
		parts = append(parts, "Domain")
		if len(list) > 0 {
			parts = append(parts, plural(len(list), noun, nouns))
		}
		if len(subs) > 0 {
			parts = append(parts, plural(len(subs), "subdomain", "subdomains"))
		}
		open := filtering || depth < openDepth
		out = append(out, treeRow{Domain: d, Summary: strings.Join(parts, " · "), Depth: depth, Key: key, Parent: parentKey,
			HasKids: len(list)+len(subs) > 0, Open: open, Top: depth == 1})
		for _, it := range list {
			out = append(out, treeRow{Item: it, Depth: depth + 1, Parent: key})
		}
		for _, c := range subs {
			walk(c, depth+1, key)
		}
	}
	switch {
	case !rootRow:
		for _, it := range items(start) {
			out = append(out, treeRow{Item: it, Depth: 0})
		}
		for _, c := range t.children[start] {
			if t.byPath[c].Status != "retired" && !((filtering || hideEmpty) && count(c) == 0) {
				walk(c, 0, "")
			}
		}
	case !(filtering || hideEmpty) || count(start) > 0:
		walk(start, 0, "")
	}
	// A row starts folded when a branch above it starts closed.
	closed := map[string]bool{}
	for i := range out {
		row := &out[i]
		for p := row.Parent; p != ""; {
			if closed[p] {
				row.Folded = true
				break
			}
			at := strings.LastIndex(p, "/")
			if at < 0 {
				break
			}
			p = p[:at]
		}
		if row.Domain != nil && !row.Open {
			closed[row.Key] = true
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

type treeData struct {
	Query, Status, Requests string
	Retired                 bool
	Count, RetiredCount     int
	Statuses                []statusFilter
	Rows                    []treeRow
	Empty                   string
	// View is "inclusion" for the groups seen through what includes them;
	// Give holds that tree.
	View string
	Give []giveRow
}

// giveRow is a row of the inclusion tree: a heading (Section), or a role or
// group with the groups it gives below it.
type giveRow struct {
	Section      string
	Role         bool
	Item         application.CatalogRow
	Depth, Kids  int
	Key, Parent  string
	Open, Folded bool
}

// inclusionRows lays out the roles with the groups they give, then the groups
// nothing includes with the groups they include, each a tree. A filter keeps
// the branches that lead to a match and opens them.
func (u *UI) inclusionRows(ctx context.Context, query string) ([]giveRow, error) {
	groups, err := u.app.ListGroupRows(ctx, application.ListFilter{})
	if err != nil {
		return nil, err
	}
	roles, err := u.app.ListRoleRows(ctx, application.ListFilter{})
	if err != nil {
		return nil, err
	}
	inc, err := u.app.ListInclusions(ctx)
	if err != nil {
		return nil, err
	}
	group := map[string]application.CatalogRow{}
	for _, g := range groups {
		group[g.Name] = g
	}
	included := map[string]bool{}
	for _, list := range [...]map[string][]string{inc.RoleGives, inc.GroupIncludes} {
		for _, kids := range list {
			for _, k := range kids {
				included[k] = true
			}
		}
	}
	q := strings.ToLower(strings.TrimSpace(query))
	matches := func(c application.CatalogRow) bool {
		return q == "" || strings.Contains(strings.ToLower(c.Name), q) || strings.Contains(strings.ToLower(c.DisplayName), q)
	}
	// hit says whether a group or a group below it matches; seen stops a loop.
	memo := map[string]bool{}
	var hit func(name string, seen map[string]bool) bool
	hit = func(name string, seen map[string]bool) bool {
		if v, ok := memo[name]; ok {
			return v
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		v := matches(group[name])
		for _, k := range inc.GroupIncludes[name] {
			v = hit(k, seen) || v
		}
		memo[name] = v
		return v
	}
	var out []giveRow
	var walk func(item application.CatalogRow, isRole bool, kids []string, depth int, parent string, path map[string]bool)
	walk = func(item application.CatalogRow, isRole bool, kids []string, depth int, parent string, path map[string]bool) {
		key := parent + "/" + item.Name
		if parent == "" {
			key = "i/" + item.Name
		}
		var shown []string
		for _, k := range kids {
			if _, ok := group[k]; ok && !path[k] && (q == "" || hit(k, map[string]bool{})) {
				shown = append(shown, k)
			}
		}
		open := q != "" || (depth == 0 && len(shown) <= 12)
		out = append(out, giveRow{Role: isRole, Item: item, Depth: depth, Kids: len(shown), Key: key, Parent: parent, Open: open})
		path[item.Name] = true
		for _, k := range shown {
			walk(group[k], false, inc.GroupIncludes[k], depth+1, key, path)
		}
		delete(path, item.Name)
	}
	out = append(out, giveRow{Section: "Roles, and the groups they give"})
	for _, r := range roles {
		if q != "" && !matches(r) {
			found := false
			for _, k := range inc.RoleGives[r.Name] {
				found = found || hit(k, map[string]bool{})
			}
			if !found {
				continue
			}
		}
		walk(r, true, inc.RoleGives[r.Name], 0, "", map[string]bool{})
	}
	out = append(out, giveRow{Section: "Groups no other group includes"})
	for _, g := range groups {
		if g.Status == "retired" || included[g.Name] || (q != "" && !hit(g.Name, map[string]bool{})) {
			continue
		}
		walk(g, false, inc.GroupIncludes[g.Name], 0, "", map[string]bool{})
	}
	// A heading with nothing under it goes.
	kept := out[:0]
	for i, row := range out {
		if row.Section != "" && (i+1 == len(out) || out[i+1].Section != "") {
			continue
		}
		kept = append(kept, row)
	}
	out = kept
	closed := map[string]bool{}
	for i := range out {
		row := &out[i]
		for p := row.Parent; p != ""; p = p[:max(0, strings.LastIndex(p, "/"))] {
			if closed[p] {
				row.Folded = true
				break
			}
		}
		if row.Section == "" && !row.Open {
			closed[row.Key] = true
		}
	}
	return out, nil
}

func (u *UI) serviceAccounts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := application.ListFilter{Query: q.Get("q"), Status: validStatus(q.Get("status"))}
	list, err := u.app.ListServiceAccounts(r.Context(), f)
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	domains, err := u.app.ListDomainRows(r.Context())
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	in := map[string][]any{}
	for _, a := range list.Rows {
		in[a.Domain] = append(in[a.Domain], a)
	}
	data := treeData{Query: f.Query, Status: f.Status, Count: len(list.Rows),
		Statuses: statusFilters(r, f.Status, list.ByStatus, "active", "disabled", "retired"),
		Rows:     newDomainTree(domains).rows(func(p string) []any { return in[p] }, "account", "accounts", 99, f.Query != "", true),
		Empty:    "No service account matches."}
	u.render(w, r, http.StatusOK, "service_accounts", page{Title: "Service accounts", Data: data})
}

func (u *UI) catalogList(w http.ResponseWriter, r *http.Request, kind string) {
	q := r.URL.Query()
	f := application.ListFilter{Query: q.Get("q"), Requests: q.Get("requests"), Retired: q.Get("retired") != ""}
	if f.Requests != "yes" && f.Requests != "no" && f.Requests != "limited" {
		f.Requests = ""
	}
	var rows []application.CatalogRow
	var err error
	if kind == "group" {
		rows, err = u.app.ListGroupRows(r.Context(), f)
	} else {
		rows, err = u.app.ListRoleRows(r.Context(), f)
	}
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	domains, err := u.app.ListDomainRows(r.Context())
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	in := map[string][]any{}
	data := treeData{Query: f.Query, Requests: f.Requests, Retired: f.Retired}
	for _, row := range rows {
		in[row.Domain] = append(in[row.Domain], row)
		if row.Status == "retired" {
			data.RetiredCount++
		} else {
			data.Count++
		}
	}
	if kind == "group" && !f.Retired {
		// How many are retired, for the Show retired box.
		all, err := u.app.ListGroupRows(r.Context(), application.ListFilter{Query: f.Query, Requests: f.Requests, Retired: true})
		if err != nil {
			u.appError(w, r, err, "/")
			return
		}
		for _, row := range all {
			if row.Status == "retired" {
				data.RetiredCount++
			}
		}
	}
	filtering := f.Query != "" || f.Requests != ""
	tree := newDomainTree(domains)
	if kind == "group" && r.URL.Query().Get("view") == "inclusion" {
		data.View = "inclusion"
		data.Rows = nil
		data.Give, err = u.inclusionRows(r.Context(), f.Query)
		if err != nil {
			u.appError(w, r, err, "/")
			return
		}
		data.Empty = "No group matches."
		u.render(w, r, http.StatusOK, "groups", page{Title: "Groups", Data: data})
		return
	}
	if kind == "group" {
		data.Rows, data.Empty = tree.rows(func(p string) []any { return in[p] }, "group", "groups", 2, filtering, true), "No group matches."
		u.render(w, r, http.StatusOK, "groups", page{Title: "Groups", Data: data})
		return
	}
	data.Rows, data.Empty = tree.rows(func(p string) []any { return in[p] }, "role", "roles", 99, filtering, true), "No role matches."
	u.render(w, r, http.StatusOK, "roles", page{Title: "Roles", Data: data})
}

func (u *UI) groups(w http.ResponseWriter, r *http.Request) { u.catalogList(w, r, "group") }
func (u *UI) roles(w http.ResponseWriter, r *http.Request)  { u.catalogList(w, r, "role") }

type servicesData struct {
	Query string
	Rows  []application.ServiceRow
}

func (u *UI) services(w http.ResponseWriter, r *http.Request) {
	f := application.ListFilter{Query: r.URL.Query().Get("q")}
	rows, err := u.app.ListServiceRows(r.Context(), f)
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	u.render(w, r, http.StatusOK, "services", page{Title: "Services", Data: servicesData{Query: f.Query, Rows: rows}})
}

// domainListRow is a domain in the domain tree with where its owners come from.
type domainListRow struct {
	*application.DomainRow
	Depth                 int
	Key, Parent           string
	HasKids, Open, Folded bool
	// Through is the nearest domain above with owners, when it has none.
	Through string
}

type domainsData struct {
	Query string
	Count int
	Rows  []domainListRow
}

func (u *UI) domains(w http.ResponseWriter, r *http.Request) {
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	all, err := u.app.ListDomainRows(r.Context())
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	tree := newDomainTree(all)
	hit := func(d *application.DomainRow) bool {
		return query == "" || strings.Contains(strings.ToLower(d.Path), query) || strings.Contains(strings.ToLower(d.DisplayName), query)
	}
	var deep func(p string) bool
	deep = func(p string) bool {
		if hit(tree.byPath[p]) {
			return true
		}
		for _, c := range tree.children[p] {
			if deep(c) {
				return true
			}
		}
		return false
	}
	data := domainsData{Query: query}
	var walk func(path string, depth int, parentKey string, closed bool)
	walk = func(path string, depth int, parentKey string, closed bool) {
		d := tree.byPath[path]
		if d == nil || (query != "" && !deep(path)) {
			return
		}
		key := parentKey + "/" + strings.ReplaceAll(path, "/", ".")
		if path == "" {
			key = "t"
		}
		var kids []string
		for _, c := range tree.children[path] {
			if query == "" || deep(c) {
				kids = append(kids, c)
			}
		}
		row := domainListRow{DomainRow: d, Depth: depth, Key: key, Parent: parentKey, HasKids: len(kids) > 0, Open: query != "" || depth < 2, Folded: closed}
		if len(d.Owners) == 0 {
			for p := path; p != ""; {
				at := strings.LastIndex(p, "/")
				if at < 0 {
					p = ""
				} else {
					p = p[:at]
				}
				if up := tree.byPath[p]; up != nil && len(up.Owners) > 0 {
					row.Through = up.DisplayName
					break
				}
			}
		}
		if d.Status != "retired" {
			data.Count++
		}
		data.Rows = append(data.Rows, row)
		for _, c := range kids {
			walk(c, depth+1, key, closed || !row.Open)
		}
	}
	walk("", 0, "", false)
	u.render(w, r, http.StatusOK, "domains", page{Title: "Domains", Data: data})
}
