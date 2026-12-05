package accounthttp

import (
	"crypto/subtle"
	"encoding/base64"
	"grant/internal/clock"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	p "grant/internal/accountprotocol"
)

// Requests in My account: the person's own (Your requests), the ones they
// decide (Approvals), and one request's page under either.

// requestRoute reads a request page's path: /account/requests/{id} for the
// person's own, with /withdraw to withdraw it, and /account/approvals/{id}
// for one they decide, which takes the decision as a POST.
func requestRoute(path string) (section string, id p.ID, action string, ok bool) {
	for _, section := range []string{"requests", "approvals"} {
		rest, found := strings.CutPrefix(path, "/account/"+section+"/")
		if !found {
			continue
		}
		raw, action, more := strings.Cut(rest, "/")
		if !p.ValidID(raw) || more && (section != "requests" || action != "withdraw") {
			return "", "", "", false
		}
		return section, p.ID(raw), action, true
	}
	return "", "", "", false
}

// routeMethods is the methods a path takes, if My account serves it.
func routeMethods(path string) (string, bool) {
	if method, ok := routes[path]; ok {
		return method, true
	}
	section, _, action, ok := requestRoute(path)
	switch {
	case !ok:
		return "", false
	case action == "withdraw":
		return "POST", true
	case section == "approvals":
		return "GET POST", true
	}
	return "GET", true
}

// listQuery reports whether a list's query is one it takes: q, a search of
// at most p.MaxQuery characters, and for a request list page, a page number,
// each at most once. Neither is secret, and nothing else is accepted.
func listQuery(r *http.Request) bool {
	if r.Method != http.MethodGet || len(r.URL.RawQuery) > 1024 {
		return false
	}
	switch r.URL.Path {
	case "/account/requests", "/account/approvals", "/account/decided", "/account/services":
	default:
		return false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false
	}
	for key, v := range values {
		switch {
		case len(v) != 1:
			return false
		case key == "q" && utf8.ValidString(v[0]) && utf8.RuneCountInString(v[0]) <= p.MaxQuery:
		case key == "page" && pageNumber(v[0]) > 0 && r.URL.Path != "/account/services":
		default:
			return false
		}
	}
	return true
}

// pageNumber is a list's page from its query, counted from 1; 0 when it is
// not a page number.
func pageNumber(value string) int {
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > p.MaxOffset/p.RequestPageSize || strconv.Itoa(n) != value {
		return 0
	}
	return n
}

// themed carries the look the person chose, light or dark, to the page
// (empty follows the system), and the organization its header names.
type themed struct {
	http.ResponseWriter
	theme, organization string
}

func themeOf(w http.ResponseWriter) string {
	if t, ok := w.(*themed); ok {
		return t.theme
	}
	return ""
}

func organizationOf(w http.ResponseWriter) string {
	if t, ok := w.(*themed); ok {
		return t.organization
	}
	return ""
}

func (h *Handler) plainCookieName(name string) string {
	if h.config.PlainHTTP {
		return name
	}
	return "__Host-" + name
}

func (h *Handler) theme(r *http.Request) string {
	if c, err := r.Cookie(h.plainCookieName("grant_account_theme")); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}

// setTheme keeps the person's look for a year; System forgets it.
func (h *Handler) setTheme(w http.ResponseWriter, r *http.Request, b Commands) {
	token, err := h.readCookie(r, p.AccountFamily)
	if err != nil {
		Redirect(w, r, "/login")
		return
	}
	values, err := form(w, r, "csrf_token", "theme")
	if err != nil {
		accountResult(w, 400, "My account", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back to my account"})
		return
	}
	data, err := b.Context(r.Context(), token, []p.Family{p.AccountFamily})
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	if !sameSecret(data.CSRFToken, p.Secret(values.Get("csrf_token"))) {
		accountResult(w, 403, "My account", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back to my account"})
		return
	}
	value := values.Get("theme")
	cookie := &http.Cookie{Name: h.plainCookieName("grant_account_theme"), Value: value, Path: "/", Secure: !h.config.PlainHTTP, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 3600}
	if value != "light" && value != "dark" {
		cookie.Value, cookie.MaxAge = "", -1
	}
	http.SetCookie(w, cookie)
	Redirect(w, r, "/account")
}

// flash keeps a message for the page a decision or withdrawal goes to next,
// which shows it once.
func (h *Handler) flash(w http.ResponseWriter, message string) {
	http.SetCookie(w, &http.Cookie{Name: h.plainCookieName("grant_account_flash"), Value: base64.RawURLEncoding.EncodeToString([]byte(message)),
		Path: "/", Secure: !h.config.PlainHTTP, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 60})
}

func (h *Handler) takeFlash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(h.plainCookieName("grant_account_flash"))
	if err != nil || c.Value == "" {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: c.Name, Path: "/", Secure: !h.config.PlainHTTP, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0)})
	message, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(message) > 500 || !utf8.Valid(message) {
		return ""
	}
	return string(message)
}

// listRow is a request as a list shows it, ready to print.
type listRow struct {
	URL, Title, Kind, KindLine, Service, For, AskedBy, Asked, HowLong, Approvals string
	Keep, ServiceGone                                                            bool
	StatusText, StatusClass                                                      string
}

var statusWords = map[string][2]string{"pending": {"Waiting for approval", "warn"}, "approved": {"Approved", "good"},
	"rejected": {"Rejected", "bad"}, "cancelled": {"Cancelled", "muted"}}

func kindWord(kind string) string {
	if kind == "role" {
		return "Role"
	}
	return "Group"
}

func requestRow(s p.RequestSummary, base string) listRow {
	row := listRow{URL: base + string(s.ID), Title: s.Target, Kind: kindWord(s.Kind), Service: s.Service, ServiceGone: s.ServiceGone,
		For: s.Subject, AskedBy: s.Requester, Asked: moment(s.CreatedAt), HowLong: s.HowLong, Keep: s.Keep,
		Approvals: strconv.Itoa(s.Approvals) + " of " + strconv.Itoa(s.ApprovalsRequired)}
	if s.ByMe {
		row.AskedBy = "You"
	}
	row.KindLine = row.Kind + " · Asked in Management"
	if s.Service != "" {
		row.KindLine = row.Kind + " · " + s.Service
	}
	if s.Status == "approved" && s.EndsOn != "" {
		row.HowLong = "Until " + dayLong(s.EndsOn)
	}
	row.StatusText, row.StatusClass = statusWords[s.Status][0], statusWords[s.Status][1]
	return row
}

// pagerView says which requests a page shows and links to its neighbours.
type pagerView struct{ Range, Prev, Next string }

func pager(base string, query url.Values, page, total int) *pagerView {
	if total <= p.RequestPageSize {
		return nil
	}
	from := (page-1)*p.RequestPageSize + 1
	to := min(total, from+p.RequestPageSize-1)
	v := &pagerView{Range: strconv.Itoa(from) + "–" + strconv.Itoa(to) + " of " + strconv.Itoa(total)}
	link := func(n int) string {
		q := url.Values{}
		if s := query.Get("q"); s != "" {
			q.Set("q", s)
		}
		if n > 1 {
			q.Set("page", strconv.Itoa(n))
		}
		if len(q) == 0 {
			return base
		}
		return base + "?" + q.Encode()
	}
	if page > 1 {
		v.Prev = link(page - 1)
	}
	if to < total {
		v.Next = link(page + 1)
	}
	return v
}

// yourRequests is Your requests: those waiting for approval, then those
// decided, a page at a time.
type yourRequests struct {
	Pending, Decided requestTable
	Pager            *pagerView
}

// requestTable is a list of requests; Zone, such as CET, heads the column of
// times, which leave it out.
type requestTable struct {
	Rows []listRow
	Zone string
}

// approvalsView is Approvals: the requests waiting for the person, or those
// they decided, with a search. Zone heads the column of times.
type approvalsView struct {
	Decided       bool
	Query, Count  string
	Zone          string
	Waiting, ByMe int
	Rows          []listRow
	Empty         string
	Pager         *pagerView
	Approver      bool
}

// signedInToken is the session's token, or sends the browser to sign in.
func (h *Handler) signedInToken(w http.ResponseWriter, r *http.Request) (p.Secret, bool) {
	token, err := h.readCookie(r, p.AccountFamily)
	if err != nil {
		h.clearCookie(w, p.AccountFamily)
		Redirect(w, r, "/login")
		return "", false
	}
	return token, true
}

// framed fills what every signed-in page shows around it: the menu's counts,
// the username and a fresh CSRF value, renewing the session cookie.
func (h *Handler) framed(w http.ResponseWriter, r *http.Request, b Commands, token p.Secret, data *page) bool {
	nav, err := b.RequestNav(r.Context(), token)
	if err != nil {
		h.accountError(w, r, err)
		return false
	}
	ctx, err := b.Context(r.Context(), token, []p.Family{p.AccountFamily})
	if err != nil {
		h.accountError(w, r, err)
		return false
	}
	if h.setCredential(w, p.AccountFamily, token, ctx.ExpiresAt) != nil {
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return false
	}
	data.Nav, data.Username, data.CSRF = nav, string(nav.Username), ctx.CSRFToken
	return true
}

func (h *Handler) yourRequestsPage(w http.ResponseWriter, r *http.Request, b Commands) {
	token, ok := h.signedInToken(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	n := max(1, pageNumber(query.Get("page")))
	pending, err := b.Requests(r.Context(), token, p.RequestQuery{View: "pending"})
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	decided, err := b.Requests(r.Context(), token, p.RequestQuery{View: "decided", Offset: (n - 1) * p.RequestPageSize})
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	view := &yourRequests{Pager: pager("/account/requests", query, n, decided.Total), Pending: requestTable{Zone: clock.ZoneName()}, Decided: requestTable{Zone: clock.ZoneName()}}
	for _, s := range pending.Requests {
		view.Pending.Rows = append(view.Pending.Rows, requestRow(s, "/account/requests/"))
	}
	for _, s := range decided.Requests {
		view.Decided.Rows = append(view.Decided.Rows, requestRow(s, "/account/requests/"))
	}
	data := page{View: "requests", Message: h.takeFlash(w, r), Mine: view}
	if h.framed(w, r, b, token, &data) {
		render(w, 200, data)
	}
}

func (h *Handler) approvalsPage(w http.ResponseWriter, r *http.Request, b Commands) {
	token, ok := h.signedInToken(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	n := max(1, pageNumber(query.Get("page")))
	q := strings.TrimSpace(query.Get("q"))
	decided := r.URL.Path == "/account/decided"
	viewName := "waiting"
	if decided {
		viewName = "byme"
	}
	list, err := b.Requests(r.Context(), token, p.RequestQuery{View: viewName, Query: q, Offset: (n - 1) * p.RequestPageSize})
	if err != nil {
		h.accountError(w, r, err)
		return
	}
	view := &approvalsView{Decided: decided, Query: q, Waiting: list.Waiting, ByMe: list.ByMe, Zone: clock.ZoneName()}
	word := map[bool]string{false: " waiting", true: " decided"}[decided]
	view.Count = strconv.Itoa(list.Total) + word
	if q != "" {
		view.Count = strconv.Itoa(list.Matched) + " of " + strconv.Itoa(list.Total) + word
	}
	switch {
	case list.Total == 0 && decided:
		view.Empty = "You haven't decided any requests yet."
	case list.Total == 0:
		view.Empty = "Nothing waits for you."
	case len(list.Requests) == 0 && q != "":
		view.Empty = "No request matches “" + q + "”."
	}
	for _, s := range list.Requests {
		view.Rows = append(view.Rows, requestRow(s, "/account/approvals/"))
	}
	view.Pager = pager(r.URL.Path, query, n, list.Matched)
	data := page{View: "approvals", Message: h.takeFlash(w, r), Approvals: view}
	if !h.framed(w, r, b, token, &data) {
		return
	}
	view.Approver = data.Nav.Approver
	render(w, 200, data)
}

// pendingRequests asks for the person's own requests that wait for approval.
var pendingRequests = p.RequestQuery{View: "pending"}

type requestList = p.RequestList

// accessRows are what the person has, the soonest to end first: the roles
// from Services, then every other role and group they hold directly.
func accessRows(catalog *p.ServiceCatalog) []accessRow {
	type sorted struct {
		row  accessRow
		ends string
	}
	var rows []sorted
	add := func(row accessRow, ends string) {
		if ends == "" {
			ends = "9999"
		}
		rows = append(rows, sorted{row, ends + row.Name})
	}
	listed := map[p.ID]bool{}
	for _, service := range catalog.Services {
		for _, role := range service.Roles {
			if role.State != "held" && role.State != "keeping" {
				continue
			}
			listed[role.ID] = true
			row := accessRow{Name: role.DisplayName, Service: service.DisplayName, Through: role.Through}
			ends := role.EndsOn
			if role.Through != "" {
				ends = role.ThroughEndsOn
			}
			if ends != "" {
				row.Until, row.In = dayLong(ends), daysLeft(ends)
			}
			switch {
			case role.State == "keeping":
				row.Waiting = "/account/requests/" + string(role.Request)
			case role.EndsOn != "" && len(role.Durations) > 0:
				row.Keep = "/account/services#ask-" + string(service.ID) + "-" + string(role.ID)
			}
			add(row, ends)
		}
	}
	for _, h := range catalog.Access {
		if h.Kind == "role" && listed[h.ID] {
			continue
		}
		row := accessRow{Name: h.DisplayName, Technical: h.Name}
		if h.EndsOn != "" {
			row.Until, row.In = dayLong(h.EndsOn), daysLeft(h.EndsOn)
		}
		add(row, h.EndsOn)
	}
	slices.SortStableFunc(rows, func(a, b sorted) int { return strings.Compare(a.ends, b.ends) })
	out := make([]accessRow, len(rows))
	for i, r := range rows {
		out[i] = r.row
	}
	return out
}

// daysLeft is how far off a last day is, in words. Last days are days in
// time_zone, as Management counts them and as access ends.
func daysLeft(day string) string {
	return daysLeftOn(day, time.Now())
}

func daysLeftOn(day string, now time.Time) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return ""
	}
	y, m, d := now.In(clock.Zone()).Date()
	switch n := int(t.Sub(time.Date(y, m, d, 0, 0, 0, 0, time.UTC)).Hours() / 24); {
	case n <= 0:
		return "today"
	case n == 1:
		return "tomorrow"
	default:
		return "in " + strconv.Itoa(n) + " days"
	}
}

// waits is what the overview says waits for the person: decisions, their own
// requests, and an address to confirm.
func (data page) waits(mine *requestList) []waitRow {
	var out []waitRow
	if n := data.Nav.Waiting; n > 0 {
		title := "1 request waits for your decision"
		if n > 1 {
			title = strconv.Itoa(n) + " requests wait for your decision"
		}
		out = append(out, waitRow{Title: title, Hint: "You decide them in Approvals.", URL: "/account/approvals", Action: "Open Approvals"})
	}
	if mine != nil && mine.Total > 0 {
		title := "1 of your requests waits for approval"
		if mine.Total > 1 {
			title = strconv.Itoa(mine.Total) + " of your requests wait for approval"
		}
		var names []string
		for i, s := range mine.Requests {
			if i == 3 {
				break
			}
			names = append(names, s.Target)
		}
		hint := strings.Join(names, ", ")
		if mine.Total > 3 {
			hint += " and " + strconv.Itoa(mine.Total-3) + " more"
		}
		out = append(out, waitRow{Title: title, Hint: hint, URL: "/account/requests", Action: "See them", Ghost: true})
	}
	if !data.Verified && data.Email != "" && data.Verification {
		hint := "Confirm it so you can reset a forgotten password yourself."
		if len(data.ResetBlockedBy) > 0 {
			hint = "Confirm it so we can email you."
		}
		if data.CurrentVerification != nil && data.CurrentVerification.State == "expired" {
			hint = "The link we sent has expired. Send a new one."
		}
		out = append(out, waitRow{Title: "Your email address isn't confirmed", Hint: hint, URL: "/account/email", Action: "Confirm it", Ghost: true})
	}
	return out
}

func sameSecret(a, b p.Secret) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
