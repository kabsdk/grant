package accounthttp

import (
	"grant/internal/clock"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	p "grant/internal/accountprotocol"
)

// requestView is one request's page, ready to print.
type requestView struct {
	Base, Back, BackLabel, ID string
	Found                     bool
	Title, Line, Note         string
	StatusText, StatusClass   string
	CanWithdraw               bool
	Decide                    *decideView
	Facts                     []fact
	Brings                    []bringRow
	BringsCount, BringsWho    string
	Earlier                   []listRow
	EarlierTitle, EarlierNone string
	Zone                      string
	History                   []historyRow
}

// fact is one line of the request's facts. Extra follows the value: Badge
// for a warning, Quote for a rejection's reason, otherwise a hint. Title is
// the value's technical name, such as a username, shown on hover.
type fact struct {
	K, V, Title, Extra  string
	Muted, Badge, Quote bool
}

// bringRow is a group the request gives; Name is its technical name, shown
// on hover.
type bringRow struct {
	Title, Name, Has string
	New              bool
}

type historyRow struct{ When, Text, By string }

// decideView is the decision panel: why it was asked for (Why), how long,
// the password when approving gives rights in Grant, and the reason for a
// rejection.
type decideView struct {
	Choices                    []choiceView
	Why                        string
	AskedHint, Left, First     string
	Requester                  string
	RequesterEmailed           bool
	NeedsPassword, Unavailable bool
	PasswordHint, Target       string
	Rejecting                  bool
	Reason, Error, ErrorField  string
}

type choiceView struct {
	Value, Label, Ends string
	Selected           bool
}

// decideState is what a failed decision brings back to the panel.
type decideState struct {
	Rejecting                      bool
	Duration, Reason, Error, Field string
}

// when is a time as a request's page shows it: today and yesterday by name,
// other days by date, the year only when it isn't this one.
func when(t p.Time) string { return whenIn(t, " MST") }

// moment is when without the zone, for a column whose heading names it
// (clock.ZoneName).
func moment(t p.Time) string { return whenIn(t, "") }

func whenIn(t p.Time, zone string) string {
	at, err := time.Parse(time.RFC3339, string(t))
	if err != nil {
		return ""
	}
	local, now := at.In(clock.Zone()), time.Now().In(clock.Zone())
	switch day := local.Format(time.DateOnly); {
	case day == now.Format(time.DateOnly):
		return "Today " + local.Format("15:04"+zone)
	case day == now.AddDate(0, 0, -1).Format(time.DateOnly):
		return "Yesterday " + local.Format("15:04"+zone)
	case local.Year() == now.Year():
		return local.Format("2 Jan 15:04" + zone)
	}
	return local.Format("2 Jan 2006 15:04" + zone)
}

// signedInUntil is when a session ends, as Stay signed in says it: 18:04 CET,
// tomorrow 09:30 CET or 6 Dec 18:04 CET.
func signedInUntil(t p.Time) string {
	at, err := time.Parse(time.RFC3339, string(t))
	if err != nil {
		return "later"
	}
	local, now := at.In(clock.Zone()), time.Now().In(clock.Zone())
	switch local.Format(time.DateOnly) {
	case now.Format(time.DateOnly):
		return local.Format("15:04 MST")
	case now.AddDate(0, 0, 1).Format(time.DateOnly):
		return "tomorrow " + local.Format("15:04 MST")
	}
	return local.Format("2 Jan 15:04 MST")
}

// dayLong is a last day, such as 4 Mar 2027.
func dayLong(day string) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return t.Format("2 Jan 2006")
}

// first is the first word of a name, for short sentences about a person.
func first(name string) string {
	if fields := strings.Fields(name); len(fields) > 0 {
		return fields[0]
	}
	return name
}

// forHow is how long in a sentence: "for 3 months", or "with no end".
func forHow(label string) string {
	if label == "No end" {
		return "with no end"
	}
	return "for " + strings.ToLower(label)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func buildRequestView(d *p.RequestDetail, section string, state *decideState) *requestView {
	s := d.Request
	v := &requestView{Base: "/account/" + section + "/" + string(s.ID), ID: string(s.ID), Found: true, CanWithdraw: d.CanWithdraw, Zone: clock.ZoneName(),
		StatusText: statusWords[s.Status][0], StatusClass: statusWords[s.Status][1]}
	v.Back, v.BackLabel = "/account/requests", "Your requests"
	if section == "approvals" {
		v.Back, v.BackLabel = "/account/approvals", "Approvals"
	}
	switch {
	case s.ForMe && s.Keep:
		v.Title = "Keep " + s.Target
	case s.ForMe:
		v.Title = s.Target
	case s.Keep:
		v.Title = s.Subject + " asks to keep " + s.Target
	default:
		v.Title = s.Subject + " asks for " + s.Target
	}
	v.Line = kindWord(s.Kind)
	if s.Service != "" {
		v.Line += " in " + s.Service
	}
	v.Line += " · asked " + when(s.CreatedAt)
	if s.Status == "pending" {
		switch {
		case s.ForMe && !s.ByMe:
			v.Note = s.Requester + " asked for this for you. Only they can withdraw it."
		case d.CanDecide || section != "approvals":
		case s.ForMe:
			v.Note = "This request is for you, so someone else decides it."
		case s.ByMe:
			v.Note = "You asked for this, so someone else decides it."
		case d.DecidedByMe:
			v.Note = "You approved it. It waits for another approver."
		default:
			v.Note = "You don't decide this request."
		}
	}
	if d.CanDecide && section == "approvals" {
		v.Decide = decidePanel(d, state)
	}

	// The facts, in management's order.
	add := func(f fact) { v.Facts = append(v.Facts, f) }
	add(fact{K: "For", V: s.Subject, Title: s.SubjectUsername})
	add(fact{K: "Asks for", V: s.Target, Title: s.TargetName, Extra: kindWord(s.Kind)})
	if s.Service != "" {
		service := fact{K: "Service", V: s.Service}
		if s.ServiceGone {
			service.Extra, service.Badge = s.Service+" no longer offers it", true
		}
		add(service)
	} else {
		add(fact{K: "Service", V: "None; asked in Management", Muted: true})
	}
	if s.Keep {
		has := "With no end"
		if d.HasUntil != "" {
			has = "Until " + dayLong(d.HasUntil)
		}
		add(fact{K: "Has it now", V: has})
	}
	if d.GivesLabel != d.Asked && s.Status != "rejected" && s.Status != "cancelled" {
		add(fact{K: "Asked for", V: d.Asked})
	}
	switch s.Status {
	case "pending":
		long := fact{K: "How long", V: d.GivesLabel}
		if d.GivesEnds != "" {
			long.Extra = "until " + dayLong(d.GivesEnds) + " if approved today"
		}
		add(long)
	case "approved":
		add(fact{K: "Given for", V: d.GivesLabel})
		if s.EndsOn != "" {
			add(fact{K: "Ends", V: dayLong(s.EndsOn)})
		}
	default:
		add(fact{K: "Asked for", V: d.Asked})
	}
	limit := "None"
	if d.TimeLimit != "" {
		limit = d.TimeLimit + " at most"
	}
	add(fact{K: "Time limit", V: limit})
	// Deciding, the reason is part of the decision.
	if v.Decide == nil {
		reason := fact{K: "Reason", V: d.Reason}
		if d.Reason == "" {
			reason.V, reason.Muted = "None given", true
		}
		add(reason)
	}
	add(fact{K: "Asked by", V: s.Requester, Title: s.RequesterUsername})
	add(fact{K: "Asked", V: when(s.CreatedAt)})
	add(fact{K: "Approvals", V: strconv.Itoa(s.Approvals) + " of " + strconv.Itoa(s.ApprovalsRequired)})
	for _, decision := range d.Decisions {
		if decision.Decision == "reject" {
			add(fact{K: "Rejected by", V: decision.Approver, Title: decision.ApproverUsername, Extra: decision.Reason, Quote: true})
			continue
		}
		label := "Decided by"
		if s.Status == "pending" {
			label = "Approved by"
		}
		add(fact{K: label, V: decision.Approver, Title: decision.ApproverUsername, Extra: forHow(decision.HowLong)})
	}

	// What it gives, the new groups first.
	fresh := 0
	for _, g := range d.Brings {
		row := bringRow{Title: g.DisplayName, Name: g.Name, New: !g.Has}
		switch {
		case !g.Has:
			fresh++
		case g.Until != "":
			row.Has = "Has it until " + dayLong(g.Until)
		default:
			row.Has = "Has it, no end"
		}
		v.Brings = append(v.Brings, row)
	}
	v.BringsCount = plural(len(d.Brings), "group", "groups") + " · " + strconv.Itoa(fresh) + " new"
	v.BringsWho = first(s.Subject)
	if s.ForMe {
		v.BringsWho = "You"
	}

	v.EarlierTitle = "Earlier requests for " + s.Target
	for _, e := range d.Earlier {
		v.Earlier = append(v.Earlier, requestRow(e, "/account/"+section+"/"))
	}
	if s.ForMe {
		v.EarlierNone = "You didn't ask for it before."
	} else {
		v.EarlierNone = first(s.Subject) + " didn't ask for it before."
	}
	for _, e := range d.History {
		v.History = append(v.History, historyRow{When: when(e.At), Text: e.Text, By: e.By})
	}
	return v
}

func decidePanel(d *p.RequestDetail, state *decideState) *decideView {
	s := d.Request
	panel := &decideView{Why: d.Reason, First: first(s.Subject), Requester: first(s.Requester), RequesterEmailed: d.RequesterEmailed, NeedsPassword: d.NeedsPassword, Unavailable: d.PasswordUnavailable,
		Target: s.Target, PasswordHint: s.Target + " gives rights in Management."}
	chosen := d.Gives
	if state != nil {
		panel.Rejecting, panel.Reason, panel.Error, panel.ErrorField = state.Rejecting, state.Reason, state.Error, state.Field
		if state.Duration != "" {
			chosen = state.Duration
		}
	}
	for _, c := range d.Choices {
		panel.Choices = append(panel.Choices, choiceView{Value: c.Code, Label: c.Label, Ends: c.Ends, Selected: c.Code == chosen})
	}
	if d.GivesLabel == "No end" {
		panel.AskedHint = panel.First + " asked for it with no end. You can shorten it."
	} else {
		panel.AskedHint = panel.First + " asked for " + strings.ToLower(d.GivesLabel) + ". You can shorten it."
	}
	if left := s.ApprovalsRequired - s.Approvals; left > 1 {
		panel.Left = plural(left-1, "more approval", "more approvals") + " needed after yours."
	} else {
		panel.Left = "Your approval is the last one needed."
	}
	return panel
}

// requestPage shows one request under Your requests or Approvals.
func (h *Handler) requestPage(w http.ResponseWriter, r *http.Request, b Commands, token p.Secret, section string, id p.ID,
	status int, message string, state *decideState) {
	data := page{View: "request", Message: message, Section: section}
	detail, err := b.Request(r.Context(), token, id)
	switch {
	case category(err) == "not_found":
		data.Request = &requestView{Back: "/account/requests", BackLabel: "Your requests"}
		if section == "approvals" {
			data.Request.Back, data.Request.BackLabel = "/account/approvals", "Approvals"
		}
		status = 404
	case err != nil:
		h.accountError(w, r, err)
		return
	default:
		data.Request = buildRequestView(detail, section, state)
	}
	if h.framed(w, r, b, token, &data) {
		render(w, status, data)
	}
}

// request serves a request's page and what is done there: a decision, under
// Approvals, or withdrawing one's own request.
func (h *Handler) request(w http.ResponseWriter, r *http.Request, b Commands) {
	section, id, action, _ := requestRoute(r.URL.Path)
	token, ok := h.signedInToken(w, r)
	if !ok {
		return
	}
	if r.Method == "GET" {
		h.requestPage(w, r, b, token, section, id, 200, h.takeFlash(w, r), nil)
		return
	}
	if action == "withdraw" {
		values, err := form(w, r, "csrf_token")
		if err != nil {
			h.requestPage(w, r, b, token, section, id, 400, "This form is no longer valid. Reload the page and try again.", nil)
			return
		}
		err = b.WithdrawServiceRequest(r.Context(), token, id, p.EmptyMutation{BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))})
		if err != nil {
			h.requestFailure(w, r, b, token, section, id, err, nil)
			return
		}
		h.flash(w, "Request withdrawn.")
		Redirect(w, r, "/account/requests/"+string(id))
		return
	}
	values, err := formOf(w, r, []string{"csrf_token", "decision", "duration"}, []string{"csrf_token", "decision", "duration", "password"},
		[]string{"csrf_token", "decision", "reason"})
	if err != nil {
		h.requestPage(w, r, b, token, section, id, 400, "This form is no longer valid. Reload the page and try again.", nil)
		return
	}
	decision := p.RequestDecision{Decision: values.Get("decision"), Duration: values.Get("duration"), Password: p.Password(values.Get("password")),
		BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))}
	state := &decideState{Duration: decision.Duration}
	if decision.Decision == "reject" {
		// Browsers send a line break as CRLF but count it as one character.
		decision.Reason = strings.TrimSpace(strings.ReplaceAll(values.Get("reason"), "\r\n", "\n"))
		state = &decideState{Rejecting: true, Reason: decision.Reason}
		switch {
		case decision.Reason == "":
			state.Error, state.Field = "Say why, so they know what to do instead.", "reason"
		case utf8.RuneCountInString(decision.Reason) > p.MaxReason:
			state.Error, state.Field = "Keep the reason under 500 characters.", "reason"
		}
		if state.Error != "" {
			h.requestPage(w, r, b, token, section, id, 422, "", state)
			return
		}
	}
	if !validDTO(decision) {
		h.requestPage(w, r, b, token, section, id, 400, "This form is no longer valid. Reload the page and try again.", nil)
		return
	}
	outcome, err := b.DecideRequest(r.Context(), token, id, decision)
	if err != nil {
		h.requestFailure(w, r, b, token, section, id, err, state)
		return
	}
	if outcome.Next != "" {
		h.flash(w, outcome.Message+" The next request waiting for you is below.")
		Redirect(w, r, "/account/approvals/"+string(outcome.Next))
		return
	}
	h.flash(w, outcome.Message)
	Redirect(w, r, "/account/approvals")
}

func (h *Handler) requestFailure(w http.ResponseWriter, r *http.Request, b Commands, token p.Secret, section string, id p.ID, err error, state *decideState) {
	if state == nil {
		state = &decideState{}
	}
	switch category(err) {
	case "authentication_required":
		h.accountError(w, r, err)
		return
	case "authentication_failed":
		state.Error, state.Field = "That password was not accepted.", "password"
		h.requestPage(w, r, b, token, section, id, 401, "", state)
	case "fresh_authentication_required":
		state.Error, state.Field = "Enter your password to approve it.", "password"
		h.requestPage(w, r, b, token, section, id, 401, "", state)
	case "state_changed":
		h.requestPage(w, r, b, token, section, id, 409, "This request changed in the meantime. Look at it again before you decide.", nil)
	case "not_found":
		h.requestPage(w, r, b, token, section, id, 404, "", nil)
	case "invalid_request", "csrf_invalid", "origin_invalid":
		h.requestPage(w, r, b, token, section, id, 400, "This form is no longer valid. Reload the page and try again.", nil)
	default:
		status, message := failure(err)
		h.requestPage(w, r, b, token, section, id, status, message, nil)
	}
}
