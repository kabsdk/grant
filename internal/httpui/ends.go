package httpui

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"grant/internal/application"
)

// When access ends: the choice of how long, the end beside what was given
// directly, and the page that changes it.

// howLongData is a choice of how long access lasts: No end when nothing caps
// it, each length up to the time limit, or a date. Min and Max bound the date
// field, empty for no bound; Date is its value.
type howLongData struct {
	// ID is the select's, for a label.
	ID               string
	Options          []howLongOption
	Min, Max, Date   string
	DateChosen       bool
	Limit, LimitText string
}

type howLongOption struct {
	Value, Label string
	Selected     bool
}

// howLongChoice offers how long something with a time limit (empty for none)
// may last. current is the end to start from on a change, nil otherwise.
func howLongChoice(limit string, current *time.Time, change bool) howLongData {
	today := application.Today()
	d := howLongData{Min: today.AddDate(0, 0, 1).Format(time.DateOnly), Limit: limit, LimitText: application.LimitLabel(limit)}
	selected := limit
	if selected == "" {
		selected = "none"
	}
	if change {
		selected = "date"
		if current == nil {
			selected = "none"
		}
	}
	if limit == "" {
		d.Options = append(d.Options, howLongOption{Value: "none", Label: "No end", Selected: selected == "none"})
	} else {
		d.Max = application.LimitEnd(limit, today).Format(time.DateOnly)
	}
	for _, l := range application.TimeLimits {
		if application.LimitRank(l) <= application.LimitRank(limit) {
			d.Options = append(d.Options, howLongOption{Value: l, Label: application.LimitLabel(l), Selected: selected == l})
		}
	}
	d.Options = append(d.Options, howLongOption{Value: "date", Label: "Until a date…", Selected: selected == "date"})
	d.DateChosen = selected == "date"
	d.Date = today.AddDate(0, 0, 14).Format(time.DateOnly)
	if current != nil {
		d.Date = current.Format(time.DateOnly)
	} else if d.Max != "" && d.Date > d.Max {
		d.Date = d.Max
	}
	return d
}

// choose marks what a form sent back as chosen.
func (d *howLongData) choose(value, date string) {
	for i := range d.Options {
		d.Options[i].Selected = d.Options[i].Value == value
	}
	d.DateChosen = value == "date"
	if date != "" {
		d.Date = date
	}
}

// readHowLong reads a how-long choice: nil is no end, or with a time limit,
// the limit.
func readHowLong(r *http.Request) (*time.Time, error) {
	switch choice := r.PostForm.Get("how_long"); choice {
	case "", "none":
		return nil, nil
	case "date":
		day, err := time.Parse(time.DateOnly, strings.TrimSpace(r.PostForm.Get("ends_on")))
		if err != nil {
			return nil, &application.AppError{Kind: application.KindValidation, Field: "ends_on", Message: "choose the last day"}
		}
		return &day, nil
	default:
		if application.LimitLabel(choice) == "" {
			return nil, &application.AppError{Kind: application.KindValidation, Field: "how_long", Message: "choose how long"}
		}
		end := application.LimitEnd(choice, application.Today())
		return &end, nil
	}
}

// withinLimit is the end a direct add gets: the one chosen, cut to the time
// limit when it is longer.
func withinLimit(chosen *time.Time, limit string) *time.Time {
	if limit == "" {
		return chosen
	}
	latest := application.LimitEnd(limit, application.Today())
	if chosen == nil || chosen.After(latest) {
		return &latest
	}
	return chosen
}

// addedSaying is the message after giving someone something.
func addedSaying(what string, end *time.Time) string {
	if end == nil {
		return what + ", with no end."
	}
	return what + " until " + end.Format(time.DateOnly) + "."
}

// endsTitle says how soon an end is, for its tooltip: within 30 days only.
func endsTitle(end *time.Time) string {
	if end == nil {
		return ""
	}
	switch n := int(end.Sub(application.Today()).Hours() / 24); {
	case n <= 0:
		return "Today is the last day"
	case n <= 30:
		return "In " + plural(n, "day", "days")
	}
	return ""
}

// localNext is where a form returns to: a path on this site, or fallback.
func localNext(next, fallback string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		return fallback
	}
	return next
}

// accessEndData is the page that changes when a direct membership or role
// assignment ends.
type accessEndData struct {
	Kind, TargetName, TargetTitle, Username, AccountName string
	Current                                              *time.Time
	DirectAdd                                            bool
	// Kept is another way the account has the group that lasts longer,
	// KeptVia its first group or role and KeptEnds its end.
	Kept     bool
	KeptVia  string
	KeptRole bool
	KeptEnds *time.Time
	HowLong  howLongData
	Next     string
}

// endTarget is the group or role a change-end page is about.
type endTarget struct {
	ID, Name, Title, Limit string
	DirectAdd, Builtin     bool
}

func (u *UI) accessEndTarget(r *http.Request, kind string) (endTarget, error) {
	if kind == "group" {
		g, err := u.app.GetGroup(r.Context(), r.PathValue("id"))
		return endTarget{g.ID, g.Name, g.DisplayName, g.TimeLimit, g.DirectAdd, g.Builtin}, err
	}
	role, err := u.app.GetRole(r.Context(), r.PathValue("id"))
	return endTarget{role.ID, role.Name, role.DisplayName, role.TimeLimit, role.DirectAdd, role.Builtin}, err
}

func (u *UI) groupEndPage(w http.ResponseWriter, r *http.Request) { u.accessEndPage(w, r, "group", "") }
func (u *UI) roleEndPage(w http.ResponseWriter, r *http.Request)  { u.accessEndPage(w, r, "role", "") }
func (u *UI) groupEndSave(w http.ResponseWriter, r *http.Request) { u.accessEndSave(w, r, "group") }
func (u *UI) roleEndSave(w http.ResponseWriter, r *http.Request)  { u.accessEndSave(w, r, "role") }

func (u *UI) accessEndPage(w http.ResponseWriter, r *http.Request, kind, message string) {
	t, err := u.accessEndTarget(r, kind)
	back := "/" + kind + "s/" + r.PathValue("id") + "/members"
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	id, name, limit := t.ID, t.Name, t.Limit
	if !u.permissions(r, kind, id)[application.ActionManageMembers] {
		u.forbidden(w, r)
		return
	}
	user, err := u.app.FindUserByUsername(r.Context(), r.PathValue("username"))
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	next := r.URL.Query().Get("next")
	if r.Method == http.MethodPost {
		next = r.PostForm.Get("next")
	}
	data := accessEndData{Kind: kind, TargetName: name, TargetTitle: t.Title, Username: user.Username, AccountName: user.DisplayName,
		DirectAdd: t.DirectAdd, Next: localNext(next, "/"+kind+"s/"+name+"/members")}
	found := false
	if kind == "group" {
		access, err := u.app.UserGroupAccess(r.Context(), user.ID, id)
		if err != nil {
			u.appError(w, r, err, back)
			return
		}
		for _, g := range access {
			for _, way := range g.Ways {
				if len(way.Path) == 2 {
					found, data.Current = true, way.EndsOn
				}
			}
			for _, way := range g.Ways {
				if len(way.Path) > 2 && (!data.Kept || application.EndsLater(way.EndsOn, data.KeptEnds)) {
					data.Kept, data.KeptVia, data.KeptRole, data.KeptEnds = true, way.Path[1], way.PathTypes[1] == "role", way.EndsOn
				}
			}
		}
		data.Kept = data.Kept && found && application.EndsLater(data.KeptEnds, data.Current)
	} else if !t.Builtin {
		if found, data.Current, err = u.app.RoleEnd(r.Context(), user.ID, id); err != nil {
			u.appError(w, r, err, back)
			return
		}
	}
	if !found {
		u.appError(w, r, &application.AppError{Kind: application.KindNotFound, Message: user.Username + " doesn't have " + name + " directly"}, back)
		return
	}
	data.HowLong = howLongChoice(limit, data.Current, true)
	data.HowLong.ID = "how_long"
	status := http.StatusOK
	if message != "" {
		status = http.StatusUnprocessableEntity
		data.HowLong.choose(r.PostForm.Get("how_long"), r.PostForm.Get("ends_on"))
	}
	u.render(w, r, status, "access_end", page{Title: "Change when access ends", Error: message, Data: data})
}

func (u *UI) accessEndSave(w http.ResponseWriter, r *http.Request, kind string) {
	if !u.mutationOK(w, r) {
		return
	}
	t, err := u.accessEndTarget(r, kind)
	if err != nil {
		u.appError(w, r, err, "/"+kind+"s")
		return
	}
	id, name := t.ID, t.Name
	user, err := u.app.FindUserByUsername(r.Context(), r.PathValue("username"))
	if err != nil {
		u.appError(w, r, err, "/"+kind+"s/"+name+"/members")
		return
	}
	end, err := readHowLong(r)
	if err == nil {
		_, err = u.app.SetAccessEnd(r.Context(), application.AccessEnd{UserID: user.ID, Kind: kind, TargetID: id, EndsOn: end})
	}
	if err != nil {
		if application.IsKind(err, application.KindValidation) || application.IsKind(err, application.KindGoverned) {
			u.accessEndPage(w, r, kind, errorMessage(err))
			return
		}
		u.appError(w, r, err, "/"+kind+"s/"+name+"/members")
		return
	}
	next := localNext(r.PostForm.Get("next"), "/"+kind+"s/"+name+"/members")
	if end == nil {
		u.done(w, r, next, user.Username+" has "+name+" with no end now.")
		return
	}
	u.done(w, r, next, user.Username+" has "+name+" until "+end.Format(time.DateOnly)+".")
}

// shortenData is the page that asks before a shorter time limit moves the end
// of longer direct access.
type shortenData struct {
	Name, Title, LimitText, Ends, Action, BackURL string
	Over                                          application.LongerThanLimit
	Fields                                        []formField
}

type formField struct{ Name, Value string }

// askToShorten shows the shorten page, and reports so, when an edit would
// move the end of someone's direct access and the form hasn't agreed yet.
func (u *UI) askToShorten(w http.ResponseWriter, r *http.Request, kind, id string, data formData) bool {
	if r.PostForm.Get("shorten") == "yes" || data.TimeLimit == "" {
		return false
	}
	var current, title, name string
	if kind == "group" {
		g, err := u.app.GetGroup(r.Context(), id)
		if err != nil {
			return false
		}
		current, title, name = g.TimeLimit, g.DisplayName, g.Name
	} else {
		role, err := u.app.GetRole(r.Context(), id)
		if err != nil {
			return false
		}
		current, title, name = role.TimeLimit, role.DisplayName, role.Name
	}
	if application.LimitRank(data.TimeLimit) >= application.LimitRank(current) {
		return false
	}
	over, err := u.app.AccountsOverLimit(r.Context(), kind, id, data.TimeLimit)
	if err != nil || over.Accounts == 0 {
		return false // the save reports a refusal itself
	}
	d := shortenData{Name: name, Title: title, LimitText: application.LimitLabel(data.TimeLimit),
		Ends: application.LimitEnd(data.TimeLimit, application.Today()).Format(time.DateOnly), Over: over,
		Action: "/" + kind + "s/" + id + "/edit", BackURL: "/" + kind + "s/" + name}
	for key, values := range r.PostForm {
		if key == "csrf_token" || key == "shorten" {
			continue
		}
		for _, v := range values {
			d.Fields = append(d.Fields, formField{key, v})
		}
	}
	sort.Slice(d.Fields, func(i, j int) bool { return d.Fields[i].Name < d.Fields[j].Name })
	u.render(w, r, http.StatusOK, "shorten_confirm", page{Title: "Shorten access", Data: d})
	return true
}

// savedSaying is the message after an edit: with an agreed shorter limit, how
// many accounts it moved and to when. Counted before the save, which moves them.
func (u *UI) savedSaying(r *http.Request, kind, id string, data formData) string {
	if r.PostForm.Get("shorten") != "yes" || data.TimeLimit == "" {
		return "Saved."
	}
	over, err := u.app.AccountsOverLimit(r.Context(), kind, id, data.TimeLimit)
	if err != nil || over.Accounts == 0 {
		return "Saved."
	}
	ends := application.LimitEnd(data.TimeLimit, application.Today()).Format(time.DateOnly)
	if over.Accounts == 1 {
		return "Saved. 1 account now has it until " + ends + "."
	}
	return fmt.Sprintf("Saved. %d accounts now have it until %s.", over.Accounts, ends)
}
