package httpui

import (
	"net/http"
	"strings"

	"grant/internal/application"
)

const activityPage = 50

// activityChoice is an option of Activity's When and What, with how many
// changes it would show.
type activityChoice struct {
	Value, Label string
	Count        int
	On           bool
}

type activityData struct {
	Events              []historyEventView
	Total               int
	Window, Kind, Actor string
	Text                string
	Windows, Kinds      []activityChoice
	Pager               pager
	Filtered            bool
	// Mail is account email that waits or that Grant gave up on; shown
	// when there is some, or when the Emails filter is on.
	Mail     application.MailState
	ShowMail bool
}

var activityWindowLabels = map[string]string{"today": "Today", "yesterday": "Yesterday", "7d": "Last 7 days", "30d": "Last 30 days", "all": "Everything"}

var activityKindLabels = map[string]string{"": "Every change", application.ActivityAccess: "Access given or ended",
	application.ActivityRequests: "Requests", application.ActivityAccounts: "Accounts and passwords",
	application.ActivityCatalog: "Groups, roles and domains", application.ActivityMail: "Emails", application.ActivitySignIns: "Sign-ins"}

// activity is every change in Grant, for root owners: newest first, by period,
// kind, who did it and the names involved.
func (u *UI) activity(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := application.ActivityFilter{Window: q.Get("when"), Kind: q.Get("kind"), Actor: strings.TrimSpace(q.Get("by")),
		Text: q.Get("q"), Limit: activityPage}
	if _, ok := activityWindowLabels[f.Window]; !ok {
		f.Window = "all"
	}
	if _, ok := activityKindLabels[f.Kind]; !ok {
		f.Kind = ""
	}
	n := pageNumber(r)
	f.Offset = n * activityPage
	result, err := u.app.ListActivity(r.Context(), f)
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	data := activityData{Events: historyEventViews(result.Events), Total: result.Total, Window: f.Window, Kind: f.Kind,
		Actor: f.Actor, Text: f.Text, Pager: newPagerSized(r, n, result.Total, activityPage),
		Filtered: f.Actor != "" || strings.TrimSpace(f.Text) != ""}
	for _, window := range application.ActivityWindows {
		data.Windows = append(data.Windows, activityChoice{window, activityWindowLabels[window], result.Counts[window][f.Kind], window == f.Window})
	}
	for _, kind := range append([]string{""}, application.ActivityKinds...) {
		data.Kinds = append(data.Kinds, activityChoice{kind, activityKindLabels[kind], result.Counts[f.Window][kind], kind == f.Kind})
	}
	if data.Mail, err = u.app.MailState(r.Context()); err != nil {
		u.appError(w, r, err, "/")
		return
	}
	data.ShowMail = f.Kind == application.ActivityMail || data.Mail.Waiting > 0 || data.Mail.GaveUp > 0
	u.render(w, r, http.StatusOK, "activity", page{Title: "Activity", Data: data})
}

// mailReason says in a few words why an email wasn't sent, from the step
// and reply Grant recorded ("RCPT TO: 550 5.1.1 ..."); the reply itself
// shows on demand.
func mailReason(detail string) string {
	step, reply, found := strings.Cut(detail, ": ")
	if !found {
		step, reply = "", detail
	}
	code := ""
	if fields := strings.Fields(reply); len(fields) > 0 && len(fields[0]) == 3 && strings.Trim(fields[0], "0123456789") == "" {
		code = fields[0]
	}
	switch {
	case step == "connecting to the relay" || detail == "the relay could not be reached":
		return "Can't reach the relay"
	case step == "checking the message" || detail == "the stored message is not valid":
		return "Grant couldn't make the email"
	case code == "":
		if step == "TLS" || step == "STARTTLS" {
			return "TLS with the relay failed"
		}
		return "The connection to the relay failed"
	case strings.HasPrefix(code, "4"):
		return "The relay asked to try later"
	case step == "signing in to the relay":
		return "The relay refused Grant's sign-in"
	case step == "RCPT TO":
		return "The relay refused the address"
	}
	return "The relay refused it"
}
