package httpui

import (
	"net/http"
	"strconv"

	"grant/internal/application"
)

// The password rules apply to every person. The page shows expiry in days.

type passwordRulesData struct {
	Revision                                 int64
	MinimumLength, MaximumLength, ExpiryDays int
	HistoryCount                             int
	RequireMix, RequireSpecial               bool
	LDAPStatus                               string
}

func newPasswordRulesData(v application.PersonPasswordPolicy) passwordRulesData {
	status := v.ProjectionStatus
	if status == "applied" && !v.Projected() {
		status = "pending"
	}
	return passwordRulesData{Revision: v.Revision, MinimumLength: v.MinimumLength, MaximumLength: v.MaximumLength,
		ExpiryDays: (v.MaximumAgeSeconds + 86399) / 86400, HistoryCount: v.HistoryCount, RequireMix: v.RequireMix, RequireSpecial: v.RequireSpecial, LDAPStatus: status}
}

func (u *UI) passwordRules(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.PersonPasswordPolicy(r.Context())
	if err != nil {
		u.appError(w, r, err, "/")
		return
	}
	u.render(w, r, http.StatusOK, "password_rules", page{Title: "Password rules", Data: newPasswordRulesData(v)})
}

func (u *UI) passwordRulesSave(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	rev, err := revision(r)
	number := func(name string) int {
		value, parseErr := strconv.Atoi(r.PostForm.Get(name))
		if parseErr != nil && err == nil {
			err = &application.AppError{Kind: application.KindValidation, Field: name, Message: "enter whole numbers"}
		}
		return value
	}
	minimum, days, history := number("minimum_length"), number("expiry_days"), number("history_count")
	mix, special := r.PostForm.Get("require_mix") == "true", r.PostForm.Get("require_special") == "true"
	if err == nil && (days < 0 || days > 365) {
		err = &application.AppError{Kind: application.KindValidation, Field: "expiry_days", Message: "expiry must be 0 (never) to 365 days"}
	}
	if err == nil {
		_, err = u.app.SetPersonPasswordPolicy(r.Context(), rev, minimum, days*86400, history, mix, special)
	}
	if err != nil {
		current, readErr := u.app.PersonPasswordPolicy(r.Context())
		if readErr != nil {
			u.appError(w, r, readErr, "/")
			return
		}
		data := newPasswordRulesData(current)
		data.MinimumLength, data.ExpiryDays, data.HistoryCount, data.RequireMix, data.RequireSpecial = minimum, days, history, mix, special
		u.render(w, r, statusFor(err), "password_rules", page{Title: "Password rules", Error: errorMessage(err), Data: data})
		return
	}
	u.done(w, r, "/settings/password-rules", "Saved. LDAP gets them within ten seconds; new passwords must follow them.")
}
