package httpapi

import (
	"fmt"
	"net/http"
	"strings"

	"grant/internal/application"
)

// The password rules apply to every person. Root owners change them; Grant
// then applies them to LDAP, which ldap_status reports.

type passwordRulesJSON struct {
	Type              string `json:"type"`
	Revision          int64  `json:"revision"`
	MinimumLength     int    `json:"minimum_length"`
	MaximumLength     int    `json:"maximum_length"`
	MaximumAgeSeconds int    `json:"maximum_age_seconds"`
	HistoryCount      int    `json:"history_count"`
	// RequireMix asks for an uppercase and a lowercase letter and a digit;
	// RequireSpecial for a character other than those.
	RequireMix     bool   `json:"require_character_mix"`
	RequireSpecial bool   `json:"require_special_character"`
	LDAPStatus     string `json:"ldap_status"`
}

func passwordRulesOut(v application.PersonPasswordPolicy) passwordRulesJSON {
	status := v.ProjectionStatus
	if status == "applied" && !v.Projected() {
		status = "pending"
	}
	return passwordRulesJSON{"password_rules", v.Revision, v.MinimumLength, v.MaximumLength, v.MaximumAgeSeconds, v.HistoryCount, v.RequireMix, v.RequireSpecial, status}
}

// passwordRulesETag names the revision and the LDAP status, because GET
// returns both: a client holding the ETag from before LDAP caught up gets the
// new status, not 304.
func passwordRulesETag(v passwordRulesJSON) string {
	return fmt.Sprintf(`"password_rules-%d.%s"`, v.Revision, v.LDAPStatus)
}

// passwordRulesRevision reads If-Match for an edit. Only the revision counts:
// LDAP catching up never refuses an edit. An ETag without the status is
// accepted too.
func passwordRulesRevision(w http.ResponseWriter, r *http.Request) (int64, bool) {
	value := r.Header.Get("If-Match")
	for _, status := range []string{"pending", "applied", "failed"} {
		if trimmed, ok := strings.CutSuffix(value, "."+status+`"`); ok {
			r = r.Clone(r.Context())
			r.Header.Set("If-Match", trimmed+`"`)
			break
		}
	}
	return requireIfMatch(w, r, "password_rules")
}

type passwordRulesPatch struct {
	MinimumLength     optional[int]  `json:"minimum_length"`
	MaximumAgeSeconds optional[int]  `json:"maximum_age_seconds"`
	HistoryCount      optional[int]  `json:"history_count"`
	RequireMix        optional[bool] `json:"require_character_mix"`
	RequireSpecial    optional[bool] `json:"require_special_character"`
}

func (body passwordRulesPatch) nullable() map[string]nullable {
	return map[string]nullable{"minimum_length": body.MinimumLength, "maximum_age_seconds": body.MaximumAgeSeconds, "history_count": body.HistoryCount, "require_character_mix": body.RequireMix, "require_special_character": body.RequireSpecial}
}

func (a *API) getPasswordRules(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	v, err := a.app.PersonPasswordPolicy(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := passwordRulesOut(v)
	if conditionalNotModified(w, r, passwordRulesETag(out)) {
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) patchPasswordRules(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	revision, ok := passwordRulesRevision(w, r)
	if !ok {
		return
	}
	var body passwordRulesPatch
	if !decodeJSON(w, r, mergePatchMediaType, &body) || !rejectNulls(w, r, body.nullable()) {
		return
	}
	current, err := a.app.PersonPasswordPolicy(r.Context())
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	minimum, age, history, mix, special := current.MinimumLength, current.MaximumAgeSeconds, current.HistoryCount, current.RequireMix, current.RequireSpecial
	if body.MinimumLength.Present {
		minimum = body.MinimumLength.Value
	}
	if body.MaximumAgeSeconds.Present {
		age = body.MaximumAgeSeconds.Value
	}
	if body.HistoryCount.Present {
		history = body.HistoryCount.Value
	}
	if body.RequireMix.Present {
		mix = body.RequireMix.Value
	}
	if body.RequireSpecial.Present {
		special = body.RequireSpecial.Value
	}
	v, err := a.app.SetPersonPasswordPolicy(r.Context(), revision, minimum, age, history, mix, special)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	out := passwordRulesOut(v)
	w.Header().Set("ETag", passwordRulesETag(out))
	writeJSON(w, http.StatusOK, out)
}
