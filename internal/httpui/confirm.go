package httpui

import (
	"net/http"
	"net/url"

	"grant/internal/application"
)

// confirmData is the page where a signed-in person confirms it's them before
// a sensitive action.
type confirmData struct {
	Next, Method, ProviderName string
	Administrator              bool
}

// confirmFirst sends a person whose action needs a recent confirmation to
// confirm it's them, then back to next. It reports whether it did.
func (u *UI) confirmFirst(w http.ResponseWriter, r *http.Request, err error, next string) bool {
	if !application.IsKind(err, application.KindUnconfirmed) {
		return false
	}
	http.Redirect(w, r, "/confirm?next="+url.QueryEscape(safeNext(next)), http.StatusSeeOther)
	return true
}

// confirmedOr shows a form that always ends in a sensitive action only to a
// person who confirmed it's them recently; others confirm first. It reports
// whether the form may be shown.
func (u *UI) confirmedOr(w http.ResponseWriter, r *http.Request) bool {
	identity, ok := uiIdentity(r.Context())
	if u.app == nil || !ok || !identity.Principal.ConfirmedUntil.IsZero() {
		return true
	}
	http.Redirect(w, r, "/confirm?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
	return false
}

func (u *UI) confirmForm(w http.ResponseWriter, r *http.Request) {
	u.renderConfirm(w, r, http.StatusOK, "", safeNext(r.URL.Query().Get("next")))
}

func (u *UI) renderConfirm(w http.ResponseWriter, r *http.Request, status int, message, next string) {
	identity, _ := uiIdentity(r.Context())
	method := identity.Principal.SignedInWith
	data := confirmData{Next: next, Method: method, ProviderName: u.providerName, Administrator: method == application.BreakGlassUsername}
	u.render(w, r, status, "confirm", page{Title: "Confirm it's you", Error: message, Data: data})
}

// confirm checks the password of the person at this session: the one they
// signed in with.
func (u *UI) confirm(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	next := safeNext(r.PostForm.Get("next"))
	err := u.app.ConfirmWebSession(r.Context(), application.PasswordAttempt{Password: r.PostForm.Get("password"),
		Address: u.visitor(r), KnownBrowser: u.knownBrowser(r)})
	switch {
	case err == nil:
		u.done(w, r, next, "Confirmed. You won't be asked again for 10 minutes.")
	case application.IsKind(err, application.KindUnauthorized):
		u.renderConfirm(w, r, http.StatusUnauthorized, "Wrong password.", next)
	case application.IsKind(err, application.KindRateLimited), application.IsKind(err, application.KindUnavailable),
		application.IsKind(err, application.KindValidation):
		u.renderConfirm(w, r, statusFor(err), errorMessage(err), next)
	default:
		u.appError(w, r, err, next)
	}
}

// confirmOIDC sends the person to the provider to sign in again.
func (u *UI) confirmOIDC(w http.ResponseWriter, r *http.Request) {
	attempt, err := u.app.BeginOIDCConfirm(r.Context(), safeNext(r.URL.Query().Get("next")))
	if err != nil {
		u.renderConfirm(w, r, statusFor(err), errorMessage(err), safeNext(r.URL.Query().Get("next")))
		return
	}
	u.setOIDCStateCookie(w, attempt.State, oidcStateCookieSeconds)
	http.Redirect(w, r, attempt.URL, http.StatusSeeOther)
}
