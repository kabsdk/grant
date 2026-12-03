package httpui

import (
	"net/http"
	"time"

	"grant/internal/application"
)

type servicePasswordData struct {
	UserID, Username, Password, State string
	CreatedAt                         time.Time
}

// servicePasswordShow shows a service account's password. It answers a POST,
// so the password is never in a URL, and every page is marked no-store.
func (u *UI) servicePasswordShow(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	shown, err := u.app.ShowServicePassword(r.Context(), user.Username)
	if err != nil {
		u.appError(w, r, err, "/users/"+user.ID)
		return
	}
	u.render(w, r, http.StatusOK, "service_password_show", page{Title: "Password of " + user.Username,
		Data: servicePasswordData{UserID: user.ID, Username: shown.Username, Password: shown.Password, CreatedAt: shown.CreatedAt}})
}

func (u *UI) servicePasswordChangeConfirm(w http.ResponseWriter, r *http.Request) {
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	if !u.permissions(r, "user", user.ID)[application.ActionManageServicePasswords] {
		u.forbidden(w, r)
		return
	}
	status, err := u.app.ServicePassword(r.Context(), user.Username)
	if err != nil {
		u.appError(w, r, err, "/users/"+user.ID)
		return
	}
	u.render(w, r, http.StatusOK, "service_password_change", page{Title: "Change the password of " + user.Username,
		Data: servicePasswordData{UserID: user.ID, Username: user.Username, State: status.State}})
}

func (u *UI) servicePasswordChange(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	if _, err := u.app.ChangeServicePassword(r.Context(), user.Username); err != nil {
		u.appError(w, r, err, "/users/"+user.ID)
		return
	}
	http.Redirect(w, r, "/users/"+user.ID, http.StatusSeeOther)
}

type noticeData struct {
	Heading, Message, BackURL, BackLabel string
}

// passwordReset emails the person a link to set a new password. Only they
// choose it.
func (u *UI) passwordReset(w http.ResponseWriter, r *http.Request) {
	u.accountEmail(w, r, "Password link sent", func(username string) (application.AccountEmail, error) {
		return u.app.SendPasswordReset(r.Context(), username)
	}, func(sent application.AccountEmail) string {
		return "Grant is emailing " + sent.Username + " a link to set a new password at " + sent.Email +
			". The link works for 24 hours; using it also verifies the address."
	})
}

type resetLinkData struct {
	UserID, Username, Link string
	ExpiresAt              time.Time
	Notified               bool
}

// resetLink makes a person a single-use link to set a new password and
// shows it once, for the administrator to hand over; Grant never emails it.
// It answers a POST, so the link is never in a URL, history or a cache:
// every management page is no-store, and the link isn't kept anywhere else.
func (u *UI) resetLink(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	made, err := u.app.MakePasswordResetLink(r.Context(), user.Username)
	if err != nil {
		u.appError(w, r, err, "/users/"+user.ID)
		return
	}
	w.Header().Set("Pragma", "no-cache")
	u.render(w, r, http.StatusOK, "reset_link", page{Title: "Reset link for " + user.Username, Data: resetLinkData{UserID: user.ID,
		Username: made.Username, Link: made.Link, ExpiresAt: made.ExpiresAt, Notified: made.Notified}})
}

// emailVerification asks the person to sign in and confirm their address.
func (u *UI) emailVerification(w http.ResponseWriter, r *http.Request) {
	u.accountEmail(w, r, "Verification email sent", func(username string) (application.AccountEmail, error) {
		return u.app.SendEmailVerification(r.Context(), username)
	}, func(sent application.AccountEmail) string {
		return "Grant is emailing " + sent.Username + " a link to verify " + sent.Email +
			". They sign in and confirm; their password stays. The link works for 24 hours."
	})
}

func (u *UI) accountEmail(w http.ResponseWriter, r *http.Request, heading string, send func(string) (application.AccountEmail, error), message func(application.AccountEmail) string) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	sent, err := send(user.Username)
	if err != nil {
		u.appError(w, r, err, "/users/"+user.ID)
		return
	}
	u.render(w, r, http.StatusOK, "notice", page{Title: heading, Data: noticeData{
		Heading: heading, Message: message(sent), BackURL: "/users/" + user.ID, BackLabel: "Back to " + sent.Username}})
}
