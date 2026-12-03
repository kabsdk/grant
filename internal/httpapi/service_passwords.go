package httpapi

import (
	"net/http"
	"time"

	"grant/internal/application"
)

// The passwords Grant keeps for service accounts. Only the reveal response
// carries a password; every API response is already marked no-store.

type servicePasswordJSON struct {
	Type      string     `json:"type"`
	Username  string     `json:"username"`
	State     string     `json:"state"`
	CreatedAt *time.Time `json:"created_at"`
	WrittenAt *time.Time `json:"written_at"`
}

type servicePasswordRevealJSON struct {
	Type      string    `json:"type"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	CreatedAt time.Time `json:"created_at"`
}

func servicePasswordOut(v application.ServicePasswordStatus) servicePasswordJSON {
	return servicePasswordJSON{Type: "service_password", Username: v.Username, State: v.State, CreatedAt: v.CreatedAt, WrittenAt: v.WrittenAt}
}

func (a *API) getServicePassword(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) {
		return
	}
	status, err := a.app.ServicePassword(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, servicePasswordOut(status))
}

// revealServicePassword is a POST because showing a password is recorded in
// the history, and must never be prefetched or cached.
func (a *API) revealServicePassword(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	shown, err := a.app.ShowServicePassword(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, servicePasswordRevealJSON{Type: "service_password_reveal", Username: shown.Username,
		Password: shown.Password, CreatedAt: shown.CreatedAt})
}

// changeServicePassword makes a new password. LDAP gets it at the next sync,
// so the answer is 202 and never contains the password.
func (a *API) changeServicePassword(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	status, err := a.app.ChangeServicePassword(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/users/"+status.Username+"/service-password")
	writeJSON(w, http.StatusAccepted, servicePasswordOut(status))
}

type passwordResetJSON struct {
	Type     string `json:"type"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

// sendPasswordReset emails a person a link to set a new password; using it
// also verifies their address. Only the person chooses the password.
func (a *API) sendPasswordReset(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	reset, err := a.app.SendPasswordReset(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, passwordResetJSON{Type: "password_reset", Username: reset.Username, Email: reset.Email})
}

type resetLinkJSON struct {
	Type      string    `json:"type"`
	Username  string    `json:"username"`
	Link      string    `json:"link"`
	ExpiresAt time.Time `json:"expires_at"`
	// Notified says the person's confirmed address is told, without the
	// link, that it was made.
	Notified bool `json:"notified"`
}

// makeResetLink makes a person a single-use link to set a new password and
// returns it, once, for the caller to hand over; Grant never emails it. The
// response is the only copy, so like a revealed service password it is
// never cached. Nothing about it is kept for an idempotent replay.
func (a *API) makeResetLink(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	made, err := a.app.MakePasswordResetLink(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusCreated, resetLinkJSON{Type: "password_reset_link", Username: made.Username, Link: made.Link, ExpiresAt: made.ExpiresAt, Notified: made.Notified})
}

type emailVerificationJSON struct {
	Type     string `json:"type"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

// sendEmailVerification asks a person to sign in and confirm their address.
func (a *API) sendEmailVerification(w http.ResponseWriter, r *http.Request) {
	if !requireNoQuery(w, r) || !requireEmptyBody(w, r) {
		return
	}
	sent, err := a.app.SendEmailVerification(r.Context(), r.PathValue("username"))
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, emailVerificationJSON{Type: "email_verification", Username: sent.Username, Email: sent.Email})
}
