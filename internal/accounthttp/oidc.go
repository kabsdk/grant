package accounthttp

import (
	"net/http"
	"net/url"

	p "grant/internal/accountprotocol"
)

// oidcStart sends the browser from the sign-in form to the provider.
func (h *Handler) oidcStart(w http.ResponseWriter, r *http.Request, backend Commands) {
	if h.config.SignInMethod != "oidc" {
		http.Error(w, "Not found.", http.StatusNotFound)
		return
	}
	values, err := form(w, r, "csrf_token")
	if err != nil {
		h.loginPage(w, r, backend, 400, "This form is no longer valid. Try again.", "")
		return
	}
	token, err := h.readCookie(r, p.PreauthenticationFamily)
	if err != nil {
		h.loginPage(w, r, backend, 401, "Your sign-in form expired. Try again.", "")
		return
	}
	start, err := backend.BeginOIDC(r.Context(), token, h.browserContext(r, p.Secret(values.Get("csrf_token"))))
	if err != nil {
		status, message := failure(err)
		h.loginPage(w, r, backend, status, message, "")
		return
	}
	// The only redirect away from selfservice: the provider address Grant
	// made itself. Nothing the browser sent chooses it.
	u, err := url.Parse(start.URL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Scheme != "https" && u.Scheme != "http" {
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return
	}
	if h.setCredential(w, p.OIDCCorrelationFamily, start.Correlation, start.ExpiresAt) != nil {
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, start.URL, http.StatusSeeOther)
}

// oidcCallback signs the person in when the provider sends them back.
func (h *Handler) oidcCallback(w http.ResponseWriter, r *http.Request, backend Commands) {
	if h.config.SignInMethod != "oidc" {
		http.Error(w, "Not found.", http.StatusNotFound)
		return
	}
	again := func(status int, message string) {
		accountResult(w, status, "Sign in", resultPage{Message: message, NextURL: "/login", NextLabel: "Sign in"})
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	correlation, cookieErr := h.readCookie(r, p.OIDCCorrelationFamily)
	h.clearCookie(w, p.OIDCCorrelationFamily)
	if err != nil || len(query["state"]) != 1 || cookieErr != nil {
		again(400, "This sign-in attempt is no longer valid. Start again.")
		return
	}
	if query.Has("error") || len(query["code"]) != 1 {
		again(401, "Signing in with "+h.config.ProviderName+" was cancelled or refused.")
		return
	}
	ip, _ := ClientIP(r, h.config)
	address := p.ClientIP(ip.String())
	issued, err := backend.CompleteOIDC(r.Context(), correlation, query.Get("state"), query.Get("code"), &address)
	if err != nil {
		status, message := failure(err)
		if category(err) == "authentication_failed" {
			message = h.config.ProviderName + " signed you in, but not as a person who can use My account here."
		}
		again(status, message)
		return
	}
	if h.setCredential(w, p.AccountFamily, issued.Token, issued.ExpiresAt) != nil {
		http.Error(w, "Unavailable.", http.StatusServiceUnavailable)
		return
	}
	h.clearCookie(w, p.PreauthenticationFamily)
	// The browser came here from the provider, so on a redirect it would not
	// send the new Strict cookie. A page of our own continues instead.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	formPage.ExecuteTemplate(w, "account-continue", nil)
}
