package accounthttp

import (
	"io"
	"net/http"

	p "grant/internal/accountprotocol"
)

// The fragment is never an HTTP URL parameter. Copy it once into a POST body,
// then remove it from browser history. No token enters a redirect, cookie,
// OIDC state, web storage, GET command or rendered server response. Opening the
// confirm page changes nothing, so a mail scanner can't confirm anything. Its
// button checks the link: a verification link verifies; an email-change link
// shows the signed-in confirmation.
const confirmationScript = `"use strict";
(() => { window.addEventListener("hashchange", () => window.location.reload());
const fragment = window.location.hash; const base = window.location.pathname === "/email/cancel-link" ? "/email/cancel-link" : "/email/confirm"; window.history.replaceState(null, "", base);
const field = document.getElementById("mail-token"); const link = document.getElementById("mail-continue");
const match = /^#token=([A-Za-z0-9_-]{43})$/.exec(fragment);
if (field && match) { field.value = match[1]; }
if (link && match) { link.href = "/email/confirm/continue#token=" + match[1]; }
const check = document.getElementById("mail-check"); if (!check) { return; }
const show = (id, message) => { if (message) { document.getElementById("mail-message").textContent = message; }
  for (const part of ["mail-ready", "mail-verified", "mail-failed", "mail-change"]) { document.getElementById(part).hidden = part !== id; } };
if (!match) { show("mail-failed", "Open the complete link from your email."); return; }
const confirm = document.getElementById("mail-confirm");
confirm.addEventListener("click", () => { confirm.disabled = true;
const body = new URLSearchParams(new FormData(check)); body.set("token", match[1]);
fetch("/email/confirm/link", {method: "POST", body: body}).then((r) => r.ok ? r.text() : Promise.reject(new Error("unavailable"))).then((outcome) => {
  if (outcome === "verified" || outcome === "verified_reset") { document.getElementById("mail-reset").hidden = outcome !== "verified_reset"; show("mail-verified"); } else if (outcome === "sign_in") { show("mail-change"); } else { show("mail-failed", outcome); }
}).catch(() => show("mail-failed", "We couldn’t check this link. Reload the page to try again.")); }); })();`

// emailConfirmPage holds the two forms of the confirm page: the button's check
// runs on a pre-sign-in session; an email change needs the account.
type emailConfirmPage struct {
	CheckCSRF, AccountCSRF p.Secret
}

func (h *Handler) verification(w http.ResponseWriter, r *http.Request, backend Commands) {
	if r.URL.Path == "/email/confirmation.js" {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		io.WriteString(w, confirmationScript)
		return
	}
	if r.URL.Path == "/email/confirm/link" {
		h.emailLink(w, r, backend)
		return
	}
	token, err := h.readCookie(r, p.AccountFamily)
	if (r.URL.Path == "/email/confirm" || r.URL.Path == "/email/confirm/continue") && r.Method == "GET" {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		var data emailConfirmPage
		if err == nil {
			ctx, e := backend.Context(r.Context(), token, []p.Family{p.AccountFamily})
			if e != nil && category(e) != "authentication_required" {
				h.accountError(w, r, e)
				return
			}
			if e == nil {
				data.AccountCSRF = ctx.CSRFToken
			}
		}
		check, e := h.recoveryPreauth(w, r, backend)
		if e != nil {
			h.accountError(w, r, e)
			return
		}
		data.CheckCSRF = check.CSRFToken
		renderPortalPage(w, 200, "email-confirmation", "Confirm email", data.AccountCSRF, data)
		return
	}
	if err != nil {
		h.clearCookie(w, p.AccountFamily)
		Redirect(w, r, "/login")
		return
	}
	names := []string{"csrf_token"}
	if r.URL.Path == "/email/confirm" {
		names = append(names, "token")
	}
	if r.URL.Path == "/email/verification/cancel" {
		names = append(names, "request_id")
	}
	values, err := form(w, r, names...)
	if err != nil {
		accountResult(w, 400, "Email confirmation", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back"})
		return
	}
	browser := h.browserContext(r, p.Secret(values.Get("csrf_token")))
	credential := token
	message := "Your confirmation email is on its way. Check your inbox and spam folder."
	if r.URL.Path == "/email/confirm" {
		request := p.EmailProof{Token: p.Secret(values.Get("token")), BrowserContext: browser}
		if !validDTO(request) {
			accountResult(w, 400, "Email confirmation", resultPage{Message: "Open the complete confirmation link from your email and try again.", NextURL: "/account", NextLabel: "Back"})
			return
		}
		var workflow *p.Workflow
		workflow, err = backend.RecordMailboxProof(r.Context(), credential, request)
		message = "Your email address is confirmed."
		if err == nil && workflow != nil && workflow.Purpose == "email_change" {
			message = "Your new email address is confirmed. Your current email is unchanged. Review and save the change below."
		}
	} else {
		request := p.EmptyMutation{BrowserContext: browser}
		if !validDTO(request) {
			accountResult(w, 400, "Email confirmation", resultPage{Message: "This form is no longer valid. Reload the page and try again.", NextURL: "/account", NextLabel: "Back"})
			return
		}
		if r.URL.Path == "/email/verification/cancel" {
			id := p.ID(values.Get("request_id"))
			if !p.ValidID(string(id)) {
				accountResult(w, 400, "Email confirmation", resultPage{Message: "This action is no longer available. Reload the page and try again.", NextURL: "/account", NextLabel: "Back"})
				return
			}
			_, err = backend.CancelCurrentEmailVerification(r.Context(), credential, id, request)
			message = "Cancelled. Links sent before no longer work."
		} else {
			_, err = backend.RequestCurrentEmailVerification(r.Context(), credential, request)
		}
	}
	if err != nil {
		if category(err) == "authentication_required" {
			h.accountError(w, r, err)
			return
		}
		status, text := failure(err)
		if category(err) == "state_changed" {
			text = "This confirmation changed. Check your account and send another link if you still need one."
		}
		if category(err) == "invalid_request" {
			text = "Your email address can't receive a confirmation email. Ask your administrator to check it."
		}
		h.accountPage(w, r, backend, token, status, text, nil, false)
		return
	}
	h.accountPage(w, r, backend, token, 200, message, nil, false)
}

// emailLink answers the confirm page's button: verified, verified_reset,
// sign_in, or a message to show.
func (h *Handler) emailLink(w http.ResponseWriter, r *http.Request, b Commands) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	pre, err := h.readCookie(r, p.PreauthenticationFamily)
	if err != nil {
		io.WriteString(w, "Reload the page and try again.")
		return
	}
	values, err := form(w, r, "csrf_token", "token")
	if err != nil {
		io.WriteString(w, "Reload the page and try again.")
		return
	}
	outcome, err := b.VerifyEmailFromLink(r.Context(), pre, p.LimitedProof{Token: p.Secret(values.Get("token")), BrowserContext: h.browserContext(r, p.Secret(values.Get("csrf_token")))})
	if err != nil {
		_, message := failure(err)
		if category(err) == "invalid_request" || category(err) == "csrf_invalid" || category(err) == "authentication_required" {
			message = "Reload the page and try again."
		}
		io.WriteString(w, message)
		return
	}
	switch outcome {
	case "verified", "verified_reset", "sign_in":
		io.WriteString(w, outcome)
	case "used":
		io.WriteString(w, "This link has already been used. Sign in and send another confirmation link from My account if you still need one.")
	case "expired":
		io.WriteString(w, "This link has expired. Sign in and send another confirmation link from My account, or ask your administrator.")
	default:
		io.WriteString(w, "This link is no longer valid. Use the link in your newest email.")
	}
}
