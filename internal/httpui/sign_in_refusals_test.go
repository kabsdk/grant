package httpui

import (
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"grant/internal/application"
	"grant/web"
)

// A refused sign-in stays on the sign-in page and says what to do: a locked
// name and a busy network say when to try again.
func TestSignInRefusalsSayWhatToDo(t *testing.T) {
	tpl, err := template.New("").Funcs(templateFuncs).ParseFS(web.Assets, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	u := &UI{tpl: tpl, signInMethod: application.SignInLDAP}
	for _, c := range []struct {
		what     string
		err      error
		username string
		status   int
		says     string
	}{
		{"a wrong password", &application.AppError{Kind: application.KindUnauthorized}, "alice", http.StatusUnauthorized, "Wrong username or password."},
		{"the administrator on the normal form", &application.AppError{Kind: application.KindUnauthorized}, " Administrator ", http.StatusUnauthorized, "signs in with <a href=\"/login/break-glass?next=%2F\">Recovery sign in</a>"},
		{"a locked name", &application.AppError{Kind: application.KindRateLimited, Field: "username",
			Message: "Too many wrong passwords were tried for this username. Try again at 14:05."}, "alice", http.StatusTooManyRequests, "Try again at 14:05."},
		{"a busy network", &application.AppError{Kind: application.KindRateLimited,
			Message: "Too many sign-in attempts came from your network. Try again at 14:05."}, "alice", http.StatusTooManyRequests, "came from your network. Try again at 14:05."},
		{"an unreachable directory", &application.AppError{Kind: application.KindUnavailable,
			Message: "Sign-in isn't available right now: Grant can't reach the directory. Try again in a few minutes."}, "alice", http.StatusServiceUnavailable, "can&#39;t reach the directory"},
	} {
		w := httptest.NewRecorder()
		if !u.signInRefused(w, httptest.NewRequest(http.MethodPost, "/login", nil), c.err, loginData{Username: c.username, Next: "/", Method: application.SignInLDAP}) {
			t.Errorf("%s: not shown on the sign-in page", c.what)
			continue
		}
		if body := w.Body.String(); w.Code != c.status || !strings.Contains(body, c.says) || !strings.Contains(body, `name="password"`) {
			t.Errorf("%s: status %d, want %d, saying %q:\n%s", c.what, w.Code, c.status, c.says, body)
		}
	}
	if u.signInRefused(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/login", nil), errors.New("database down"), loginData{}) {
		t.Error("another failure was shown as a refusal")
	}
}
