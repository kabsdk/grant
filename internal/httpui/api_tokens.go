package httpui

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"grant/internal/application"
)

type apiTokenData struct {
	application.APITokenInventory
	AdministratorTokenActive bool
}

func newAPITokenData(inventory application.APITokenInventory) *apiTokenData {
	data := &apiTokenData{APITokenInventory: inventory}
	if inventory.Administrator {
		for _, token := range inventory.Tokens {
			if token.Status == "active" {
				data.AdministratorTokenActive = true
				break
			}
		}
	}
	return data
}

type apiTokenFormData struct {
	UserID, Username, Name, Comment string
	LifetimeValue, LifetimeUnit     string
	Administrator                   bool
}

type apiTokenShown struct {
	UserID, Username, Name, Comment, Token string
	ExpiresAt                              *time.Time
}

func (u *UI) apiTokenNew(w http.ResponseWriter, r *http.Request) {
	if !u.confirmedOr(w, r) {
		return
	}
	inventory, err := u.app.ListAPITokens(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	data := apiTokenFormData{UserID: inventory.UserID, Username: inventory.Username, LifetimeUnit: "hours",
		Administrator: inventory.Administrator}
	if inventory.Administrator {
		data.LifetimeValue = "24"
		for _, token := range inventory.Tokens {
			if token.Status == "active" {
				u.appError(w, r, &application.AppError{Kind: application.KindConflict,
					Message: "Revoke the current token first."}, "/users/"+inventory.UserID)
				return
			}
		}
	}
	u.render(w, r, http.StatusOK, "api_token_form", page{Title: "Create API token", Data: data})
}

func parseTokenLifetime(value, unit string, required bool) (*time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		if required {
			return nil, &application.AppError{Kind: application.KindValidation, Field: "lifetime",
				Message: "a root owner's token needs a lifetime"}
		}
		return nil, nil
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount < 1 {
		return nil, &application.AppError{Kind: application.KindValidation, Field: "lifetime",
			Message: "lifetime must be a positive whole number"}
	}
	var step time.Duration
	switch unit {
	case "minutes":
		step = time.Minute
	case "hours":
		step = time.Hour
	case "days":
		step = 24 * time.Hour
	default:
		return nil, &application.AppError{Kind: application.KindValidation, Field: "lifetime",
			Message: "lifetime unit must be minutes, hours, or days"}
	}
	const maximumDuration = time.Duration(1<<63 - 1)
	if amount > int64(maximumDuration/step) {
		return nil, &application.AppError{Kind: application.KindValidation, Field: "lifetime", Message: "lifetime is too large"}
	}
	duration := time.Duration(amount) * step
	return &duration, nil
}

func (u *UI) apiTokenCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	inventory, err := u.app.ListAPITokens(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/users")
		return
	}
	data := apiTokenFormData{
		UserID: inventory.UserID, Username: inventory.Username,
		Name: r.PostForm.Get("name"), Comment: r.PostForm.Get("comment"),
		LifetimeValue: r.PostForm.Get("lifetime_value"), LifetimeUnit: r.PostForm.Get("lifetime_unit"),
		Administrator: inventory.Administrator,
	}
	lifetime, err := parseTokenLifetime(data.LifetimeValue, data.LifetimeUnit, inventory.Administrator)
	if err != nil {
		u.render(w, r, statusFor(err), "api_token_form", page{Title: "Create API token", Error: errorMessage(err), Data: data})
		return
	}
	issued, err := u.app.CreateAPIToken(r.Context(), application.CreateAPIToken{
		UserID: inventory.UserID, Name: data.Name, Comment: data.Comment, Lifetime: lifetime,
	})
	if u.confirmFirst(w, r, err, "/users/"+inventory.UserID+"/tokens/new") {
		return
	}
	if err != nil {
		u.render(w, r, statusFor(err), "api_token_form", page{Title: "Create API token", Error: errorMessage(err), Data: data})
		return
	}
	u.render(w, r, http.StatusOK, "api_token_show", page{Title: "API token of " + inventory.Username,
		Data: apiTokenShown{UserID: inventory.UserID, Username: inventory.Username, Name: issued.Name,
			Comment: issued.Comment, Token: issued.Token, ExpiresAt: issued.ExpiresAt}})
}

func (u *UI) apiTokenComment(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	userID := r.PathValue("id")
	if err := u.app.UpdateAPITokenComment(r.Context(), userID, r.PathValue("token"), r.PostForm.Get("comment")); err != nil {
		u.appError(w, r, err, "/users/"+userID+"/password")
		return
	}
	u.done(w, r, "/users/"+userID+"/password", "Saved the comment.")
}

func (u *UI) apiTokenRevoke(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	userID := r.PathValue("id")
	if _, err := u.app.RevokeAPIToken(r.Context(), userID, r.PathValue("token")); err != nil {
		u.appError(w, r, err, "/users/"+userID+"/password")
		return
	}
	u.done(w, r, "/users/"+userID+"/password", "Revoked the token.")
}
