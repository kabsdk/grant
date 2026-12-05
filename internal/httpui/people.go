package httpui

import (
	"context"
	"grant/internal/clock"
	"net/http"
	"net/url"
	"strings"
	"time"

	"grant/internal/application"
	"grant/internal/ldapreconcile"
)

// The page of a person or service account. Its tabs: Overview, Access (what
// was given directly, with what each gives, or every group in all), Password
// & tokens, History and Settings.

type userPage struct {
	userDetailData
	Head itemHead
	Tab  string
	Base string
	// Groups is how many groups the account has in all.
	Groups int
	// Access: View is "given" or "every". Given is the tree of what was given
	// directly; Every each group with one way the account has it.
	View  string
	Given []giveNode
	Every []application.GroupAccess
	Query string
	Index map[string]application.CatalogEntry
	// HowLong is the choice of how long something given here lasts.
	HowLong howLongData
	// SignIn is a person's sign-in state, and LDAP what the directory holds
	// for the account; both only on the Overview, for those who manage it.
	SignIn *application.SignInFacts
	LDAP   *ldapAccountFacts
}

// ldapAccountFacts compares an account's entry with what Grant gives it.
// Error is set when LDAP couldn't be read. Groups counts the entry's groups
// that Grant knows; Missing and Extra are those it should and shouldn't be
// in. Panel opens the entry in the explorer.
type ldapAccountFacts struct {
	ldapreconcile.AccountEntry
	Error           string
	Groups          int
	Missing, Extra  int
	LastSync, Panel string
}

// ldapReadTimeout keeps a slow directory from holding up the page.
const ldapReadTimeout = 3 * time.Second

func (u *UI) userPage(w http.ResponseWriter, r *http.Request, tab string) {
	u.renderUserPage(w, r, tab, http.StatusOK, "")
}

// renderUserPage shows a tab, with message as the error of an action that
// failed on it.
func (u *UI) renderUserPage(w http.ResponseWriter, r *http.Request, tab string, status int, message string) {
	d, err := u.app.GetUserDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	base := "/users/" + d.User.Username
	can := u.permissions(r, "user", d.User.ID)
	data := userPage{userDetailData: userDetailData{UserDetail: d}, Tab: tab, Base: base}
	person := d.User.Kind != application.UserKindService
	// Those who manage people still don't manage the account of someone who
	// owns a domain or holds a delegation: only root owners do.
	data.Manage = can[application.ActionManageUsers] && !d.BreakGlass
	if data.Manage {
		if data.RootOnly, err = u.app.AccountRefusal(r.Context(), d.User.ID); err != nil {
			u.appError(w, r, err, "/people")
			return
		}
		data.Manage = data.RootOnly == ""
	}
	head := itemHead{BackURL: "/people", BackLabel: "People", Kind: "Person", Title: d.User.DisplayName, Name: d.User.Username, Status: d.User.Status}
	if !person {
		head.BackURL, head.BackLabel, head.Kind = "/service-accounts", "Service accounts", "Service account"
	}
	if d.BreakGlass {
		head.Builtin = true
		head.Tabs = tabs(base, tab, [3]string{"", "Overview", ""}, [3]string{"history", "History", ""})
		if tab != "" && tab != "history" {
			http.Redirect(w, r, base, http.StatusSeeOther)
			return
		}
	} else {
		if data.Groups, err = u.app.CountUserGroups(r.Context(), d.User.ID); err != nil {
			u.appError(w, r, err, base)
			return
		}
		// A person's Password & tokens tab is left out for those who can act
		// on nothing in it: they neither manage the account nor see its
		// tokens.
		passwordTab := !person || data.Manage
		if !passwordTab {
			if tokens, err := u.app.ListAPITokens(r.Context(), d.User.ID); err == nil {
				passwordTab, data.Tokens = true, newAPITokenData(tokens)
			} else if !application.IsKind(err, application.KindForbidden) {
				u.appError(w, r, err, base)
				return
			}
		}
		if !passwordTab && tab == "password" {
			http.Redirect(w, r, base, http.StatusSeeOther)
			return
		}
		head.Tabs = tabs(base, tab, [3]string{"", "Overview", ""}, [3]string{"access", "Access", count(data.Groups)})
		if passwordTab {
			head.Tabs = append(head.Tabs, tabs(base, tab, [3]string{"password", "Password & tokens", ""})...)
		}
		head.Tabs = append(head.Tabs, tabs(base, tab, [3]string{"history", "History", ""})...)
		// The Linux account is left out for those who don't manage people.
		if !d.Withheld {
			head.Tabs = append(head.Tabs, tabs(base, tab, [3]string{"settings", "Settings", ""})...)
		} else if tab == "settings" {
			http.Redirect(w, r, base, http.StatusSeeOther)
			return
		}
		if data.Manage && d.User.Status != "retired" {
			head.EditURL = base + "/edit"
		}
		if d.User.Status == "active" {
			head.More = append(head.More, menuItem{Label: "Request access", Icon: "send", URL: "/requests/new?subject=" + url.QueryEscape(d.User.Username)})
		}
		if data.Manage {
			more := statusMenu("/users/"+d.User.ID, d.User.Status, d.User.Revision)
			if len(head.More) > 0 {
				more[0].Line = true
			}
			head.More = append(head.More, more...)
		}
	}
	data.Head = head
	// The administrator has no password tab: its one token is on its overview.
	if d.BreakGlass && tab == "" {
		if tokens, err := u.app.ListAPITokens(r.Context(), d.User.ID); err == nil {
			data.Tokens = newAPITokenData(tokens)
		} else if !application.IsKind(err, application.KindForbidden) {
			u.appError(w, r, err, base)
			return
		}
	}
	// Sign-in state and the directory entry are for those who manage the
	// account; reading them costs an LDAP search.
	if tab == "" && !d.BreakGlass && can[application.ActionManageUsers] {
		if person {
			facts, err := u.app.PersonSignIn(r.Context(), d.User.ID)
			if err != nil {
				u.appError(w, r, err, base)
				return
			}
			data.SignIn = &facts
			if len(facts.Locks) > 0 {
				data.Head.Badges = append(data.Head.Badges, badge{Text: "Sign-in locked", Class: "warn"})
			}
		}
		data.LDAP = u.ldapAccountFacts(r, d.User.Kind, d.User.Username, d.User.ID, d.User.Status)
		if person && d.User.Status != "active" {
			left, err := u.app.PersonOffboarding(r.Context(), d.User.ID)
			if err != nil {
				u.appError(w, r, err, base)
				return
			}
			data.Offboarding = &left
		}
	}
	switch tab {
	case "access":
		data.View, data.Query = r.URL.Query().Get("view"), r.URL.Query().Get("q")
		if data.View != "every" {
			data.View = "given"
			inc, err := u.app.ListInclusions(r.Context())
			if err == nil {
				data.Index, err = u.app.CatalogIndex(r.Context())
			}
			if err != nil {
				u.appError(w, r, err, base)
				return
			}
			var roots []string
			for _, x := range d.DirectRoles {
				roots = append(roots, "r:"+x.OtherName)
			}
			for _, x := range d.DirectGroups {
				roots = append(roots, "g:"+x.OtherName)
			}
			roots = append(roots, "r:r_iam_user")
			data.Given = giveTree(roots, inc, data.Index, "u", func(int, int) bool { return false })
			ends := map[string]*time.Time{}
			for _, x := range d.DirectRoles {
				ends["r:"+x.OtherName] = x.EndsOn
			}
			for _, x := range d.DirectGroups {
				ends["g:"+x.OtherName] = x.EndsOn
			}
			for i, n := range data.Given {
				if n.Depth == 0 {
					key := "g:" + n.Name
					if n.Role {
						key = "r:" + n.Name
					}
					data.Given[i].EndsOn = ends[key]
				}
			}
			data.HowLong = howLongChoice("", nil, false)
			break
		}
		access, err := u.app.UserGroupAccess(r.Context(), d.User.ID, "")
		if err != nil {
			u.appError(w, r, err, base)
			return
		}
		if data.Index, err = u.app.CatalogIndex(r.Context()); err != nil {
			u.appError(w, r, err, base)
			return
		}
		q := strings.ToLower(strings.TrimSpace(data.Query))
		for _, v := range access {
			if q == "" || strings.Contains(strings.ToLower(v.Name), q) || strings.Contains(strings.ToLower(data.Index["g:"+v.Name].DisplayName), q) {
				data.Every = append(data.Every, v)
			}
		}
	case "password":
		data.PasswordReset, data.EmailVerification, data.ResetLink = u.app.PasswordResetAvailable(), u.app.EmailVerificationAvailable(), u.app.ResetLinkAvailable()
		data.PasswordKey = u.app.ServicePasswordsConfigured()
		if person && data.Manage {
			if data.RecoveryRefusal, err = u.app.RecoveryRefusal(r.Context(), d.User.ID); err != nil {
				u.appError(w, r, err, base)
				return
			}
		}
		if tokens, err := u.app.ListAPITokens(r.Context(), d.User.ID); err == nil {
			data.Tokens = newAPITokenData(tokens)
		} else if !application.IsKind(err, application.KindForbidden) {
			u.appError(w, r, err, base)
			return
		}
		if !person {
			status, err := u.app.ServicePassword(r.Context(), d.User.Username)
			if err != nil {
				u.appError(w, r, err, base)
				return
			}
			data.Password = &status
			acts, err := u.app.ServicePasswordHistory(r.Context(), d.User.ID)
			if err == nil {
				data.PasswordActs = &acts
			} else if !application.IsKind(err, application.KindForbidden) {
				u.appError(w, r, err, base)
				return
			}
		}
	case "history":
		if data.History, err = u.fullHistory(r, "user", d.User.ID, d.User.Username, base); err != nil {
			u.appError(w, r, err, base)
			return
		}
	}
	nav := "people"
	if !person {
		nav = "service-accounts"
	}
	u.render(w, r, status, "user_page", page{Title: d.User.DisplayName, Data: data, Can: can, Error: message, Nav: nav})
}

// ldapAccountFacts reads the account's entry, within ldapReadTimeout, and
// compares its groups with those Grant gives: every active group the account
// has while active, none otherwise. Groups Grant doesn't know are left out.
func (u *UI) ldapAccountFacts(r *http.Request, kind, username, userID, status string) *ldapAccountFacts {
	if u.ldapAccount == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), ldapReadTimeout)
	defer cancel()
	entry, err := u.ldapAccount(ctx, kind, username)
	out := &ldapAccountFacts{AccountEntry: entry, Panel: ldapPanelID(entry.DN)}
	if err != nil {
		out.Error = "Can't read LDAP now."
		return out
	}
	if sync, err := u.app.LDAPReconcilerStatus(r.Context()); err == nil && sync.LastSuccessAt != nil {
		out.LastSync = clock.Stamp(*sync.LastSuccessAt)
	}
	index, err := u.app.CatalogIndex(r.Context())
	if err != nil {
		out.Error = "Can't compare with Grant now."
		return out
	}
	want := map[string]bool{}
	if status == "active" {
		_, groups, err := u.app.ResolveUserAccess(r.Context(), userID)
		if err != nil {
			out.Error = "Can't compare with Grant now."
			return out
		}
		for _, g := range groups {
			want[g.Name] = true
		}
	}
	for _, name := range entry.Groups {
		if _, known := index["g:"+name]; !known {
			continue
		}
		out.Groups++
		if want[name] {
			delete(want, name)
		} else {
			out.Extra++
		}
	}
	out.Missing = len(want)
	return out
}

// signInUnlock lifts a person's sign-in lockout.
func (u *UI) signInUnlock(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	unlocked, err := u.app.UnlockSignIn(r.Context(), user.ID)
	if err != nil {
		u.renderUserPage(w, r, "", statusFor(err), errorMessage(err))
		return
	}
	message := "Unlocked. " + user.Username + " can sign in again."
	if !unlocked {
		message = user.Username + "'s sign-in wasn't locked any more."
	}
	u.done(w, r, "/users/"+user.Username, message)
}

// signInAllowLink lets a first single sign-on link to a person who
// administers something, for an hour.
func (u *UI) signInAllowLink(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	until, err := u.app.AllowOIDCLink(r.Context(), user.Username)
	if u.confirmFirst(w, r, err, "/users/"+user.ID) {
		return
	}
	if err != nil {
		u.renderUserPage(w, r, "", statusFor(err), errorMessage(err))
		return
	}
	u.done(w, r, "/users/"+user.Username, "Single sign-on may link to "+user.Username+" until "+clock.Clock(until)+". Ask them to sign in with it now.")
}

// signInWithdrawLink takes back the allowance before a first single sign-on
// uses it.
func (u *UI) signInWithdrawLink(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	if err := u.app.WithdrawOIDCLink(r.Context(), user.Username); err != nil {
		u.renderUserPage(w, r, "", statusFor(err), errorMessage(err))
		return
	}
	u.done(w, r, "/users/"+user.Username, "Single sign-on may no longer link to "+user.Username+".")
}

// signInUnlink removes a person's single sign-on link, as when their
// identity at the provider changed; the next single sign-on links again.
func (u *UI) signInUnlink(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	err = u.app.UnlinkOIDC(r.Context(), user.Username)
	if u.confirmFirst(w, r, err, "/users/"+user.ID) {
		return
	}
	if err != nil {
		u.renderUserPage(w, r, "", statusFor(err), errorMessage(err))
		return
	}
	u.done(w, r, "/users/"+user.Username, "Unlinked single sign-on from "+user.Username+" and ended the sessions it started.")
}

// sessionsEnd signs a person out everywhere.
func (u *UI) sessionsEnd(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	user, err := u.app.GetUser(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	ended, err := u.app.EndSessions(r.Context(), user.ID)
	if err != nil {
		u.renderUserPage(w, r, "", statusFor(err), errorMessage(err))
		return
	}
	message := "Signed " + user.Username + " out everywhere."
	if ended == 0 {
		message = user.Username + " had no open sessions."
	}
	u.done(w, r, "/users/"+user.Username, message)
}

func (u *UI) userOverview(w http.ResponseWriter, r *http.Request) { u.userPage(w, r, "") }
func (u *UI) userAccess(w http.ResponseWriter, r *http.Request)   { u.userPage(w, r, "access") }
func (u *UI) userPassword(w http.ResponseWriter, r *http.Request) { u.userPage(w, r, "password") }
func (u *UI) userHistoryTab(w http.ResponseWriter, r *http.Request) {
	u.userPage(w, r, "history")
}
func (u *UI) userSettings(w http.ResponseWriter, r *http.Request) { u.userPage(w, r, "settings") }

// userAccessAdd gives an account a role or group by name, whichever it is.
func (u *UI) userAccessAdd(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	user, err := u.app.GetUser(r.Context(), id)
	if err != nil {
		u.appError(w, r, err, "/people")
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	what := "group"
	// A length longer than the time limit gets the limit: the form can't
	// know the limit of what is typed.
	chosen, err := readHowLong(r)
	var end *time.Time
	if err == nil {
		if role, findErr := u.app.FindRoleByName(r.Context(), name); findErr == nil {
			what, end = "role", withinLimit(chosen, role.TimeLimit)
			_, err = u.app.AssignRoleToUserByName(r.Context(), application.UserRoleNameCommand{Username: user.Username, RoleName: name, EndsOn: end})
		} else {
			if group, findErr := u.app.FindGroupByName(r.Context(), name); findErr == nil {
				end = withinLimit(chosen, group.TimeLimit)
			}
			_, err = u.app.AddUserToGroupByName(r.Context(), application.UserGroupNameCommand{Username: user.Username, GroupName: name, EndsOn: end})
		}
	}
	if err != nil {
		u.renderUserPage(w, r, "access", statusFor(err), errorMessage(err))
		return
	}
	u.done(w, r, "/users/"+user.Username+"/access", addedSaying("Gave "+user.Username+" the "+what+" "+name, end))
}
