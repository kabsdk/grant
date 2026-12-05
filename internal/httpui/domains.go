package httpui

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"grant/internal/application"
)

// domainFormData fills the domain form. With an ID it edits that domain,
// whose path and title it shows.
type domainFormData struct {
	Parent, Name, DisplayName, Description, Owners string
	Domains                                        []application.Domain
	ID, Path, Title                                string
	Revision                                       int64
}

type delegationFormData struct {
	DomainID, Domain, Role, Description string
	// Scope is "domain" for everything in the domain and below, or
	// "targets" for only the ticked groups and roles.
	Scope string
	// Actions and Targets hold what was ticked; a target is "group:name" or
	// "role:name".
	Actions, Targets map[string]bool
	Choices          []actionChoice
	Catalog          application.DelegationChoices
	IdempotencyKey   string
}

type actionChoice struct {
	Name, Description string
	// WholeDomain actions can't be limited to some groups and roles.
	WholeDomain bool
}

// domainAt opens a domain by its path, so a page can link a domain it knows
// only by path: /domain/ is the root.
func (u *UI) domainAt(w http.ResponseWriter, r *http.Request) {
	d, err := u.app.FindDomainByPath(r.Context(), r.PathValue("path"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	http.Redirect(w, r, "/domains/"+d.ID, http.StatusSeeOther)
}

// displayPath names a domain by its path; the root has none, so it is "Root".
func displayPath(path string) string {
	if path == "" {
		return "Root"
	}
	return path
}

func (u *UI) domainNew(w http.ResponseWriter, r *http.Request) {
	u.renderDomainForm(w, r, http.StatusOK, domainFormData{Parent: r.URL.Query().Get("parent")}, "")
}

func (u *UI) renderDomainForm(w http.ResponseWriter, r *http.Request, status int, data domainFormData, message string) {
	values, err := u.app.ListDomains(r.Context())
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	for _, domain := range values {
		if domain.Status == "active" {
			data.Domains = append(data.Domains, domain)
		}
	}
	u.render(w, r, status, "domain_form", page{Title: "Create domain", Error: message, Data: data, Nav: "domains"})
}

func (u *UI) domainEdit(w http.ResponseWriter, r *http.Request) {
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	d := detail.Domain
	if !u.permissions(r, "domain", d.ID)[application.ActionManageDomains] {
		u.forbidden(w, r)
		return
	}
	u.renderDomainEdit(w, r, http.StatusOK, domainFormData{ID: d.ID, Path: d.Path, Title: d.DisplayName, DisplayName: d.DisplayName,
		Description: d.Description, Revision: d.Revision}, "")
}

func (u *UI) renderDomainEdit(w http.ResponseWriter, r *http.Request, status int, data domainFormData, message string) {
	u.render(w, r, status, "domain_form", page{Title: "Edit " + data.Title, Error: message, Data: data, Nav: "domains"})
}

func (u *UI) domainSave(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	d := detail.Domain
	data := domainFormData{ID: d.ID, Path: d.Path, Title: d.DisplayName, DisplayName: r.PostForm.Get("display_name"),
		Description: r.PostForm.Get("description"), Revision: d.Revision}
	rev, err := revision(r)
	if err == nil {
		data.Revision = rev
		_, err = u.app.PatchDomain(r.Context(), application.DomainPatch{ID: d.ID, DisplayName: data.DisplayName, Description: data.Description,
			ExpectedRevision: rev})
	}
	if err != nil {
		u.renderDomainEdit(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/domains/"+d.ID, "Saved "+d.Path+".")
}

func (u *UI) domainCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := domainFormData{Parent: r.PostForm.Get("parent"), Name: r.PostForm.Get("name"), DisplayName: r.PostForm.Get("display_name"),
		Description: r.PostForm.Get("description"), Owners: r.PostForm.Get("owners")}
	value, err := u.app.CreateDomain(r.Context(), application.CreateDomain{Parent: data.Parent, Name: data.Name,
		DisplayName: data.DisplayName, Description: data.Description, Owners: splitNames(data.Owners)})
	if u.confirmFirst(w, r, err, r.URL.RequestURI()) {
		return
	}
	if err != nil {
		u.renderDomainForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/domains/"+value.ID, http.StatusSeeOther)
}

func (u *UI) domainOwnerAdd(w http.ResponseWriter, r *http.Request) {
	u.domainOwner(w, r, true)
}
func (u *UI) domainOwnerRemove(w http.ResponseWriter, r *http.Request) {
	u.domainOwner(w, r, false)
}
func (u *UI) domainOwner(w http.ResponseWriter, r *http.Request, add bool) {
	back := "/domains/" + r.PathValue("id") + "/owners"
	if !u.mutationOK(w, r) {
		return
	}
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err == nil {
		if add {
			_, err = u.app.AddDomainOwner(r.Context(), detail.Domain.Path, r.PostForm.Get("username"))
		} else {
			_, err = u.app.RemoveDomainOwner(r.Context(), detail.Domain.Path, r.PathValue("username"))
		}
	}
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (u *UI) domainStatusConfirm(w http.ResponseWriter, r *http.Request) {
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	base := "/domains/" + detail.Domain.ID
	contents, err := u.app.GetDomainContents(r.Context(), detail.Domain.Path)
	if err != nil {
		u.appError(w, r, err, base)
		return
	}
	impact, err := u.app.PreviewImpact(r.Context(), "domain", detail.Domain.Path)
	if err != nil {
		u.appError(w, r, err, base)
		return
	}
	u.render(w, r, http.StatusOK, "status_confirm", page{Title: "Retire " + detail.Domain.Path, Data: statusConfirmData{
		Kind: "domain", Name: detail.Domain.Path, Status: "retired", Action: base + "/status", BackURL: base,
		Revision: detail.Domain.Revision, Impact: impact, Contents: &contents,
	}})
}

func (u *UI) domainStatus(w http.ResponseWriter, r *http.Request) {
	back := "/domains/" + r.PathValue("id")
	if !u.mutationOK(w, r) {
		return
	}
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	rev, err := revision(r)
	if err == nil {
		_, err = u.app.SetDomainStatus(r.Context(), application.DomainStatus{Path: detail.Domain.Path, Status: r.PostForm.Get("status"),
			RetireContents: r.PostForm.Get("retire_contents") == "true", ExpectedRevision: rev})
	}
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	message := "Restored, empty."
	if r.PostForm.Get("status") == "retired" {
		message = "Retired. Its owners and delegations ended."
	}
	u.done(w, r, back, message)
}

func (u *UI) delegationNew(w http.ResponseWriter, r *http.Request) {
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	if !u.confirmedOr(w, r) {
		return
	}
	if !u.permissions(r, "domain", detail.Domain.ID)[application.ActionDelegate] {
		u.forbidden(w, r)
		return
	}
	key, err := randomFormKey()
	if err != nil {
		u.appError(w, r, err, "/domains/"+detail.Domain.ID)
		return
	}
	u.renderDelegationForm(w, r, http.StatusOK, delegationFormData{DomainID: detail.Domain.ID, Domain: detail.Domain.Path,
		Scope: "domain", Actions: map[string]bool{}, Targets: map[string]bool{}, IdempotencyKey: key}, "")
}

// renderDelegationForm shows the roles to choose from and the groups and
// roles of the domain, so nobody has to look them up elsewhere first.
func (u *UI) renderDelegationForm(w http.ResponseWriter, r *http.Request, status int, data delegationFormData, message string) {
	for _, action := range []string{application.ActionManageMembers, application.ActionApproveRequests, application.ActionManageCatalog,
		application.ActionManageServicePasswords, application.ActionManageDomains, application.ActionManageUsers} {
		// Users don't belong to domains, so managing them is given only at the root.
		if action == application.ActionManageUsers && data.DomainID != application.RootDomainID {
			continue
		}
		data.Choices = append(data.Choices, actionChoice{Name: action, Description: application.ActionDescriptions[action],
			WholeDomain: slices.Contains(application.WholeDomainActions, action)})
	}
	catalog, err := u.app.DelegationChoices(r.Context(), data.DomainID)
	if err != nil {
		u.appError(w, r, err, "/domains/"+data.DomainID)
		return
	}
	data.Catalog = catalog
	u.render(w, r, status, "delegation_form", page{Title: "Delegate in " + displayPath(data.Domain), Error: message, Data: data})
}

func (u *UI) delegationCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	detail, err := u.app.GetDomainDetailByID(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	data := delegationFormData{DomainID: detail.Domain.ID, Domain: detail.Domain.Path, Role: r.PostForm.Get("role"),
		Description: r.PostForm.Get("description"), Scope: r.PostForm.Get("scope"),
		Actions: map[string]bool{}, Targets: map[string]bool{}, IdempotencyKey: r.PostForm.Get("idempotency_key")}
	if data.Scope != "targets" {
		data.Scope = "domain"
	}
	if !validFormKey(data.IdempotencyKey) {
		u.renderDelegationForm(w, r, http.StatusUnprocessableEntity, data, "The form submission key is invalid; reload the form and try again.")
		return
	}
	cmd := application.CreateDelegation{Domain: data.Domain, Role: data.Role, Description: data.Description, IdempotencyKey: data.IdempotencyKey}
	for _, target := range r.PostForm["target"] {
		data.Targets[target] = true
		if data.Scope == "targets" {
			kind, name, _ := strings.Cut(target, ":")
			cmd.Targets = append(cmd.Targets, application.Target{Type: kind, Name: name})
		}
	}
	for _, action := range r.PostForm["actions"] {
		data.Actions[action] = true
		// The form hides whole-domain actions when only some groups and
		// roles are chosen, so ticks left there don't count.
		if data.Scope == "targets" && slices.Contains(application.WholeDomainActions, action) {
			continue
		}
		cmd.Actions = append(cmd.Actions, action)
	}
	if data.Scope == "targets" && len(cmd.Targets) == 0 {
		u.renderDelegationForm(w, r, http.StatusUnprocessableEntity, data, "Tick at least one group or role, or choose everything in the domain.")
		return
	}
	cmd.RequestHash = formHash(cmd)
	if _, err := u.app.CreateDelegation(r.Context(), cmd); err != nil {
		if u.confirmFirst(w, r, err, "/domains/"+url.PathEscape(detail.Domain.ID)+"/delegations/new") {
			return
		}
		u.renderDelegationForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/domains/"+url.PathEscape(detail.Domain.ID)+"/delegations", "Delegated to everyone with "+data.Role+".")
}

func (u *UI) delegationEnd(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	delegation, err := u.app.GetDelegation(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/domains")
		return
	}
	back := "/domains/" + delegation.DomainID + "/delegations"
	if _, err := u.app.EndDelegation(r.Context(), delegation.ID); err != nil {
		u.appError(w, r, err, back)
		return
	}
	u.done(w, r, back, "Ended. Its holders can't do that work here any more.")
}

// splitNames reads names separated by commas, spaces, or lines.
func splitNames(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}
