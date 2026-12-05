package httpui

import (
	"net/http"
	"strconv"
	"strings"

	"grant/internal/application"
)

// Services are what people see in My account. Their pages follow groups and
// roles: a list, a form, and a detail page with the roles offered.

type serviceFormData struct {
	Edit                                        bool
	Name, Domain, DisplayName, Description, URL string
	Revision                                    int64
	Domains                                     []application.Domain
	CancelURL                                   string
	// Title is the service's display name before editing; Shown is whether
	// My account shows it.
	Title string
	Shown bool
}

// servicePage is a service's page: Overview, Roles, History and Settings.
type servicePage struct {
	application.ServiceDetail
	Head      itemHead
	Tab, Base string
	// DomainID and DomainName name the service's domain for links.
	DomainID, DomainName string
	// Members counts the accounts with each offered role; Everyone marks
	// the built-in role every account has.
	Members  map[string]int
	Everyone map[string]bool
	// Choices are the roles the service could offer next, for editors.
	Choices  []application.ServiceRole
	Managers []application.Manager
	History  historyData
	// Audience are the groups whose members may ask, on Settings.
	Audience []application.CatalogRow
}

func (u *UI) serviceNew(w http.ResponseWriter, r *http.Request) {
	u.renderServiceForm(w, r, 200, serviceFormData{Domain: r.URL.Query().Get("domain"), CancelURL: "/services"}, "")
}

func (u *UI) renderServiceForm(w http.ResponseWriter, r *http.Request, status int, data serviceFormData, message string) {
	domains, err := u.app.ListDomains(r.Context())
	if err != nil {
		u.appError(w, r, err, data.CancelURL)
		return
	}
	for _, domain := range domains {
		if domain.Status == "active" {
			data.Domains = append(data.Domains, domain)
		}
	}
	title := "Create service"
	if data.Edit {
		title = "Edit service"
	}
	u.render(w, r, status, "service_form", page{Title: title, Error: message, Data: data, Nav: "services"})
}

func serviceForm(r *http.Request) serviceFormData {
	return serviceFormData{Name: r.PostForm.Get("name"), Domain: r.PostForm.Get("domain"), DisplayName: r.PostForm.Get("display_name"),
		Description: r.PostForm.Get("description"), URL: r.PostForm.Get("url")}
}

func (u *UI) serviceCreate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	data := serviceForm(r)
	data.CancelURL = "/services"
	v, err := u.app.CreateService(r.Context(), application.CreateService{Name: data.Name, Domain: data.Domain, DisplayName: data.DisplayName,
		Description: data.Description, URL: data.URL})
	if err != nil {
		u.renderServiceForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/services/"+v.ID, http.StatusSeeOther)
}

func (u *UI) serviceOverview(w http.ResponseWriter, r *http.Request) { u.servicePageTab(w, r, "") }
func (u *UI) serviceRoles(w http.ResponseWriter, r *http.Request)    { u.servicePageTab(w, r, "roles") }
func (u *UI) serviceHistory(w http.ResponseWriter, r *http.Request) {
	u.servicePageTab(w, r, "history")
}
func (u *UI) serviceSettings(w http.ResponseWriter, r *http.Request) {
	u.servicePageTab(w, r, "settings")
}

func (u *UI) servicePageTab(w http.ResponseWriter, r *http.Request, tab string) {
	ctx := r.Context()
	d, err := u.app.GetServiceDetail(ctx, r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	s := d.Service
	data := servicePage{ServiceDetail: d, Tab: tab, Base: "/services/" + s.Name, DomainName: s.Domain}
	if dom, err := u.app.FindDomainByPath(ctx, s.Domain); err == nil {
		data.DomainID, data.DomainName = dom.ID, dom.DisplayName
	}
	can := u.permissions(r, "service", s.ID)
	switch tab {
	case "roles":
		rows, err := u.app.ListRoleRows(ctx, application.ListFilter{})
		if err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
		data.Members, data.Everyone = map[string]int{}, map[string]bool{}
		for _, x := range rows {
			data.Members[x.Name], data.Everyone[x.Name] = x.Members, x.Everyone
		}
		if can[application.ActionManageCatalog] {
			if data.Choices, err = u.app.ServiceRoleChoices(ctx, s.ID); err != nil {
				u.appError(w, r, err, data.Base)
				return
			}
		}
	case "history":
		if data.History, err = u.fullHistory(r, "service", s.ID, s.Name, data.Base); err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
	case "settings":
		if data.Managers, err = u.app.DomainManagers(ctx, s.Domain); err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
		if data.Audience, err = u.app.ServiceAudienceRows(ctx, s.ID); err != nil {
			u.appError(w, r, err, data.Base)
			return
		}
	}
	h := itemHead{BackURL: "/services", BackLabel: "Services", Kind: "Service", Title: s.DisplayName, Name: s.Name,
		Tabs: tabs(data.Base, tab, [3]string{"", "Overview", ""}, [3]string{"roles", "Roles", count(len(d.Roles))},
			[3]string{"history", "History", ""}, [3]string{"settings", "Settings", ""})}
	if s.Status == "active" {
		h.Badges = []badge{{"Shown in My account", "ok"}}
	} else {
		h.Badges = []badge{{"Hidden", ""}}
	}
	if can[application.ActionManageCatalog] {
		h.EditURL = data.Base + "/edit"
		rev := strconv.FormatInt(s.Revision, 10)
		if s.Status == "active" {
			h.More = []menuItem{{Label: "Hide from My account", Icon: "eyeoff", URL: data.Base + "/status", Post: true,
				Fields:  map[string]string{"status": "disabled", "revision": rev},
				Confirm: "Hide " + s.DisplayName + " from My account? People no longer see it there or can request its roles. Nobody loses access."}}
		} else {
			h.More = []menuItem{{Label: "Show in My account", Icon: "send", URL: data.Base + "/status", Post: true,
				Fields: map[string]string{"status": "active", "revision": rev}}}
		}
	}
	data.Head = h
	u.render(w, r, http.StatusOK, "service_page", page{Title: s.DisplayName, Data: data, Can: can, Nav: "services"})
}

func (u *UI) serviceEdit(w http.ResponseWriter, r *http.Request) {
	v, err := u.app.GetService(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	if !u.permissions(r, "service", v.ID)[application.ActionManageCatalog] {
		u.forbidden(w, r)
		return
	}
	u.renderServiceForm(w, r, 200, serviceFormData{Edit: true, Name: v.Name, Domain: v.Domain, DisplayName: v.DisplayName,
		Description: v.Description, URL: v.URL, Revision: v.Revision, CancelURL: "/services/" + v.Name, Title: v.DisplayName,
		Shown: v.Status == "active"}, "")
}

func (u *UI) serviceUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	before, err := u.app.GetService(r.Context(), id)
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	data := serviceForm(r)
	data.Edit, data.CancelURL, data.Title, data.Name = true, "/services/"+before.Name, before.DisplayName, before.Name
	data.Shown = r.PostForm.Get("shown") == "1"
	status := "disabled"
	if data.Shown {
		status = "active"
	}
	rev, err := revision(r)
	data.Revision = rev
	if err == nil {
		_, err = u.app.PatchService(r.Context(), application.ServicePatch{ID: id, DisplayName: &data.DisplayName, Description: &data.Description,
			URL: &data.URL, Domain: &data.Domain, Status: &status, ExpectedRevision: rev})
	}
	if err != nil {
		u.renderServiceForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	u.done(w, r, "/services/"+before.Name, "Saved "+before.Name+".")
}

// serviceStatus disables or enables a service. Nobody loses access either
// way, so there is no confirmation page.
func (u *UI) serviceStatus(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	status := r.PostForm.Get("status")
	rev, err := revision(r)
	if err == nil {
		_, err = u.app.PatchService(r.Context(), application.ServicePatch{ID: id, Status: &status, ExpectedRevision: rev})
	}
	// The form posts to the page's own address, by name or ID.
	back := strings.TrimSuffix(r.URL.Path, "/status")
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	message := "Hidden from My account."
	if status == "active" {
		message = "Shown in My account again."
	}
	u.done(w, r, back, message)
}

func (u *UI) serviceRoleAdd(w http.ResponseWriter, r *http.Request) {
	u.serviceRole(w, r, "", true)
}

func (u *UI) serviceRoleRemove(w http.ResponseWriter, r *http.Request) {
	u.serviceRole(w, r, r.PathValue("role"), false)
}

func (u *UI) serviceRole(w http.ResponseWriter, r *http.Request, role string, add bool) {
	if !u.mutationOK(w, r) {
		return
	}
	if add {
		role = r.PostForm.Get("role_name") // mutationOK parsed the form
	}
	id := r.PathValue("id")
	cmd := application.ServiceRoleCommand{ServiceID: id, RoleName: role}
	var err error
	if add {
		_, err = u.app.AddServiceRole(r.Context(), cmd)
	} else {
		_, err = u.app.RemoveServiceRole(r.Context(), cmd)
	}
	back := r.URL.Path[:strings.Index(r.URL.Path, "/roles/")] + "/roles"
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	message := "Offers " + role + " in My account."
	if !add {
		message = "No longer offers " + role + "."
	}
	u.done(w, r, back, message)
}

func (u *UI) serviceAudienceAdd(w http.ResponseWriter, r *http.Request) {
	u.serviceAudience(w, r, "", true)
}

func (u *UI) serviceAudienceRemove(w http.ResponseWriter, r *http.Request) {
	u.serviceAudience(w, r, r.PathValue("group"), false)
}

// serviceAudience adds a group to who can ask for a service, or removes one,
// and says who can ask now.
func (u *UI) serviceAudience(w http.ResponseWriter, r *http.Request, group string, add bool) {
	if !u.mutationOK(w, r) {
		return
	}
	if add {
		group = strings.TrimSpace(r.PostForm.Get("group_name")) // mutationOK parsed the form
	}
	id := r.PathValue("id")
	back := r.URL.Path[:strings.Index(r.URL.Path, "/audience/")] + "/settings"
	cmd := application.ServiceAudienceCommand{ServiceID: id, GroupName: group}
	var result application.RelationshipResult
	var err error
	if add {
		result, err = u.app.AddServiceAudience(r.Context(), cmd)
	} else {
		result, err = u.app.RemoveServiceAudience(r.Context(), cmd)
	}
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	if result.Status == application.AlreadyPresent {
		u.done(w, r, back, group+" is there already.")
		return
	}
	s, err := u.app.GetService(r.Context(), id)
	if err != nil {
		u.appError(w, r, err, back)
		return
	}
	message := "Everyone can ask now."
	if len(s.Audience) > 0 {
		message = "Only members of " + strings.Join(s.Audience, " or ") + " can ask now."
	}
	u.done(w, r, back, message)
}
