package httpui

import (
	"net/http"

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
}

type serviceDetailData struct {
	application.ServiceDetail
	History historyData
	// Choices are the roles the service could offer next, for editors.
	Choices []application.ServiceRole
}

func (u *UI) services(w http.ResponseWriter, r *http.Request) {
	items, err := u.app.ListServices(r.Context())
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	rows := make([]listRow, 0, len(items))
	for _, v := range items {
		rows = append(rows, listRow{v.ID, v.Name, v.DisplayName, v.Domain, v.Status, false})
	}
	u.render(w, r, 200, "list", page{Title: "Services", Data: listData{"service", "Services", "services", rows}})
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
	u.render(w, r, status, "service_form", page{Title: title, Error: message, Data: data})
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

func (u *UI) serviceDetail(w http.ResponseWriter, r *http.Request) {
	d, err := u.app.GetServiceDetail(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	data := serviceDetailData{ServiceDetail: d}
	data.History, err = u.optionalHistory(r.Context(), "service", d.Service.ID, "/services/"+d.Service.ID+"/history")
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	can := u.permissions(r, "service", d.Service.ID)
	if can[application.ActionManageCatalog] {
		if data.Choices, err = u.app.ServiceRoleChoices(r.Context(), d.Service.ID); err != nil {
			u.appError(w, r, err, "/services")
			return
		}
	}
	u.render(w, r, 200, "service_detail", page{Title: d.Service.DisplayName, Data: data, Can: can})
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
		Description: v.Description, URL: v.URL, Revision: v.Revision, CancelURL: "/services/" + v.ID}, "")
}

func (u *UI) serviceUpdate(w http.ResponseWriter, r *http.Request) {
	if !u.mutationOK(w, r) {
		return
	}
	id := r.PathValue("id")
	data := serviceForm(r)
	data.Edit, data.CancelURL = true, "/services/"+id
	rev, err := revision(r)
	data.Revision = rev
	if err == nil {
		_, err = u.app.PatchService(r.Context(), application.ServicePatch{ID: id, DisplayName: &data.DisplayName, Description: &data.Description,
			URL: &data.URL, Domain: &data.Domain, ExpectedRevision: rev})
	}
	if err != nil {
		u.renderServiceForm(w, r, statusFor(err), data, errorMessage(err))
		return
	}
	http.Redirect(w, r, "/services/"+id, http.StatusSeeOther)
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
	if err != nil {
		u.appError(w, r, err, "/services/"+id)
		return
	}
	http.Redirect(w, r, "/services/"+id, http.StatusSeeOther)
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
	if err != nil {
		u.appError(w, r, err, "/services/"+id)
		return
	}
	http.Redirect(w, r, "/services/"+id, http.StatusSeeOther)
}

func (u *UI) serviceHistory(w http.ResponseWriter, r *http.Request) {
	service, err := u.app.GetService(r.Context(), r.PathValue("id"))
	if err != nil {
		u.appError(w, r, err, "/services")
		return
	}
	base := "/services/" + service.ID
	u.renderEntityHistory(w, r, "service", service.ID, service.Name, base, base+"/history")
}
