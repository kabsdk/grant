package application_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"grant/internal/accounts"
	"grant/internal/application"
	"grant/internal/change"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestServicesOfferRequestableRolesTheirOwnersAllow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	ownerID, personID := f.user("matrix_owner"), f.user("erin")
	f.role("r_platform")
	_, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "matrix", DisplayName: "Matrix", Owners: []string{"matrix_owner"}})
	mustAllow(t, "create domain", err)
	owner := as(ownerID)
	matrixUser, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_matrix_user", Domain: "matrix", DisplayName: "Matrix user"})
	mustAllow(t, "create role", err)

	_, err = f.app.CreateService(owner, application.CreateService{Name: "everything", DisplayName: "Everything"})
	mustForbid(t, "a domain owner creates a root service", err)
	_, err = f.app.CreateService(owner, application.CreateService{Name: "bad", Domain: "matrix", DisplayName: "Bad", URL: "javascript:alert(1)"})
	if !application.IsKind(err, application.KindValidation) {
		t.Fatal("non-web address accepted:", err)
	}
	service, err := f.app.CreateService(owner, application.CreateService{Name: "matrix", Domain: "matrix", DisplayName: "Matrix",
		Description: "Matrix is a message service.", URL: "https://matrix.example.test"})
	mustAllow(t, "create a service in the domain", err)

	// Offering a role needs authority over the role as well.
	_, err = f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceName: "matrix", RoleName: "r_platform"})
	mustForbid(t, "offer a role from outside the domain", err)
	result, err := f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_matrix_user"})
	if err != nil || result.Status != application.Added {
		t.Fatal("offer a role:", result, err)
	}
	if result, err = f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_matrix_user"}); err != nil || result.Status != application.AlreadyPresent {
		t.Fatal("offer it again:", result, err)
	}
	admin, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_matrix_admin", Domain: "matrix", DisplayName: "Matrix admin"})
	mustAllow(t, "create role", err)
	if _, err = f.app.PatchRole(owner, application.RolePatch{ID: admin.ID, Requestable: ptr(false), ExpectedRevision: admin.Revision}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_matrix_admin"}); !application.IsKind(err, application.KindConflict) {
		t.Fatal("unrequestable role offered:", err)
	}

	// My account shows where the person stands, and requests go to the
	// usual approvers.
	state := func() string {
		t.Helper()
		values, err := f.app.PersonServices(ctx, personID)
		if err != nil {
			t.Fatal(err)
		}
		if len(values) == 0 {
			return "hidden"
		}
		if len(values) != 1 || values[0].URL != "https://matrix.example.test" || len(values[0].Roles) != 1 || values[0].Roles[0].DisplayName != "Matrix user" {
			t.Fatalf("unexpected catalog: %+v", values)
		}
		return values[0].Roles[0].State
	}
	if got := state(); got != "available" {
		t.Fatal("before requesting:", got)
	}
	request, err := f.app.RequestServiceRole(ctx, personID, service.ID, matrixUser.ID, "3m", "")
	if err != nil || request.SubjectUsername != "erin" || request.RequesterUsername != "erin" {
		t.Fatal("request:", request, err)
	}
	if got := state(); got != "pending" {
		t.Fatal("after requesting:", got)
	}
	if _, err = f.app.RequestServiceRole(ctx, personID, service.ID, matrixUser.ID, "3m", ""); !application.IsKind(err, application.KindConflict) {
		t.Fatal("duplicate request:", err)
	}
	if err = f.app.WithdrawServiceRequest(ctx, ownerID, request.ID); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("someone else withdrew the request:", err)
	}
	if err = f.app.WithdrawServiceRequest(ctx, personID, request.ID); err != nil {
		t.Fatal("withdraw:", err)
	}
	if got := state(); got != "available" {
		t.Fatal("after withdrawing:", got)
	}
	request, err = f.app.RequestServiceRole(ctx, personID, service.ID, matrixUser.ID, "3m", "")
	mustAllow(t, "request again", err)
	if _, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: ownerID, Decision: "approve"}); err != nil {
		t.Fatal("approve:", err)
	}
	if got := state(); got != "held" {
		t.Fatal("after approval:", got)
	}
	platform, err := f.app.FindRoleByName(ctx, "r_platform")
	mustAllow(t, "find role", err)
	if _, err = f.app.RequestServiceRole(ctx, personID, service.ID, platform.ID, "3m", ""); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("requested a role the service does not offer:", err)
	}

	// Disabling hides it and refuses requests through it; nobody loses access.
	if service, err = f.app.GetService(ctx, service.ID); err != nil || len(service.Roles) != 1 || service.Roles[0] != "r_matrix_user" {
		t.Fatal("offered roles:", service.Roles, err)
	}
	guest, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_matrix_guest", Domain: "matrix", DisplayName: "Matrix guest"})
	mustAllow(t, "create role", err)
	_, err = f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_matrix_guest"})
	mustAllow(t, "offer another role", err)
	service, err = f.app.PatchService(owner, application.ServicePatch{ID: service.ID, Status: ptr("disabled"), ExpectedRevision: service.Revision + 1})
	if err != nil {
		t.Fatal("disable:", err)
	}
	if got := state(); got != "hidden" {
		t.Fatal("disabled service shown:", got)
	}
	if _, err = f.app.RequestServiceRole(ctx, personID, service.ID, guest.ID, "3m", ""); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("request through a disabled service:", err)
	}
	service, err = f.app.PatchService(owner, application.ServicePatch{ID: service.ID, Status: ptr("active"), ExpectedRevision: service.Revision})
	mustAllow(t, "enable", err)

	// Retiring the role ends the offer; retiring the domain disables the service.
	if err := f.setStatus("role", matrixUser.ID, "retired"); err != nil {
		t.Fatal(err)
	}
	if service, err = f.app.GetService(ctx, service.ID); err != nil || len(service.Roles) != 1 || service.Roles[0] != "r_matrix_guest" {
		t.Fatal("retired role still offered:", service.Roles, err)
	}
	domain, err := f.app.FindDomainByPath(ctx, "matrix")
	mustAllow(t, "find domain", err)
	if _, err = f.app.SetDomainStatus(as(adminID), application.DomainStatus{Path: "matrix", Status: "retired", RetireContents: true, ExpectedRevision: domain.Revision}); err != nil {
		t.Fatal("retire domain:", err)
	}
	if service, err = f.app.GetService(ctx, service.ID); err != nil || service.Status != "disabled" {
		t.Fatal("service of a retired domain still active:", service.Status, err)
	}
	if _, err = f.app.PatchService(as(adminID), application.ServicePatch{ID: service.ID, Status: ptr("active"), ExpectedRevision: service.Revision}); err == nil {
		t.Fatal("enabled a service in a retired domain")
	}

	kinds := map[string]bool{}
	for _, event := range f.recorder.Snapshot() {
		if generic, ok := event.(change.GenericEvent); ok {
			kinds[generic.EventKind] = true
		}
	}
	for _, kind := range []string{"service.created", "service.role_added", "service.disabled", "service.enabled", "service.role_removed"} {
		if !kinds[kind] {
			t.Error("history is missing", kind)
		}
	}
}

func TestServicesShowAccessAlreadyHeldAnotherWay(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	users, admins := f.group("g_chat_user"), f.group("g_chat_admin")
	chatUser, guest, bundle := f.role("r_chat_user"), f.role("r_chat_guest"), f.role("r_chat_bundle")
	for _, err := range []error{
		second(f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: admins, GrantedGroupID: users})),
		second(f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: chatUser, GrantedGroupID: users})),
		second(f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: bundle, GrantedGroupID: users})),
	} {
		mustAllow(t, "link", err)
	}
	service, err := f.app.CreateService(ctx, application.CreateService{Name: "chat", DisplayName: "Chat"})
	mustAllow(t, "create service", err)
	for _, role := range []string{"r_chat_user", "r_chat_guest"} {
		_, err := f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: role})
		mustAllow(t, "offer "+role, err)
	}
	member, admin, holder, newcomer := f.user("chat_member"), f.user("chat_admin"), f.user("chat_holder"), f.user("chat_newcomer")
	mustAllow(t, "member", second(f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: member, GroupID: users})))
	mustAllow(t, "admin", second(f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: admin, GroupID: admins})))
	mustAllow(t, "holder", second(f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: holder, RoleID: bundle})))
	states := func(userID string) map[string]string {
		t.Helper()
		values, err := f.app.PersonServices(ctx, userID)
		if err != nil || len(values) != 1 {
			t.Fatal(values, err)
		}
		out := map[string]string{}
		for _, role := range values[0].Roles {
			out[role.Name] = role.State
		}
		return out
	}
	// Directly, through an include, or through another role: the person
	// already has everything r_chat_user gives. A role that gives nothing is
	// only held by holding it.
	for name, userID := range map[string]string{"group member": member, "included admin": admin, "other role": holder} {
		if got := states(userID); got["r_chat_user"] != "held" || got["r_chat_guest"] != "available" {
			t.Fatalf("%s sees %v", name, got)
		}
		if _, err := f.app.RequestServiceRole(ctx, userID, service.ID, chatUser, "3m", ""); !application.IsKind(err, application.KindConflict) {
			t.Fatalf("%s requested access they have: %v", name, err)
		}
	}
	if got := states(newcomer); got["r_chat_user"] != "available" {
		t.Fatal("newcomer sees", got)
	}
	// Each says what it comes through: what the person holds directly.
	for userID, want := range map[string]string{member: "group g_chat_user", admin: "group g_chat_admin", holder: "role r_chat_bundle"} {
		values, err := f.app.PersonServices(ctx, userID)
		mustAllow(t, "services", err)
		for _, role := range values[0].Roles {
			if role.Name == "r_chat_user" && (role.Through == nil || role.Through.Kind+" "+role.Through.Name != want) {
				t.Fatalf("r_chat_user comes through %+v, want %s", role.Through, want)
			}
		}
		held, err := f.app.PersonAccess(ctx, userID)
		if err != nil || len(held) != 1 || held[0].Kind+" "+held[0].Name != want {
			t.Fatalf("holds %+v, want %s: %v", held, want, err)
		}
	}
	_, err = f.app.RequestServiceRole(ctx, newcomer, service.ID, chatUser, "3m", "")
	mustAllow(t, "newcomer requests", err)
	_, err = f.app.RequestServiceRole(ctx, member, service.ID, guest, "3m", "")
	mustAllow(t, "request a role that gives nothing yet", err)
}

func second[T any](_ T, err error) error { return err }

func TestServicesOfferOnlyRolesFromTheirDomainOrBelow(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, domain := range []application.CreateDomain{{Name: "infra", DisplayName: "Infrastructure"},
		{Parent: "infra", Name: "kubernetes", DisplayName: "Kubernetes"}, {Name: "matrix", DisplayName: "Matrix"}} {
		_, err := f.app.CreateDomain(ctx, domain)
		mustAllow(t, "create domain "+domain.Name, err)
	}
	for name, domain := range map[string]string{"r_platform": "infra", "r_kube_reader": "infra/kubernetes", "r_matrix_user": "matrix"} {
		_, err := f.app.CreateRole(ctx, application.CreateRole{Name: name, Domain: domain, DisplayName: name})
		mustAllow(t, "create role "+name, err)
	}
	infra, err := f.app.CreateService(ctx, application.CreateService{Name: "infra", Domain: "infra", DisplayName: "Infrastructure"})
	mustAllow(t, "create infra service", err)
	kube, err := f.app.CreateService(ctx, application.CreateService{Name: "kubernetes", Domain: "infra/kubernetes", DisplayName: "Kubernetes"})
	mustAllow(t, "create kubernetes service", err)
	choices := func(serviceID string) string {
		t.Helper()
		values, err := f.app.ServiceRoleChoices(ctx, serviceID)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, value := range values {
			names = append(names, value.Name)
		}
		return strings.Join(names, ",")
	}
	if got := choices(kube.ID); got != "r_kube_reader" {
		t.Fatal("kubernetes service may choose", got)
	}
	if got := choices(infra.ID); got != "r_kube_reader,r_platform" {
		t.Fatal("infra service may choose", got)
	}

	// Even a root owner cannot offer a role from above or beside the domain.
	for _, role := range []string{"r_platform", "r_matrix_user"} {
		if _, err := f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: kube.ID, RoleName: role}); !application.IsKind(err, application.KindConflict) {
			t.Fatalf("kubernetes service offered %s: %v", role, err)
		}
	}
	for _, offer := range []struct{ service, role string }{{kube.ID, "r_kube_reader"}, {infra.ID, "r_kube_reader"}, {infra.ID, "r_platform"}} {
		_, err := f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: offer.service, RoleName: offer.role})
		mustAllow(t, "offer "+offer.role, err)
	}
	if got := choices(kube.ID); got != "" {
		t.Fatal("offered roles still offered as choices:", got)
	}

	// An offer left outside the domain after a move is marked, hidden, and
	// refuses requests.
	reader, err := f.app.FindRoleByName(ctx, "r_kube_reader")
	mustAllow(t, "find role", err)
	_, err = f.app.PatchRole(ctx, application.RolePatch{ID: reader.ID, Domain: ptr("matrix"), ExpectedRevision: reader.Revision})
	mustAllow(t, "move role", err)
	detail, err := f.app.GetServiceDetail(ctx, kube.ID)
	if err != nil || len(detail.Roles) != 1 || detail.Roles[0].InDomain || detail.Roles[0].Domain != "matrix" {
		t.Fatal("moved role not marked outside:", detail.Roles, err)
	}
	person := f.user("kube_person")
	values, err := f.app.PersonServices(ctx, person)
	mustAllow(t, "catalog", err)
	for _, value := range values {
		if value.Name == "kubernetes" && len(value.Roles) != 0 {
			t.Fatal("role outside the domain shown:", value.Roles)
		}
	}
	if _, err := f.app.RequestServiceRole(ctx, person, kube.ID, reader.ID, "3m", ""); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("requested a role outside the service's domain:", err)
	}
}

// Retiring a role locks it and then updates the services offering it, while
// someone edits one of those services. Both lock the role first, so they
// queue instead of deadlocking.
func TestRetiringAnOfferedRoleWhileEditingTheServiceDoesNotDeadlock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	roleID := f.role("r_chat")
	service, err := f.app.CreateService(ctx, application.CreateService{Name: "chat", DisplayName: "Chat"})
	mustAllow(t, "create service", err)
	mustAllow(t, "offer", second(f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_chat"})))

	// Retirement pauses after locking the role, while it removes the offer.
	const pause = 7114
	if _, err := f.pool.Exec(ctx, `CREATE FUNCTION test_pause_offer_removal() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF OLD.role_id='`+roleID+`' THEN PERFORM pg_advisory_xact_lock(`+strconv.Itoa(pause)+`); END IF; RETURN OLD; END $$;
		CREATE TRIGGER test_pause_offer_removal BEFORE DELETE ON service_roles FOR EACH ROW EXECUTE FUNCTION test_pause_offer_removal()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.pool.Exec(context.Background(), `DROP TRIGGER test_pause_offer_removal ON service_roles; DROP FUNCTION test_pause_offer_removal()`)
	})
	holder, err := f.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Release()
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_lock($1)`, pause); err != nil {
		t.Fatal(err)
	}
	waiting := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			var n int
			if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n >= want {
				return
			}
		}
		t.Fatalf("fewer than %d transactions are waiting", want)
	}
	retired, edited := make(chan error, 1), make(chan error, 1)
	go func() { retired <- f.setStatus("role", roleID, "retired") }()
	waiting(1)
	go func() {
		edited <- second(f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_chat"}))
	}()
	waiting(2)
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock($1)`, pause); err != nil {
		t.Fatal(err)
	}
	retireErr, editErr := <-retired, <-edited
	for _, err := range []error{retireErr, editErr} {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "40P01" {
			t.Fatal("deadlock:", err)
		}
	}
	if retireErr != nil {
		t.Fatal("retire:", retireErr)
	}
	if !application.IsKind(editErr, application.KindConflict) {
		t.Fatal("offering the retired role:", editErr)
	}
}

// A role with a delegation is more than its groups: only holding the role
// gives the delegation. Someone who has its groups another way can still
// request it.
func TestServicesOfferADelegatingRoleToPeopleWhoOnlyHaveItsGroups(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	ownerID, memberID, newcomerID := f.user("chat_owner"), f.user("chat_member"), f.user("chat_newcomer")
	_, err := f.app.CreateDomain(as(adminID), application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}})
	mustAllow(t, "create domain", err)
	owner := as(ownerID)
	users, err := f.app.CreateGroup(owner, application.CreateGroup{Name: "g_chat_user", Domain: "chat", DisplayName: "Chat users"})
	mustAllow(t, "create group", err)
	moderator, err := f.app.CreateRole(owner, application.CreateRole{Name: "r_chat_moderator", Domain: "chat", DisplayName: "Chat moderator"})
	mustAllow(t, "create role", err)
	mustAllow(t, "role gives the group", second(f.app.AddRoleGroupGrant(owner, application.RoleGroupGrantCommand{SourceRoleID: moderator.ID, GrantedGroupID: users.ID})))
	_, err = f.app.CreateDelegation(owner, application.CreateDelegation{Domain: "chat", Role: "r_chat_moderator",
		Actions: []string{application.ActionManageMembers}, Targets: []application.Target{{Type: "group", Name: "g_chat_user"}}})
	mustAllow(t, "moderators manage members", err)
	service, err := f.app.CreateService(owner, application.CreateService{Name: "chat", Domain: "chat", DisplayName: "Chat"})
	mustAllow(t, "create service", err)
	mustAllow(t, "offer", second(f.app.AddServiceRole(owner, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_chat_moderator"})))
	mustAllow(t, "member", second(f.app.AddUserToGroup(owner, application.UserGroupCommand{UserID: memberID, GroupID: users.ID})))

	state := func() string {
		t.Helper()
		values, err := f.app.PersonServices(ctx, memberID)
		if err != nil || len(values) != 1 || len(values[0].Roles) != 1 {
			t.Fatal(values, err)
		}
		return values[0].Roles[0].State
	}
	addNewcomer := func() error {
		return second(f.app.AddUserToGroup(as(memberID), application.UserGroupCommand{UserID: newcomerID, GroupID: users.ID}))
	}
	mustForbid(t, "a member without the role adds someone", addNewcomer())
	if got := state(); got != "available" {
		t.Fatal("a member who lacks the delegation sees", got)
	}
	request, err := f.app.RequestServiceRole(ctx, memberID, service.ID, moderator.ID, "3m", "")
	mustAllow(t, "request the role", err)
	if _, _, err = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: ownerID, Decision: "approve"}); err != nil {
		t.Fatal("approve:", err)
	}
	if got := state(); got != "held" {
		t.Fatal("after approval:", got)
	}
	mustAllow(t, "the moderator adds someone", addNewcomer())
}

// My account reaches management's catalog through the selfservice pool. Its
// calls never take a management connection, and while they fill their own
// pool, management keeps working.
func TestCatalogOnTheSelfServicePoolLeavesManagementItsConnections(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	roleID, personID := f.role("r_chat"), f.user("chat_member")
	service, err := f.app.CreateService(ctx, application.CreateService{Name: "chat", DisplayName: "Chat"})
	mustAllow(t, "create service", err)
	mustAllow(t, "offer", second(f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_chat"})))
	public, err := accounts.NewPool(ctx, testDatabaseURL, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()
	catalog := f.app.WithPool(public)

	before := f.pool.Stat().AcquireCount()
	if _, err := catalog.PersonServices(ctx, personID); err != nil {
		t.Fatal("list:", err)
	}
	request, err := catalog.RequestServiceRole(ctx, personID, service.ID, roleID, "1m", "")
	mustAllow(t, "request", err)
	mustAllow(t, "withdraw", catalog.WithdrawServiceRequest(ctx, personID, request.ID))
	if used := f.pool.Stat().AcquireCount() - before; used != 0 {
		t.Fatal("catalog calls took management connections:", used)
	}
	if public.Stat().AcquireCount() == 0 {
		t.Fatal("catalog calls did not use the selfservice pool")
	}

	// Fill the selfservice pool and queue more catalog calls behind it.
	held, err := public.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	queued, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	done := make(chan error, 10)
	for range 10 {
		go func() { _, err := catalog.PersonServices(queued, personID); done <- err }()
	}
	quick, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	if _, err := f.app.ListServices(quick); err != nil {
		t.Fatal("management while selfservice is full:", err)
	}
	if _, err := f.app.PersonServices(quick, personID); err != nil {
		t.Fatal("management catalog while selfservice is full:", err)
	}
	held.Release()
	for range 10 {
		if err := <-done; err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("queued catalog call:", err)
		}
	}
}

// A person's requests stay listed, and withdrawable, after the service they
// came through is disabled. Someone else's request for them is listed but
// only its requester may withdraw it.
func TestRequestsOutliveTheirService(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	roleID, personID := f.role("r_chat"), f.user("chat_member")
	f.role("r_chat_admin")
	service, err := f.app.CreateService(ctx, application.CreateService{Name: "chat", DisplayName: "Chat"})
	mustAllow(t, "create service", err)
	mustAllow(t, "offer", second(f.app.AddServiceRole(ctx, application.ServiceRoleCommand{ServiceID: service.ID, RoleName: "r_chat"})))
	own, err := f.app.RequestServiceRole(ctx, personID, service.ID, roleID, "3m", "")
	mustAllow(t, "request", err)
	forThem := requestAccess(t, f.app, adminID, "chat_member", "role", "r_chat_admin")
	if service, err = f.app.GetService(ctx, service.ID); err != nil {
		t.Fatal(err)
	}
	service, err = f.app.PatchService(ctx, application.ServicePatch{ID: service.ID, Status: ptr("disabled"), ExpectedRevision: service.Revision})
	mustAllow(t, "disable", err)
	if values, err := f.app.PersonServices(ctx, personID); err != nil || len(values) != 0 {
		t.Fatal("disabled service listed:", values, err)
	}

	listed, _, err := f.app.ListRequests(ctx, personID, application.RequestFilter{View: "pending", SubjectID: personID, Limit: 10})
	if err != nil || len(listed) != 2 {
		t.Fatal("their requests:", listed, err)
	}
	view := func(id string) application.RequestView {
		t.Helper()
		v, err := f.app.RequestView(ctx, personID, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := view(own.ID); v.Request.Status != "pending" || !v.CanWithdraw || v.Request.Target.Name != "r_chat" {
		t.Fatalf("own request: %+v", v)
	}
	if v := view(forThem.ID); v.Request.Status != "pending" || v.CanWithdraw {
		t.Fatalf("someone else's request: %+v", v)
	}
	mustAllow(t, "withdraw", f.app.WithdrawServiceRequest(ctx, personID, own.ID))
	if v := view(own.ID); v.Request.Status != "cancelled" || v.CanWithdraw || v.Request.ResolvedAt == nil {
		t.Fatalf("after withdrawing: %+v", v)
	}
	if err := f.app.WithdrawServiceRequest(ctx, personID, forThem.ID); !application.IsKind(err, application.KindNotFound) {
		t.Fatal("withdrew someone else's request:", err)
	}
}
