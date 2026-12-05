package application_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"grant/internal/application"
	"grant/internal/change"
	"grant/internal/httpapi"
	"grant/internal/httpui"
	grantpostgres "grant/internal/postgres"
	"grant/internal/testenv"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var testDatabaseURL string

func TestMain(m *testing.M) {
	testDatabaseURL = os.Getenv("GRANT_TEST_DATABASE_URL")
	if testDatabaseURL == "" {
		os.Exit(m.Run())
	}
	// Every integration test truncates all tables. Refuse a database that is
	// not explicitly named as disposable test storage, such as the demo data.
	pool, err := pgxpool.New(context.Background(), testDatabaseURL)
	if err != nil {
		panic(err)
	}
	var database string
	err = pool.QueryRow(context.Background(), `SELECT current_database()`).Scan(&database)
	pool.Close()
	if err != nil {
		panic(err)
	}
	if !strings.HasSuffix(database, "_test") {
		panic("refusing to run integration tests against database " + strconv.Quote(database) + ": they delete all data; use a database whose name ends in _test")
	}
	if err := grantpostgres.Migrate(context.Background(), testDatabaseURL); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

type fixture struct {
	t        *testing.T
	pool     *pgxpool.Pool
	app      *application.Service
	recorder *change.CaptureRecorder
}

type fakeLDAPPasswordVerifier map[string]string

func (v fakeLDAPPasswordVerifier) VerifyPassword(_ context.Context, username, password string) error {
	if v[username] != password {
		return errors.New("LDAP bind refused")
	}
	return nil
}

type recordingLDAPPasswordVerifier struct {
	passwords map[string]string
	calls     []string
}

func (v *recordingLDAPPasswordVerifier) VerifyPassword(_ context.Context, username, password string) error {
	v.calls = append(v.calls, username)
	if v.passwords[username] != password {
		return errors.New("LDAP bind refused")
	}
	return nil
}

type fakeOIDCIdentityProvider struct {
	identities map[string]application.OIDCIdentity
	state      string
	// fresh is whether the last attempt asked for a fresh sign-in.
	fresh bool
}

func sha256Bytes(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func (p *fakeOIDCIdentityProvider) AuthorizationURL(state, _, _ string, fresh bool) (string, error) {
	p.state, p.fresh = state, fresh
	return "https://identity.example.test/authorize?state=" + url.QueryEscape(state), nil
}

func (p *fakeOIDCIdentityProvider) ExchangeAndVerify(_ context.Context, code, _, _ string, _ time.Time, fresh bool) (application.OIDCIdentity, error) {
	identity, ok := p.identities[code]
	if !ok {
		return application.OIDCIdentity{}, errors.New("invalid authorization code")
	}
	identity.Fresh = identity.Fresh || fresh
	return identity, nil
}

func setup(t *testing.T) *fixture {
	t.Helper()
	testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, testDatabaseURL)
	if err != nil {
		t.Fatal(err)
	}
	// The built-ins go with the truncated domain, so they are put back as
	// the migration made them.
	if _, err := pool.Exec(ctx, `TRUNCATE login_throttles,oidc_sign_in_attempts,ldap_reconciler_state,ldap_reconciliation_runs,audit_events,api_tokens,api_idempotency_keys,domains,users CASCADE;
		INSERT INTO domains(id,parent_id,name,path,display_name,description,builtin)
		VALUES('00000000-0000-7000-8000-000000000000',NULL,'','','Root','Central IAM governance',true);
		INSERT INTO domains(parent_id,name,path,display_name,description,builtin)
		VALUES('00000000-0000-7000-8000-000000000000','ldap','ldap','LDAP','Built in. Who may read the directory.',true);
		UPDATE posix_id_counters SET last_value=0;
		UPDATE person_password_policy SET require_special=true WHERE NOT require_special;
		INSERT INTO groups(name,display_name,description,gid_number,builtin,requestable) VALUES('g_iam_user','IAM users','',2000,true,false);
		INSERT INTO groups(name,domain_id,display_name,description,gid_number,protected,requestable,direct_add)
		SELECT 'g_ldap_reader',id,'LDAP readers','Read users and groups in the directory, never passwords.',2001,true,false,true
		FROM domains WHERE path='ldap';
		INSERT INTO roles(name,display_name,description,builtin,requestable) VALUES('r_iam_user','IAM user','',true,false);
		INSERT INTO role_group_grants(source_role_id,granted_group_id)
		SELECT role.id,grp.id FROM roles role,groups grp WHERE role.name='r_iam_user' AND grp.name='g_iam_user'`); err != nil {
		pool.Close()
		t.Fatal(err)
	}
	recorder := &change.CaptureRecorder{}
	f := &fixture{t: t, pool: pool, app: application.NewWithPool(pool, recorder), recorder: recorder}
	t.Cleanup(pool.Close)
	return f
}

func (f *fixture) user(name string) string {
	f.t.Helper()
	v, err := f.app.CreateUser(context.Background(), application.CreateUser{Username: name, DisplayName: name, Email: name + "@example.test"})
	if err != nil {
		f.t.Fatal(err)
	}
	return v.ID
}
func (f *fixture) group(name string) string {
	f.t.Helper()
	v, err := f.app.CreateGroup(context.Background(), application.CreateGroup{Name: name, DisplayName: name})
	if err != nil {
		f.t.Fatal(err)
	}
	return v.ID
}
func (f *fixture) role(name string) string {
	f.t.Helper()
	v, err := f.app.CreateRole(context.Background(), application.CreateRole{Name: name, DisplayName: name})
	if err != nil {
		f.t.Fatal(err)
	}
	return v.ID
}

// setStatus moves a user, group, or role to status at its current revision.
func (f *fixture) setStatus(kind, id, status string) error {
	f.t.Helper()
	revision := revisionOf(f.t, f, kind+"s", id)
	var err error
	switch kind {
	case "user":
		_, err = f.app.PatchUser(context.Background(), application.UserPatch{ID: id, Status: &status, ExpectedRevision: revision})
	case "group":
		_, err = f.app.PatchGroup(context.Background(), application.GroupPatch{ID: id, Status: &status, ExpectedRevision: revision})
	default:
		_, err = f.app.PatchRole(context.Background(), application.RolePatch{ID: id, Status: &status, ExpectedRevision: revision})
	}
	return err
}

// requestsOnly makes a group or role take members only through requests.
func (f *fixture) requestsOnly(kind, id string, approvals int) {
	f.t.Helper()
	no := false
	revision := revisionOf(f.t, f, kind+"s", id)
	var err error
	if kind == "group" {
		_, err = f.app.PatchGroup(context.Background(), application.GroupPatch{ID: id, DirectAdd: &no, ApprovalsRequired: &approvals, ExpectedRevision: revision})
	} else {
		_, err = f.app.PatchRole(context.Background(), application.RolePatch{ID: id, DirectAdd: &no, ApprovalsRequired: &approvals, ExpectedRevision: revision})
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

func TestRequiresPostgreSQL18(t *testing.T) {
	f := setup(t)
	var versionText string
	if err := f.pool.QueryRow(context.Background(), `SHOW server_version_num`).Scan(&versionText); err != nil {
		t.Fatal(err)
	}
	version, err := strconv.Atoi(versionText)
	if err != nil {
		t.Fatal(err)
	}
	if version < 180000 {
		t.Fatalf("integration tests require PostgreSQL 18, got server_version_num %d", version)
	}
}

func TestCanonicalNamesAndResourceUniqueness(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "ALICE", DisplayName: "Other", Email: "other@example.test"}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("noncanonical username: got %v", err)
	}
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Other", Email: "other@example.test"}); !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("duplicate canonical username: got %v", err)
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_read", DisplayName: "Read"}); err != nil {
		t.Fatal(err)
	}
	// Prefixes are required and never added; groups fit the Linux limit.
	for _, name := range []string{"read", "r_read", "g_", "g_-read", "G_READ", "g_" + strings.Repeat("x", 31)} {
		if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: name, DisplayName: "Other"}); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("group name %q: got %v", name, err)
		}
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_" + strings.Repeat("x", 30), DisplayName: "Longest"}); err != nil {
		t.Fatalf("a 32-character group name: %v", err)
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_read", DisplayName: "Other"}); !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("duplicate canonical group: got %v", err)
	}
	if _, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_read", DisplayName: "Read"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"read", "g_read", "r_", "r_-read", "R_READ"} {
		if _, err := f.app.CreateRole(ctx, application.CreateRole{Name: name, DisplayName: "Other"}); !application.IsKind(err, application.KindValidation) {
			t.Fatalf("role name %q: got %v", name, err)
		}
	}
	if _, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_read", DisplayName: "Other"}); !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("duplicate canonical role: got %v", err)
	}
	// Names are unique across domains.
	if _, err := f.app.CreateDomain(ctx, application.CreateDomain{Name: "apps", DisplayName: "Apps"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_read", Domain: "apps", DisplayName: "Other"}); !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("group name reused in another domain: got %v", err)
	}
}

func TestDatabaseEnforcesNameShapes(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, statement := range []string{
		`INSERT INTO groups(name,display_name,gid_number) VALUES('kubernetes','Kubernetes',4000)`,
		`INSERT INTO groups(name,display_name,gid_number) VALUES('g_` + strings.Repeat("x", 31) + `','Too long',4001)`,
		`INSERT INTO roles(name,display_name) VALUES('kubernetes','Kubernetes')`,
		`INSERT INTO domains(parent_id,name,path,display_name) VALUES('00000000-0000-7000-8000-000000000000','d/x','d/x','Bad')`,
	} {
		if _, err := f.pool.Exec(ctx, statement); err == nil {
			t.Fatalf("database accepted %s", statement)
		}
	}
}

func TestDomainsAreFoldersAndNamesAreFlat(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	customer1, err := f.app.CreateDomain(ctx, application.CreateDomain{Name: "customer1", DisplayName: "Customer 1"})
	if err != nil {
		t.Fatal(err)
	}
	customer2, err := f.app.CreateDomain(ctx, application.CreateDomain{Name: "customer2", DisplayName: "Customer 2"})
	if err != nil {
		t.Fatal(err)
	}
	// Domain names are unique among siblings only.
	for _, parent := range []application.Domain{customer1, customer2} {
		kubernetes, err := f.app.CreateDomain(ctx, application.CreateDomain{Parent: parent.Path, Name: "kubernetes", DisplayName: "Kubernetes"})
		if err != nil || kubernetes.Path != parent.Path+"/kubernetes" {
			t.Fatalf("subdomain of %s: %+v err=%v", parent.Path, kubernetes, err)
		}
	}
	if _, err := f.app.CreateDomain(ctx, application.CreateDomain{Parent: "customer1", Name: "kubernetes", DisplayName: "Again"}); !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("sibling with the same name: %v", err)
	}
	group, err := f.app.CreateGroup(ctx, application.CreateGroup{Domain: "customer1/kubernetes", Name: "g_c1_k8s_reader", DisplayName: "Readers"})
	if err != nil || group.Name != "g_c1_k8s_reader" || group.Domain != "customer1/kubernetes" {
		t.Fatalf("group: %+v err=%v", group, err)
	}
	state, err := f.app.LDAPDesiredState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range state.Groups {
		found = found || item.Name == group.Name
	}
	if !found {
		t.Fatalf("the LDAP name is not the group name: %+v", state.Groups)
	}
	detail, err := f.app.GetDomainDetail(ctx, "customer1/kubernetes")
	if err != nil || len(detail.Groups) != 1 || detail.Groups[0].Name != group.Name {
		t.Fatalf("domain detail: %+v err=%v", detail, err)
	}
}

func TestBuiltinsAreAutomaticAndFixed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	alice := f.user("alice")
	wiki := f.group("g_wiki")
	roles, groups, err := f.app.ResolveUserAccess(ctx, alice)
	if err != nil || !equal(names(roles), []string{"r_iam_user"}) || !equal(names(groups), []string{"g_iam_user"}) {
		t.Fatalf("a new user's access: roles=%v groups=%v err=%v", names(roles), names(groups), err)
	}
	iamGroup, err := f.app.FindGroupByName(ctx, "g_iam_user")
	if err != nil || !iamGroup.Builtin || iamGroup.GIDNumber != 2000 || iamGroup.Requestable {
		t.Fatalf("g_iam_user = %+v err=%v", iamGroup, err)
	}
	if _, err := f.app.AddUserToGroupByName(ctx, application.UserGroupNameCommand{Username: "alice", GroupName: "g_iam_user"}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("direct g_iam_user membership: %v", err)
	}
	if _, err := f.app.AssignRoleToUserByName(ctx, application.UserRoleNameCommand{Username: "alice", RoleName: "r_iam_user"}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("direct r_iam_user assignment: %v", err)
	}
	if _, err := f.app.RemoveRoleGroupGrantByName(ctx, application.RoleGroupNameCommand{RoleName: "r_iam_user", GroupName: "g_iam_user"}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("removing r_iam_user -> g_iam_user: %v", err)
	}
	if _, err := f.app.AddGroupGrantByName(ctx, application.GroupGrantNameCommand{GroupName: "g_iam_user", GrantedGroupName: "g_wiki"}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("g_iam_user giving a group: %v", err)
	}
	disabled := "disabled"
	if _, err := f.app.PatchGroup(ctx, application.GroupPatch{Name: "g_iam_user", Status: &disabled, ExpectedRevision: iamGroup.Revision}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("disabling g_iam_user: %v", err)
	}
	if _, _, err := f.app.CreateAccessRequest(ctx, application.CreateAccessRequest{RequesterUserID: alice, TargetType: "role", TargetName: "r_iam_user",
		IdempotencyKey: "builtin", RequestHash: "builtin"}); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("requesting r_iam_user: %v", err)
	}
	// r_iam_user gives other groups to everyone.
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: roleID(t, f, "r_iam_user"), GrantedGroupID: wiki}); err != nil {
		t.Fatal(err)
	}
	if _, groups, _ := f.app.ResolveUserAccess(ctx, alice); !contains(names(groups), "g_wiki") {
		t.Fatalf("r_iam_user did not give g_wiki: %v", names(groups))
	}
	state, err := f.app.LDAPDesiredState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range state.Groups {
		if (group.Name == "g_iam_user" || group.Name == "g_wiki") && !slices.Equal(group.Usernames, []string{"alice"}) {
			t.Fatalf("%s members = %v; the break-glass account is never in LDAP", group.Name, group.Usernames)
		}
	}
	if can, err := f.app.Permissions(ctx, alice, application.RootScope()); err != nil || allowed(can) != 0 {
		t.Fatalf("an ordinary user's permissions = %v err=%v", can, err)
	}
	if can, err := f.app.Permissions(ctx, adminID, application.RootScope()); err != nil || !can[application.ActionAdministerSystem] {
		t.Fatalf("the break-glass permissions = %v err=%v", can, err)
	}
}

func TestLDAPDesiredGroupsResolveEffectiveMembership(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	alice, bob := f.user("alice"), f.user("bob")
	direct, nested, fromRole := f.group("g_direct"), f.group("g_nested"), f.group("g_from_role")
	f.group("g_empty")
	seed := f.role("r_seed")
	for description, result := range map[string]struct {
		value application.RelationshipResult
		err   error
	}{
		"direct group":  valueError(f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: bob, GroupID: direct})),
		"group grant":   valueError(f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: direct, GrantedGroupID: nested})),
		"direct role":   valueError(f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: alice, RoleID: seed})),
		"role to group": valueError(f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: seed, GrantedGroupID: fromRole})),
	} {
		if result.err != nil || result.value.Status != application.Added {
			t.Fatalf("%s: result=%+v err=%v", description, result.value, result.err)
		}
	}
	state, err := f.app.LDAPDesiredState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, group := range state.Groups {
		got[group.Name] = group.Usernames
	}
	for name, want := range map[string][]string{
		"g_direct": {"bob"}, "g_nested": {"bob"}, "g_from_role": {"alice"}, "g_empty": {}, "g_iam_user": {"alice", "bob"},
	} {
		if !slices.Equal(got[name], want) {
			t.Fatalf("%s members=%v want=%v (all=%v)", name, got[name], want, got)
		}
	}
}

func TestLDAPReconciliationRunStateAndWorkerLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	if err := f.app.ConfigureLDAPReconciler(ctx, 30*time.Second, "ldaps://directory.example", "ou=groups,dc=example"); err != nil {
		t.Fatal(err)
	}
	first, acquired, err := f.app.TryAcquireLDAPReconciliation(ctx)
	if err != nil || !acquired {
		t.Fatalf("first worker lock: acquired=%v err=%v", acquired, err)
	}
	defer first.Close()
	second, acquired, err := f.app.TryAcquireLDAPReconciliation(ctx)
	if err != nil || acquired || second != nil {
		t.Fatalf("second worker lock: lease=%v acquired=%v err=%v", second, acquired, err)
	}
	run, err := f.app.BeginLDAPReconciliation(ctx, "startup")
	if err != nil {
		t.Fatal(err)
	}
	status, err := f.app.LDAPReconcilerStatus(ctx)
	if err != nil || status.Status != "running" || status.CurrentRunID != run.ID {
		t.Fatalf("running status=%+v err=%v", status, err)
	}
	counts := application.LDAPReconciliationCounts{DesiredGroups: 2, DesiredMemberships: 3, ObservedGroups: 1, GroupsCreated: 1, MembershipsAdded: 3}
	if err := f.app.FinishLDAPReconciliation(ctx, run.ID, "succeeded", counts, ""); err != nil {
		t.Fatal(err)
	}
	status, err = f.app.LDAPReconcilerStatus(ctx)
	if err != nil || status.Status != "succeeded" || status.LastRunID != run.ID || status.LastSuccessAt == nil || status.NextRunAt == nil || len(status.Runs) != 1 {
		t.Fatalf("finished status=%+v err=%v", status, err)
	}
	if status.Runs[0].Counts != counts {
		t.Fatalf("persisted counts=%+v want=%+v", status.Runs[0].Counts, counts)
	}
}

func valueError(value application.RelationshipResult, err error) struct {
	value application.RelationshipResult
	err   error
} {
	return struct {
		value application.RelationshipResult
		err   error
	}{value, err}
}

func TestCreateIdempotencyKeyInProgressIsAConflict(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "users:create-alice"); err != nil {
		t.Fatal(err)
	}
	_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test", IdempotencyKey: "create-alice", RequestHash: "hash"})
	if !application.IsKind(err, application.KindIdempotencyInProgress) {
		t.Fatalf("expected idempotency conflict, got %v", err)
	}
}

func TestRevisionCompareAndSwapAndNoop(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, err := f.app.CreateUser(ctx, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "a@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	before := len(f.recorder.Snapshot())
	name := "Alice A."
	updated, err := f.app.PatchUser(ctx, application.UserPatch{ID: u.ID, DisplayName: &name, ExpectedRevision: 1})
	if err != nil || updated.Revision != 2 {
		t.Fatalf("update: %+v %v", updated, err)
	}
	noop, err := f.app.PatchUser(ctx, application.UserPatch{ID: u.ID, DisplayName: &name, ExpectedRevision: 2})
	if err != nil || noop.Revision != 2 {
		t.Fatalf("unexpected no-op: %+v, %v", noop, err)
	}
	if got := len(f.recorder.Snapshot()); got != before+1 {
		t.Fatalf("events after update and no-op = %d, want %d", got, before+1)
	}
	stale := "stale"
	if _, err = f.app.PatchUser(ctx, application.UserPatch{ID: u.ID, DisplayName: &stale, ExpectedRevision: 1}); !application.IsKind(err, application.KindPrecondition) {
		t.Fatalf("stale edit: got %v", err)
	}
}

func TestRelationshipCommandsAreIdempotent(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, g1, g2 := f.user("alice"), f.group("g_one"), f.group("g_two")
	r1 := f.role("r_one")

	tests := []struct {
		name   string
		add    func() (application.RelationshipResult, error)
		remove func() (application.RelationshipResult, error)
	}{
		{"membership", func() (application.RelationshipResult, error) {
			return f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g1})
		}, func() (application.RelationshipResult, error) {
			return f.app.RemoveUserFromGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g1})
		}},
		{"assignment", func() (application.RelationshipResult, error) {
			return f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: u, RoleID: r1})
		}, func() (application.RelationshipResult, error) {
			return f.app.RemoveRoleFromUser(ctx, application.UserRoleCommand{UserID: u, RoleID: r1})
		}},
		{"group grant", func() (application.RelationshipResult, error) {
			return f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: g1, GrantedGroupID: g2})
		}, func() (application.RelationshipResult, error) {
			return f.app.RemoveGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: g1, GrantedGroupID: g2})
		}},
		{"role group grant", func() (application.RelationshipResult, error) {
			return f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: r1, GrantedGroupID: g1})
		}, func() (application.RelationshipResult, error) {
			return f.app.RemoveRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: r1, GrantedGroupID: g1})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := len(f.recorder.Snapshot())
			first, err := tc.add()
			if err != nil || first.Status != application.Added {
				t.Fatalf("first add: %+v %v", first, err)
			}
			second, err := tc.add()
			if err != nil || second.Status != application.AlreadyPresent || second.ID != first.ID {
				t.Fatalf("second add: %+v %v", second, err)
			}
			firstRemove, err := tc.remove()
			if err != nil || firstRemove.Status != application.Removed {
				t.Fatalf("first remove: %+v %v", firstRemove, err)
			}
			secondRemove, err := tc.remove()
			if err != nil || secondRemove.Status != application.AlreadyAbsent {
				t.Fatalf("second remove: %+v %v", secondRemove, err)
			}
			if got := len(f.recorder.Snapshot()); got != before+2 {
				t.Fatalf("events = %d, want %d", got, before+2)
			}
			for _, event := range f.recorder.Snapshot()[before:] {
				if _, ok := event.(change.RelationshipEvent); !ok {
					t.Fatalf("recorder received untyped relationship event %T", event)
				}
			}
		})
	}
}

func TestRecorderFailureRollsBack(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, g := f.user("alice"), f.group("g_one")
	failing := application.NewWithPool(f.pool, &change.CaptureRecorder{Err: errors.New("recorder unavailable")})
	if _, err := failing.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g}); err == nil {
		t.Fatal("expected recorder failure")
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM user_group_memberships WHERE ended_at IS NULL`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("membership committed despite recorder failure")
	}
}

func TestGroupCycles(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	a, b, c := f.group("g_a"), f.group("g_b"), f.group("g_c")
	if _, err := f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: a, GrantedGroupID: a}); !application.IsKind(err, application.KindCycle) {
		t.Fatalf("self-cycle: %v", err)
	}
	mustGroupGrant(t, f.app, a, b)
	mustGroupGrant(t, f.app, b, c)
	if _, err := f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: c, GrantedGroupID: a}); !application.IsKind(err, application.KindCycle) {
		t.Fatalf("indirect cycle: %v", err)
	}
}

func TestConcurrentCycleAttemptsAreSerialized(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	left, right := f.group("g_left"), f.group("g_right")
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, edge := range [][2]string{{left, right}, {right, left}} {
		wg.Add(1)
		go func(a, b string) {
			defer wg.Done()
			<-start
			_, err := f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: a, GrantedGroupID: b})
			errs <- err
		}(edge[0], edge[1])
	}
	close(start)
	wg.Wait()
	close(errs)
	success, cycles := 0, 0
	for err := range errs {
		if err == nil {
			success++
		} else if application.IsKind(err, application.KindCycle) {
			cycles++
		} else {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if success != 1 || cycles != 1 {
		t.Fatalf("success=%d cycle=%d", success, cycles)
	}
}

func TestEffectiveAccessAlternativesAndLifecycle(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u := f.user("alice")
	r1, r2 := f.role("r_one"), f.role("r_two")
	g0, g1, g2 := f.group("g_direct"), f.group("g_shared"), f.group("g_leaf")
	for _, role := range []string{r1, r2} {
		if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: u, RoleID: role}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: role, GrantedGroupID: g1}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g0}); err != nil {
		t.Fatal(err)
	}
	mustGroupGrant(t, f.app, g1, g2)
	mustGroupGrant(t, f.app, g0, g2)

	roles, groups, err := f.app.ResolveUserAccess(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(roles); !equal(got, []string{"r_iam_user", "r_one", "r_two"}) {
		t.Fatalf("roles=%v", got)
	}
	if got := names(groups); !equal(got, []string{"g_direct", "g_iam_user", "g_leaf", "g_shared"}) {
		t.Fatalf("groups=%v", got)
	}
	for _, p := range groups {
		if p.Name == "g_leaf" && len(p.Path) != 3 {
			t.Fatalf("leaf path is not shortest: %v", p.Path)
		}
	}
	if _, err := f.app.RemoveRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: r1, GrantedGroupID: g1}); err != nil {
		t.Fatal(err)
	}
	if _, groups, _ = f.app.ResolveUserAccess(ctx, u); !contains(names(groups), "g_shared") {
		t.Fatal("alternative group path was lost")
	}
	if err := f.setStatus("user", u, "disabled"); err != nil {
		t.Fatal(err)
	}
	roles, groups, err = f.app.ResolveUserAccess(ctx, u)
	if err != nil || len(roles)+len(groups) != 0 {
		t.Fatalf("disabled user resolved access: %v %v err=%v", roles, groups, err)
	}
}

func TestDetailQueriesAndPages(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, g, r := f.user("alice"), f.group("g_one"), f.role("r_one")
	giver := f.group("g_giver")
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: u, RoleID: r}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: r, GrantedGroupID: g}); err != nil {
		t.Fatal(err)
	}
	mustGroupGrant(t, f.app, giver, g)
	detail, err := f.app.GetGroupDetail(ctx, g)
	if err != nil || len(detail.GivenBy) != 2 || len(detail.DirectUsers) != 1 {
		t.Fatalf("group detail: %+v err=%v", detail, err)
	}
	if _, err := f.app.GetRoleDetail(ctx, r); err != nil {
		t.Fatalf("role detail: %v", err)
	}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"alice": "correctly-long-test-password"}, nil); err != nil {
		t.Fatal(err)
	}
	session, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "alice", Password: "correctly-long-test-password"})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	for path, want := range map[string][]string{
		"/users/" + u:              {"2 roles and groups"},
		"/groups/" + g:             {"Members", "What it gives", "Given by", "Request"},
		"/groups/" + g + "/access": {"g_giver", "r_one"},
		"/roles/" + r:              {"Members"},
		"/roles/" + r + "/access":  {"g_one"},
		"/groups/" + groupID(t, f, "g_iam_user") + "/members": {"Everyone has it"},
		"/domains":                           {"Root"},
		"/users/" + u + "/access":            {"g_one", "r_one", "r_iam_user"},
		"/users/" + u + "/access?view=every": {"g_one", "g_iam_user"},
	} {
		response := uiCall(t, handler, http.MethodGet, path, nil, cookie)
		for _, text := range want {
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), text) {
				t.Fatalf("GET %s is missing %q: status=%d body=%s", path, text, response.Code, response.Body.String())
			}
		}
	}
}

func TestRetiredTargetsAreExcludedDefensively(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u := f.user("alice")
	r := f.role("r_one")
	g := f.group("g_one")
	if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: u, RoleID: r}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g}); err != nil {
		t.Fatal(err)
	}
	// Simulate links kept by a lifecycle path that bypassed the application.
	if _, err := f.pool.Exec(ctx, `UPDATE roles SET status='retired' WHERE id=$1`, r); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE groups SET status='retired' WHERE id=$1`, g); err != nil {
		t.Fatal(err)
	}
	rr, gg, err := f.app.ResolveUserAccess(ctx, u)
	if err != nil || !equal(names(rr), []string{"r_iam_user"}) || !equal(names(gg), []string{"g_iam_user"}) {
		t.Fatalf("retired targets resolved: %v %v err=%v", names(rr), names(gg), err)
	}
}

func TestGroupDisableRetireAndRestore(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, g := f.user("alice"), f.group("g_one")
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g}); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("group", g, "disabled"); err != nil {
		t.Fatal(err)
	}
	if _, resolved, _ := f.app.ResolveUserAccess(ctx, u); contains(names(resolved), "g_one") {
		t.Fatalf("disabled group resolved access: %v", names(resolved))
	}
	// Disabling keeps members; enabling brings the access back.
	if err := f.setStatus("group", g, "active"); err != nil {
		t.Fatal(err)
	}
	if _, resolved, _ := f.app.ResolveUserAccess(ctx, u); !contains(names(resolved), "g_one") {
		t.Fatalf("enabled group lost its member: %v", names(resolved))
	}
	sourceGroup, targetGroup := f.group("g_source"), f.group("g_target")
	grantingRole := f.role("r_group_source")
	mustGroupGrant(t, f.app, sourceGroup, g)
	mustGroupGrant(t, f.app, g, targetGroup)
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: grantingRole, GrantedGroupID: g}); err != nil {
		t.Fatal(err)
	}
	before, err := f.app.GetGroup(ctx, g)
	if err != nil {
		t.Fatal(err)
	}
	eventsBeforeRetirement := len(f.recorder.Snapshot())
	if err := f.setStatus("group", g, "retired"); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if got := len(f.recorder.Snapshot()); got != eventsBeforeRetirement+5 {
		t.Fatalf("group retirement recorded %d events, want 5", got-eventsBeforeRetirement)
	}
	var links int
	if err := f.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM user_group_memberships WHERE group_id=$1 AND ended_at IS NULL)+
		(SELECT count(*) FROM group_grants WHERE (source_group_id=$1 OR granted_group_id=$1) AND ended_at IS NULL)+
		(SELECT count(*) FROM role_group_grants WHERE granted_group_id=$1 AND ended_at IS NULL)`, g).Scan(&links); err != nil || links != 0 {
		t.Fatalf("retirement left %d links (err=%v)", links, err)
	}
	name := "changed"
	if _, err := f.app.PatchGroup(ctx, application.GroupPatch{ID: g, DisplayName: &name, ExpectedRevision: revisionOf(t, f, "groups", g)}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("edit retired group: %v", err)
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_one", DisplayName: "replacement"}); !application.IsKind(err, application.KindDuplicate) {
		t.Fatalf("reuse retired name: %v", err)
	}
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g}); !application.IsKind(err, application.KindConflict) && !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("add a member to a retired group: %v", err)
	}
	noOp, err := f.app.RemoveUserFromGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g})
	if err != nil || noOp.Status != application.AlreadyAbsent {
		t.Fatalf("retrying an already-absent membership after retirement: %+v %v", noOp, err)
	}
	// Restoring brings it back empty, with the same name and number.
	if err := f.setStatus("group", g, "active"); err != nil {
		t.Fatalf("restore: %v", err)
	}
	restored, err := f.app.GetGroupDetail(ctx, g)
	if err != nil || restored.Group.Status != "active" || restored.Group.Name != "g_one" || restored.Group.GIDNumber != before.GIDNumber ||
		len(restored.DirectUsers) != 0 || len(restored.GrantedGroups) != 0 || len(restored.GivenBy) != 0 {
		t.Fatalf("restored group: %+v err=%v", restored, err)
	}
	if _, err := f.app.ListEntityHistoryPage(ctx, "group", g, application.Page{Limit: 5}); err != nil {
		t.Fatal(err)
	}
	var restoredEvents int
	for _, event := range f.recorder.Snapshot() {
		if resource, ok := event.(change.ResourceEvent); ok && resource.Action == change.Restored {
			restoredEvents++
		}
	}
	if restoredEvents != 1 {
		t.Fatalf("restored events = %d", restoredEvents)
	}
}

func TestRoleDisableAndRetirement(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, r, g := f.user("alice"), f.role("r_reader"), f.group("g_reader")
	if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: u, RoleID: r}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: r, GrantedGroupID: g}); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("role", r, "disabled"); err != nil {
		t.Fatal(err)
	}
	if roles, groups, _ := f.app.ResolveUserAccess(ctx, u); contains(names(roles), "r_reader") || contains(names(groups), "g_reader") {
		t.Fatalf("disabled role still resolved: roles=%v groups=%v", names(roles), names(groups))
	}
	if err := f.setStatus("role", r, "active"); err != nil {
		t.Fatal(err)
	}
	if _, groups, _ := f.app.ResolveUserAccess(ctx, u); !contains(names(groups), "g_reader") {
		t.Fatalf("enabled role did not restore access: %v", names(groups))
	}
	eventsBeforeRetirement := len(f.recorder.Snapshot())
	if err := f.setStatus("role", r, "retired"); err != nil {
		t.Fatal(err)
	}
	if got := len(f.recorder.Snapshot()); got != eventsBeforeRetirement+3 {
		t.Fatalf("role retirement recorded %d events, want 3", got-eventsBeforeRetirement)
	}
	if _, groups, _ := f.app.ResolveUserAccess(ctx, u); contains(names(groups), "g_reader") {
		t.Fatalf("retired role still gives its group: %v", names(groups))
	}
}

func TestGroupRetirementSerializesWithMembershipAdd(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, g := f.user("alice"), f.group("g_one")
	start := make(chan struct{})
	errs := make(chan error, 2)
	retired := "retired"
	go func() {
		<-start
		_, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: g})
		errs <- err
	}()
	go func() {
		<-start
		_, err := f.app.PatchGroup(ctx, application.GroupPatch{ID: g, Status: &retired, ExpectedRevision: 1})
		errs <- err
	}()
	close(start)
	first, second := <-errs, <-errs
	if first != nil && second != nil {
		t.Fatalf("both concurrent commands failed: %v; %v", first, second)
	}
	var status string
	var memberships int
	if err := f.pool.QueryRow(ctx, `SELECT status FROM groups WHERE id=$1`, g).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM user_group_memberships WHERE group_id=$1 AND ended_at IS NULL`, g).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if status == "retired" && memberships != 0 {
		t.Fatalf("retired group has %d active memberships", memberships)
	}
}

func TestResolverTerminatesOnCorruptCycle(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, a, b := f.user("alice"), f.group("g_a"), f.group("g_b")
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: u, GroupID: a}); err != nil {
		t.Fatal(err)
	}
	mustGroupGrant(t, f.app, a, b)
	// Simulate a graph invariant bypass outside application commands.
	if _, err := f.pool.Exec(ctx, `INSERT INTO group_grants(source_group_id,granted_group_id) VALUES($1,$2)`, b, a); err != nil {
		t.Fatal(err)
	}
	_, resolved, err := f.app.ResolveUserAccess(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(resolved); !equal(got, []string{"g_a", "g_b", "g_iam_user"}) {
		t.Fatalf("resolved corrupt cycle as %v", got)
	}
	if _, err := f.app.LDAPDesiredState(ctx); err != nil {
		t.Fatalf("LDAP projection of a corrupt cycle: %v", err)
	}
}

func TestAccessQueryExecutionPlan(t *testing.T) {
	f := setup(t)
	u := f.user("alice")
	var plan []byte
	query := `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ` + grantpostgres.ResolveUserAccessQuery()
	if err := f.pool.QueryRow(context.Background(), query, u, "", "", 2147483647).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plan, []byte(`"Recursive Union"`)) {
		t.Fatalf("expected recursive execution plan, got %s", plan)
	}
}

func TestRESTAPIJSONCommands(t *testing.T) {
	f := setup(t)
	handler := authenticatedAPI(t, f)

	userBody := map[string]any{"type": "user", "username": "alice", "display_name": "Alice", "email": "alice@example.test"}
	createdUser := apiCall(t, handler, http.MethodPost, "/api/v1/users", userBody, map[string]string{"Idempotency-Key": "create-alice"})
	if createdUser.Code != http.StatusCreated {
		t.Fatalf("create user: status=%d body=%s", createdUser.Code, createdUser.Body.String())
	}
	var userResponse struct {
		UID string `json:"uid"`
	}
	if err := json.Unmarshal(createdUser.Body.Bytes(), &userResponse); err != nil || userResponse.UID == "" {
		t.Fatalf("decode user: uid=%q err=%v", userResponse.UID, err)
	}
	replayed := apiCall(t, handler, http.MethodPost, "/api/v1/users", userBody, map[string]string{"Idempotency-Key": "create-alice"})
	if replayed.Code != http.StatusCreated || !bytes.Contains(replayed.Body.Bytes(), []byte(userResponse.UID)) {
		t.Fatalf("replay: status=%d body=%s", replayed.Code, replayed.Body.String())
	}
	reusedKey := apiCall(t, handler, http.MethodPost, "/api/v1/users", map[string]any{"type": "user", "username": "bob", "display_name": "Bob"}, map[string]string{"Idempotency-Key": "create-alice"})
	if reusedKey.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reused key: status=%d body=%s", reusedKey.Code, reusedKey.Body.String())
	}
	duplicate := apiCall(t, handler, http.MethodPost, "/api/v1/users", userBody, map[string]string{"Idempotency-Key": "create-alice-again"})
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate: status=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
	unknown := apiCall(t, handler, http.MethodPost, "/api/v1/users", map[string]any{"type": "user", "username": "bob", "display_name": "Bob", "unexpected": true}, map[string]string{"Idempotency-Key": "create-bob"})
	if unknown.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field: status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	patch := map[string]string{"Content-Type": "application/merge-patch+json"}
	updatedUser := apiCall(t, handler, http.MethodPatch, "/api/v1/users/alice", map[string]any{"display_name": "Alice Updated"}, mergeHeaders(patch, map[string]string{"If-Match": `"user-1"`}))
	if updatedUser.Code != http.StatusOK || updatedUser.Header().Get("ETag") != `"user-2"` {
		t.Fatalf("update user: status=%d body=%s", updatedUser.Code, updatedUser.Body.String())
	}
	clearedEmail := apiCall(t, handler, http.MethodPatch, "/api/v1/users/alice", map[string]any{"email": nil}, mergeHeaders(patch, map[string]string{"If-Match": `"user-2"`}))
	if clearedEmail.Code != http.StatusUnprocessableEntity || !bytes.Contains(clearedEmail.Body.Bytes(), []byte("needs an email address")) {
		t.Fatalf("clear required email: status=%d body=%s", clearedEmail.Code, clearedEmail.Body.String())
	}
	staleUser := apiCall(t, handler, http.MethodPatch, "/api/v1/users/alice", map[string]any{"display_name": "Stale"}, mergeHeaders(patch, map[string]string{"If-Match": `"user-1"`}))
	if staleUser.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale patch: status=%d body=%s", staleUser.Code, staleUser.Body.String())
	}

	createdGroup := apiCall(t, handler, http.MethodPost, "/api/v1/groups", map[string]any{"type": "group", "name": "g_read", "display_name": "Readers"}, map[string]string{"Idempotency-Key": "create-g-read"})
	if createdGroup.Code != http.StatusCreated || !bytes.Contains(createdGroup.Body.Bytes(), []byte(`"requestable":true`)) ||
		!bytes.Contains(createdGroup.Body.Bytes(), []byte(`"approvals_required":1`)) || !bytes.Contains(createdGroup.Body.Bytes(), []byte(`"direct_add":true`)) {
		t.Fatalf("create group: status=%d body=%s", createdGroup.Code, createdGroup.Body.String())
	}
	settings := apiCall(t, handler, http.MethodPatch, "/api/v1/groups/g_read", map[string]any{"approvals_required": 2, "direct_add": false}, mergeHeaders(patch, map[string]string{"If-Match": `"group-1"`}))
	if settings.Code != http.StatusOK || !bytes.Contains(settings.Body.Bytes(), []byte(`"approvals_required":2`)) || !bytes.Contains(settings.Body.Bytes(), []byte(`"direct_add":false`)) {
		t.Fatalf("request settings: status=%d body=%s", settings.Code, settings.Body.String())
	}
	governed := apiCall(t, handler, http.MethodPut, "/api/v1/groups/g_read/memberships/alice", nil, nil)
	if governed.Code != http.StatusConflict || !bytes.Contains(governed.Body.Bytes(), []byte("request-required")) {
		t.Fatalf("direct add to a requests-only group: status=%d body=%s", governed.Code, governed.Body.String())
	}
	invalid := apiCall(t, handler, http.MethodPatch, "/api/v1/groups/g_read", map[string]any{"approvals_required": 9}, mergeHeaders(patch, map[string]string{"If-Match": `"group-2"`}))
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("approvals out of range: status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	directAgain := apiCall(t, handler, http.MethodPatch, "/api/v1/groups/g_read", map[string]any{"direct_add": true}, mergeHeaders(patch, map[string]string{"If-Match": `"group-2"`}))
	if directAgain.Code != http.StatusOK {
		t.Fatalf("direct adds again: status=%d body=%s", directAgain.Code, directAgain.Body.String())
	}
	added := apiCall(t, handler, http.MethodPut, "/api/v1/groups/g_read/memberships/alice", nil, nil)
	if added.Code != http.StatusCreated {
		t.Fatalf("add membership: status=%d body=%s", added.Code, added.Body.String())
	}
	retried := apiCall(t, handler, http.MethodPut, "/api/v1/groups/g_read/memberships/alice", nil, nil)
	if retried.Code != http.StatusNoContent {
		t.Fatalf("retry membership: status=%d body=%s", retried.Code, retried.Body.String())
	}
	access := apiCall(t, handler, http.MethodGet, "/api/v1/users/alice/effective-groups", nil, nil)
	if access.Code != http.StatusOK || !bytes.Contains(access.Body.Bytes(), []byte(`"g_read"`)) || !bytes.Contains(access.Body.Bytes(), []byte(`"g_iam_user"`)) {
		t.Fatalf("access: status=%d body=%s", access.Code, access.Body.String())
	}
	impact := apiCall(t, handler, http.MethodGet, "/api/v1/impact?group=g_read", nil, nil)
	if impact.Code != http.StatusOK || !bytes.Contains(impact.Body.Bytes(), []byte(`{"username":"alice","type":"group","name":"g_read"}`)) {
		t.Fatalf("impact: status=%d body=%s", impact.Code, impact.Body.String())
	}
	badImpact := apiCall(t, handler, http.MethodGet, "/api/v1/impact?group=g_read&role=r_x", nil, nil)
	if badImpact.Code != http.StatusBadRequest {
		t.Fatalf("impact with two parameters: status=%d body=%s", badImpact.Code, badImpact.Body.String())
	}
	removed := apiCall(t, handler, http.MethodDelete, "/api/v1/groups/g_read/memberships/alice", nil, nil)
	if removed.Code != http.StatusNoContent {
		t.Fatalf("remove membership: status=%d body=%s", removed.Code, removed.Body.String())
	}
	missingEndpoint := apiCall(t, handler, http.MethodDelete, "/api/v1/groups/g_read/memberships/missing", nil, nil)
	if missingEndpoint.Code != http.StatusNotFound {
		t.Fatalf("missing endpoint: status=%d body=%s", missingEndpoint.Code, missingEndpoint.Body.String())
	}
	listed := apiCall(t, handler, http.MethodGet, "/api/v1/groups?page_size=1", nil, nil)
	if listed.Code != http.StatusOK || !bytes.Contains(listed.Body.Bytes(), []byte(`"next_page_token":"`)) {
		t.Fatalf("list: status=%d body=%s", listed.Code, listed.Body.String())
	}
	removedRoute := apiCall(t, handler, http.MethodGet, "/api/v1/policies", nil, nil)
	if removedRoute.Code != http.StatusNotFound {
		t.Fatalf("the policies route still answers: %d", removedRoute.Code)
	}
}

func TestRESTDomainsOwnersAndDelegations(t *testing.T) {
	f := setup(t)
	handler := authenticatedAPI(t, f)
	f.user("alice")
	f.user("bob")
	patch := map[string]string{"Content-Type": "application/merge-patch+json"}

	created := apiCall(t, handler, http.MethodPost, "/api/v1/domains", map[string]any{
		"type": "domain", "name": "infra", "display_name": "Infrastructure", "owners": []string{"alice"},
	}, map[string]string{"Idempotency-Key": "create-infra"})
	if created.Code != http.StatusCreated || created.Header().Get("Location") != "/api/v1/domains/infra" {
		t.Fatalf("create domain: status=%d body=%s", created.Code, created.Body.String())
	}
	// A delegation's role comes from its domain.
	if _, err := f.app.CreateRole(context.Background(), application.CreateRole{Name: "r_onboarding", Domain: "infra", DisplayName: "Onboarding"}); err != nil {
		t.Fatal(err)
	}
	sub := apiCall(t, handler, http.MethodPost, "/api/v1/domains", map[string]any{
		"type": "domain", "parent": "infra", "name": "registry", "display_name": "Registry",
	}, map[string]string{"Idempotency-Key": "create-registry"})
	if sub.Code != http.StatusCreated {
		t.Fatalf("create subdomain: status=%d body=%s", sub.Code, sub.Body.String())
	}
	owner := apiCall(t, handler, http.MethodPut, "/api/v1/users/bob/owned-domains/infra/registry", nil, nil)
	if owner.Code != http.StatusCreated {
		t.Fatalf("add owner: status=%d body=%s", owner.Code, owner.Body.String())
	}
	owned := apiCall(t, handler, http.MethodGet, "/api/v1/users/bob/owned-domains", nil, nil)
	if owned.Code != http.StatusOK || !bytes.Contains(owned.Body.Bytes(), []byte(`"domains":["infra/registry"]`)) {
		t.Fatalf("owned domains: status=%d body=%s", owned.Code, owned.Body.String())
	}
	// Users belong to no domain, so managing them is given only at the root.
	users := apiCall(t, handler, http.MethodPost, "/api/v1/delegations", map[string]any{
		"type": "delegation", "domain": "infra", "role": "r_onboarding", "actions": []string{"manage_users"},
	}, map[string]string{"Idempotency-Key": "delegate-users-in-infra"})
	if users.Code != http.StatusUnprocessableEntity {
		t.Fatalf("manage users below the root: status=%d body=%s", users.Code, users.Body.String())
	}
	delegation := apiCall(t, handler, http.MethodPost, "/api/v1/delegations", map[string]any{
		"type": "delegation", "domain": "infra", "role": "r_onboarding", "actions": []string{"manage_members"}, "description": "Onboarding",
	}, map[string]string{"Idempotency-Key": "delegate-onboarding"})
	var delegationBody struct {
		UID string `json:"uid"`
	}
	if delegation.Code != http.StatusCreated || json.Unmarshal(delegation.Body.Bytes(), &delegationBody) != nil {
		t.Fatalf("create delegation: status=%d body=%s", delegation.Code, delegation.Body.String())
	}
	detail := apiCall(t, handler, http.MethodGet, "/api/v1/domains/infra", nil, nil)
	if detail.Code != http.StatusOK || !bytes.Contains(detail.Body.Bytes(), []byte(`"username":"alice"`)) ||
		!bytes.Contains(detail.Body.Bytes(), []byte(`"role":"r_onboarding"`)) || !bytes.Contains(detail.Body.Bytes(), []byte(`"path":"infra/registry"`)) {
		t.Fatalf("domain detail: status=%d body=%s", detail.Code, detail.Body.String())
	}
	ended := apiCall(t, handler, http.MethodDelete, "/api/v1/delegations/"+delegationBody.UID, nil, nil)
	if ended.Code != http.StatusNoContent {
		t.Fatalf("end delegation: status=%d body=%s", ended.Code, ended.Body.String())
	}
	read := apiCall(t, handler, http.MethodGet, "/api/v1/delegations/"+delegationBody.UID, nil, nil)
	if read.Code != http.StatusOK || !bytes.Contains(read.Body.Bytes(), []byte(`"ended_at"`)) {
		t.Fatalf("ended delegation: status=%d body=%s", read.Code, read.Body.String())
	}
	history := apiCall(t, handler, http.MethodGet, "/api/v1/delegations/"+delegationBody.UID+"/history", nil, nil)
	if history.Code != http.StatusOK {
		t.Fatalf("delegation history: status=%d body=%s", history.Code, history.Body.String())
	}

	// A domain with something inside is retired only together with it.
	if _, err := f.app.CreateGroup(context.Background(), application.CreateGroup{Name: "g_registry_pull", Domain: "infra/registry", DisplayName: "Pull"}); err != nil {
		t.Fatal(err)
	}
	refused := apiCall(t, handler, http.MethodPatch, "/api/v1/domains/infra/registry", map[string]any{"status": "retired"}, mergeHeaders(patch, map[string]string{"If-Match": `"domain-1"`}))
	if refused.Code != http.StatusConflict {
		t.Fatalf("retire a non-empty domain: status=%d body=%s", refused.Code, refused.Body.String())
	}
	retired := apiCall(t, handler, http.MethodPatch, "/api/v1/domains/infra/registry", map[string]any{"status": "retired", "retire_contents": true}, mergeHeaders(patch, map[string]string{"If-Match": `"domain-1"`}))
	if retired.Code != http.StatusOK || !bytes.Contains(retired.Body.Bytes(), []byte(`"status":"retired"`)) {
		t.Fatalf("retire with contents: status=%d body=%s", retired.Code, retired.Body.String())
	}
	group := apiCall(t, handler, http.MethodGet, "/api/v1/groups/g_registry_pull", nil, nil)
	if !bytes.Contains(group.Body.Bytes(), []byte(`"status":"retired"`)) {
		t.Fatalf("the group inside was not retired: %s", group.Body.String())
	}
	owned = apiCall(t, handler, http.MethodGet, "/api/v1/users/bob/owned-domains", nil, nil)
	if !bytes.Contains(owned.Body.Bytes(), []byte(`"domains":[]`)) {
		t.Fatalf("retiring the domain did not end its owners: %s", owned.Body.String())
	}
}

func TestRequestWorkflowThroughTheAPI(t *testing.T) {
	f := setup(t)
	adminToken := bootstrapToken(t, f.app)
	handler := httpapi.New(f.app)
	unauthenticated := apiCall(t, handler, http.MethodGet, "/api/v1/users", nil, nil)
	if unauthenticated.Code != http.StatusUnauthorized || unauthenticated.Header().Get("WWW-Authenticate") != `Bearer realm="grant"` {
		t.Fatalf("unauthenticated request: status=%d body=%s", unauthenticated.Code, unauthenticated.Body.String())
	}
	admin := map[string]string{"Authorization": "Bearer " + adminToken}
	token := func(username string) map[string]string {
		t.Helper()
		id := f.user(username)
		issued, err := f.app.IssueAPIToken(as(id), username, "workflow", 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{"Authorization": "Bearer " + issued.Token}
	}
	alice, bob, intruder := token("alice"), token("bob"), token("intruder")
	globalAdmin := f.role("r_global_admin")
	f.requestsOnly("role", globalAdmin, 1)

	forbidden := apiCall(t, handler, http.MethodPost, "/api/v1/roles", map[string]any{"type": "role", "name": "r_forbidden", "display_name": "Forbidden"},
		mergeHeaders(alice, map[string]string{"Idempotency-Key": "must-not-create"}))
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("ordinary user catalog write: status=%d body=%s", forbidden.Code, forbidden.Body.String())
	}
	bypass := apiCall(t, handler, http.MethodPut, "/api/v1/roles/r_global_admin/assignments/alice", nil, admin)
	if bypass.Code != http.StatusConflict || !bytes.Contains(bypass.Body.Bytes(), []byte("request-required")) {
		t.Fatalf("direct add to a requests-only role: status=%d body=%s", bypass.Code, bypass.Body.String())
	}
	// Anyone may request for anyone: bob asks on behalf of alice.
	created := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests", map[string]any{
		"type": "access_request", "subject": "alice", "target": map[string]any{"type": "role", "name": "r_global_admin"},
		"reason": "alice runs the platform now",
	}, mergeHeaders(bob, map[string]string{"Idempotency-Key": "global-for-alice"}))
	var request struct {
		UID string `json:"uid"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &request) != nil ||
		!bytes.Contains(created.Body.Bytes(), []byte(`"requester":"bob"`)) || !bytes.Contains(created.Body.Bytes(), []byte(`"subject":"alice"`)) {
		t.Fatalf("create request: status=%d body=%s", created.Code, created.Body.String())
	}
	concealed := apiCall(t, handler, http.MethodGet, "/api/v1/access-requests/"+request.UID, nil, intruder)
	if concealed.Code != http.StatusNotFound {
		t.Fatalf("unrelated request visibility: status=%d body=%s", concealed.Code, concealed.Body.String())
	}
	visibleToSubject := apiCall(t, handler, http.MethodGet, "/api/v1/access-requests/"+request.UID, nil, alice)
	if visibleToSubject.Code != http.StatusOK {
		t.Fatalf("subject visibility: status=%d body=%s", visibleToSubject.Code, visibleToSubject.Body.String())
	}
	inbox := apiCall(t, handler, http.MethodGet, "/api/v1/access-requests?view=approvals", nil, admin)
	if inbox.Code != http.StatusOK || !bytes.Contains(inbox.Body.Bytes(), []byte(request.UID)) {
		t.Fatalf("approval inbox: status=%d body=%s", inbox.Code, inbox.Body.String())
	}
	decision := map[string]any{"type": "approval_decision", "decision": "approve", "reason": "Verified."}
	for name, headers := range map[string]map[string]string{"subject": alice, "requester": bob, "outsider": intruder} {
		if response := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests/"+request.UID+"/decisions", decision, headers); response.Code != http.StatusForbidden {
			t.Fatalf("%s decision: status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
	approved := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests/"+request.UID+"/decisions", decision, admin)
	if approved.Code != http.StatusOK || !bytes.Contains(approved.Body.Bytes(), []byte(`"status":"approved"`)) {
		t.Fatalf("approval: status=%d body=%s", approved.Code, approved.Body.String())
	}
	effective := apiCall(t, handler, http.MethodGet, "/api/v1/users/alice/effective-roles", nil, alice)
	if !bytes.Contains(effective.Body.Bytes(), []byte(`"name":"r_global_admin"`)) {
		t.Fatalf("approved effective role: %s", effective.Body.String())
	}

	// The requester withdraws; others cannot.
	f.role("r_other")
	second := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests", map[string]any{
		"type": "access_request", "target": map[string]any{"type": "role", "name": "r_other"},
	}, mergeHeaders(alice, map[string]string{"Idempotency-Key": "other-for-alice"}))
	if second.Code != http.StatusCreated || json.Unmarshal(second.Body.Bytes(), &request) != nil {
		t.Fatalf("self request: status=%d body=%s", second.Code, second.Body.String())
	}
	if response := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests/"+request.UID+"/cancellation", nil, intruder); response.Code != http.StatusForbidden {
		t.Fatalf("outsider cancellation: status=%d body=%s", response.Code, response.Body.String())
	}
	withdrawn := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests/"+request.UID+"/cancellation", nil, alice)
	if withdrawn.Code != http.StatusOK || !bytes.Contains(withdrawn.Body.Bytes(), []byte(`"status":"cancelled"`)) {
		t.Fatalf("withdraw: status=%d body=%s", withdrawn.Code, withdrawn.Body.String())
	}
}

func TestApprovalsRequiredAndRejection(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	alice, bob, carol := f.user("alice"), f.user("bob"), f.user("carol")
	// bob and carol own the root domain too, so three people may approve.
	for _, owner := range []string{"bob", "carol"} {
		if _, err := f.app.AddDomainOwner(ctx, "", owner); err != nil {
			t.Fatal(err)
		}
	}
	vault := f.group("g_vault")
	f.requestsOnly("group", vault, 2)
	request := requestAccess(t, f.app, alice, "alice", "group", "g_vault")
	if request.ApprovalsRequired != 2 {
		t.Fatalf("approvals required = %d", request.ApprovalsRequired)
	}
	decide := func(requestID, approverID, decision string) (application.AccessRequest, error) {
		reason := ""
		if decision == "reject" {
			reason = "Not needed."
		}
		value, _, err := f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: requestID, ApproverUserID: approverID, Decision: decision, Reason: reason})
		return value, err
	}
	if value, err := decide(request.ID, adminID, "approve"); err != nil || value.Status != "pending" || value.Approvals != 1 {
		t.Fatalf("first approval: %+v err=%v", value, err)
	}
	if _, err := decide(request.ID, adminID, "approve"); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("the same approver twice: %v", err)
	}
	// Changing the setting later does not change a pending request.
	f.requestsOnly("group", vault, 1)
	if value, err := decide(request.ID, bob, "approve"); err != nil || value.Status != "approved" {
		t.Fatalf("second approval: %+v err=%v", value, err)
	}
	if _, groups, _ := f.app.ResolveUserAccess(ctx, alice); !contains(names(groups), "g_vault") {
		t.Fatalf("approved request gave nothing: %v", names(groups))
	}
	f.requestsOnly("group", vault, 2)
	rejected := requestAccess(t, f.app, carol, "bob", "group", "g_vault")
	if _, err := decide(rejected.ID, adminID, "approve"); err != nil {
		t.Fatal(err)
	}
	if value, err := decide(rejected.ID, alice, "approve"); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("a non-owner decision: %+v err=%v", value, err)
	}
	// One rejection ends it.
	if value, err := f.app.CancelAccessRequest(as(alice), rejected.ID); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("a stranger cancelled: %+v err=%v", value, err)
	}
	jo := f.user("jo")
	if _, err := f.app.AddDomainOwner(ctx, "", "jo"); err != nil {
		t.Fatal(err)
	}
	if value, err := decide(rejected.ID, jo, "reject"); err != nil || value.Status != "rejected" {
		t.Fatalf("rejection: %+v err=%v", value, err)
	}
}

func TestRequestsOnlyTargetsRefuseDirectChanges(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	alice := f.user("alice")
	vault, giver := f.group("g_vault"), f.group("g_giver")
	role := f.role("r_giver")
	mustGroupGrant(t, f.app, giver, vault)
	no := false
	// A group that something gives can't switch to requests only...
	if _, err := f.app.PatchGroup(ctx, application.GroupPatch{ID: vault, DirectAdd: &no, ExpectedRevision: 1}); !application.IsKind(err, application.KindGoverned) && !application.IsKind(err, application.KindConflict) {
		t.Fatalf("requests only while given: %v", err)
	}
	if _, err := f.app.RemoveGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: giver, GrantedGroupID: vault}); err != nil {
		t.Fatal(err)
	}
	f.requestsOnly("group", vault, 1)
	// ...and once it is, nothing may give it and nobody may add directly.
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: alice, GroupID: vault}); !application.IsKind(err, application.KindGoverned) {
		t.Fatalf("direct membership: %v", err)
	}
	if _, err := f.app.AddGroupGrant(ctx, application.GroupGrantCommand{SourceGroupID: giver, GrantedGroupID: vault}); !application.IsKind(err, application.KindGoverned) {
		t.Fatalf("group grant into it: %v", err)
	}
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: role, GrantedGroupID: vault}); !application.IsKind(err, application.KindGoverned) {
		t.Fatalf("role grant into it: %v", err)
	}
	notRequestable := false
	if _, err := f.app.PatchGroup(ctx, application.GroupPatch{ID: giver, Requestable: &notRequestable, ExpectedRevision: revisionOf(t, f, "groups", giver)}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.app.CreateAccessRequest(ctx, application.CreateAccessRequest{RequesterUserID: alice, TargetType: "group", TargetName: "g_giver",
		IdempotencyKey: "nope", RequestHash: "nope"}); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("requesting a group that takes no requests: %v", err)
	}
}

func TestMovingBetweenDomains(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.user("owner_a")
	ownerA := userID(t, f, "owner_a")
	f.user("owner_b")
	for _, domain := range []application.CreateDomain{
		{Name: "a", DisplayName: "A", Owners: []string{"owner_a"}},
		{Name: "b", DisplayName: "B", Owners: []string{"owner_b"}},
		{Name: "c", DisplayName: "C", Owners: []string{"owner_a"}},
	} {
		if _, err := f.app.CreateDomain(ctx, domain); err != nil {
			t.Fatal(err)
		}
	}
	group, err := f.app.CreateGroup(as(ownerA), application.CreateGroup{Name: "g_moving", Domain: "a", DisplayName: "Moving"})
	if err != nil {
		t.Fatal(err)
	}
	to := "b"
	if _, err := f.app.PatchGroup(as(ownerA), application.GroupPatch{ID: group.ID, Domain: &to, ExpectedRevision: group.Revision}); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("moving into a domain one doesn't own: %v", err)
	}
	to = "c"
	moved, err := f.app.PatchGroup(as(ownerA), application.GroupPatch{ID: group.ID, Domain: &to, ExpectedRevision: group.Revision})
	if err != nil || moved.Domain != "c" || moved.GIDNumber != group.GIDNumber || moved.Name != group.Name {
		t.Fatalf("move: %+v err=%v", moved, err)
	}
	// A service account moves only when the caller owns both its old and new
	// domains. A person has no domain to move.
	user, err := f.app.CreateUser(ctx, application.CreateUser{Username: "worker", Domain: "a", DisplayName: "Worker", Kind: "service"})
	if err != nil {
		t.Fatal(err)
	}
	if moved, err := f.app.PatchUser(as(ownerA), application.UserPatch{ID: user.ID, Domain: &to, ExpectedRevision: user.Revision}); err != nil || moved.Domain != "c" {
		t.Fatalf("an owner of both domains moves a service account: %+v %v", moved, err)
	}
	to = "b"
	if _, err := f.app.PatchUser(as(ownerA), application.UserPatch{ID: user.ID, Domain: &to, ExpectedRevision: user.Revision + 1}); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("an owner cannot move a service account into another owner's domain: %v", err)
	}
	person, err := f.app.CreateUser(ctx, application.CreateUser{Username: "drifter", DisplayName: "Drifter", Email: "drifter@example.test"})
	if err != nil || person.Domain != "" {
		t.Fatalf("create person: %+v %v", person, err)
	}
	if _, err := f.app.PatchUser(ctx, application.UserPatch{ID: person.ID, Domain: &to, ExpectedRevision: person.Revision}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("move a person: %v", err)
	}
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "placed", DisplayName: "Placed", Domain: "a"}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("create a person in a domain: %v", err)
	}
}

func TestDomainRetirementAndRestore(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	alice := f.user("alice")
	for _, domain := range []application.CreateDomain{
		{Name: "kubernetes", DisplayName: "Kubernetes", Owners: []string{"alice"}},
		{Parent: "kubernetes", Name: "prod", DisplayName: "Production"},
	} {
		if _, err := f.app.CreateDomain(ctx, domain); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_k8s_reader", Domain: "kubernetes/prod", DisplayName: "Readers"})
	if err != nil {
		t.Fatal(err)
	}
	operator, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_k8s_operator", Domain: "kubernetes", DisplayName: "Operator"})
	if err != nil {
		t.Fatal(err)
	}
	bot, err := f.app.CreateUser(ctx, application.CreateUser{Username: "k8s_bot", Domain: "kubernetes", DisplayName: "Bot", Kind: "service"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: alice, GroupID: reader.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.CreateDelegation(ctx, application.CreateDelegation{Domain: "kubernetes", Role: "r_k8s_operator", Actions: []string{application.ActionManageMembers}}); err != nil {
		t.Fatal(err)
	}
	contents, err := f.app.GetDomainContents(ctx, "kubernetes")
	if err != nil || contents.Empty() || len(contents.Subdomains) != 1 || len(contents.Roles) != 1 || len(contents.Users) != 1 {
		t.Fatalf("contents: %+v err=%v", contents, err)
	}
	impact, err := f.app.PreviewImpact(ctx, "domain", "kubernetes")
	if err != nil || impact.Users != 2 || !slices.Contains(impact.Losses, application.Loss{Username: "alice", Type: "group", Name: "g_k8s_reader"}) {
		t.Fatalf("impact: %+v err=%v", impact, err)
	}
	domain, err := f.app.FindDomainByPath(ctx, "kubernetes")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.SetDomainStatus(ctx, application.DomainStatus{Path: "kubernetes", Status: "retired", ExpectedRevision: domain.Revision}); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("retiring a non-empty domain: %v", err)
	}
	if _, err := f.app.SetDomainStatus(ctx, application.DomainStatus{Path: "kubernetes", Status: "retired", RetireContents: true, ExpectedRevision: domain.Revision}); err != nil {
		t.Fatal(err)
	}
	for kind, id := range map[string]string{"groups": reader.ID, "roles": operator.ID, "users": bot.ID} {
		var status string
		if err := f.pool.QueryRow(ctx, `SELECT status FROM `+kind+` WHERE id=$1`, id).Scan(&status); err != nil || status != "retired" {
			t.Fatalf("%s %s status = %q err=%v", kind, id, status, err)
		}
	}
	var sub string
	if err := f.pool.QueryRow(ctx, `SELECT status FROM domains WHERE path='kubernetes/prod'`).Scan(&sub); err != nil || sub != "retired" {
		t.Fatalf("subdomain status = %q err=%v", sub, err)
	}
	var owners, delegations int
	if err := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM domain_owners WHERE ended_at IS NULL AND domain_id=$1),
		(SELECT count(*) FROM delegations WHERE ended_at IS NULL AND domain_id=$1)`, domain.ID).Scan(&owners, &delegations); err != nil || owners != 0 || delegations != 0 {
		t.Fatalf("owners=%d delegations=%d err=%v", owners, delegations, err)
	}
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_late", Domain: "kubernetes", DisplayName: "Late"}); err == nil {
		t.Fatal("created a group in a retired domain")
	}
	// The structure stays readable.
	if detail, err := f.app.GetDomainDetail(ctx, "kubernetes"); err != nil || len(detail.Roles) != 1 || len(detail.Subdomains) != 1 {
		t.Fatalf("retired domain detail: %+v err=%v", detail, err)
	}
	// Restoring brings it back empty: what was inside stays retired.
	domain, _ = f.app.FindDomainByPath(ctx, "kubernetes")
	restored, err := f.app.SetDomainStatus(ctx, application.DomainStatus{Path: "kubernetes", Status: "active", ExpectedRevision: domain.Revision})
	if err != nil || restored.Status != "active" {
		t.Fatalf("restore: %+v err=%v", restored, err)
	}
	if role, _ := f.app.GetRole(ctx, operator.ID); role.Status != "retired" {
		t.Fatalf("restoring the domain restored its role: %+v", role)
	}
	if _, err := f.app.SetDomainStatus(ctx, application.DomainStatus{Path: "kubernetes/prod", Status: "retired", ExpectedRevision: 1}); err == nil {
		t.Fatal("retired an already retired domain")
	}
}

func TestImpactPreview(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	alice, bob := f.user("alice"), f.user("bob")
	team, docs := f.group("g_team"), f.group("g_docs")
	editor := f.role("r_editor")
	mustGroupGrant(t, f.app, team, docs)
	if _, err := f.app.AddUserToGroup(ctx, application.UserGroupCommand{UserID: alice, GroupID: team}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: bob, RoleID: editor}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AddRoleGroupGrant(ctx, application.RoleGroupGrantCommand{SourceRoleID: editor, GrantedGroupID: docs}); err != nil {
		t.Fatal(err)
	}
	impact, err := f.app.PreviewImpact(ctx, "group", "g_team")
	want := []application.Loss{{Username: "alice", Type: "group", Name: "g_docs"}, {Username: "alice", Type: "group", Name: "g_team"}}
	if err != nil || !slices.Equal(impact.Losses, want) || impact.Users != 1 {
		t.Fatalf("g_team impact: %+v err=%v", impact, err)
	}
	// bob keeps g_docs through his role when g_team goes; through nothing when r_editor goes.
	impact, err = f.app.PreviewImpact(ctx, "role", "r_editor")
	want = []application.Loss{{Username: "bob", Type: "role", Name: "r_editor"}, {Username: "bob", Type: "group", Name: "g_docs"}}
	if err != nil || !slices.Equal(impact.Losses, want) {
		t.Fatalf("r_editor impact: %+v err=%v", impact, err)
	}
	impact, err = f.app.PreviewImpact(ctx, "user", "bob")
	if err != nil || impact.Users != 1 || len(impact.Losses) != 4 {
		t.Fatalf("bob impact: %+v err=%v", impact, err)
	}
	if _, err := f.app.PreviewImpact(as(alice), "group", "g_team"); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("an ordinary user previewing: %v", err)
	}
}

func TestBuiltinPasswordSessionAndUIAuthorization(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(ctx, "", application.DefaultBuiltinPasswordPolicy()); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("empty password: %v", err)
	}
	adminPassword := "correctly-long-local-admin-secret"
	if err := f.app.ConfigureAdministratorPassword(ctx, adminPassword, application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "incorrectly-long-password"}); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("invalid login: %v", err)
	}
	session, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: adminPassword})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := f.app.AuthenticateWebSession(ctx, session.Token)
	if err != nil || principal.Username != application.BreakGlassUsername {
		t.Fatalf("session principal=%+v err=%v", principal, err)
	}
	var storedSession []byte
	var passwordTableMissing bool
	if err := f.pool.QueryRow(ctx, `SELECT to_regclass('password_credentials') IS NULL,session.token_hash
		FROM web_sessions session JOIN users u ON u.id=session.user_id
		WHERE u.username=$1`, application.BreakGlassUsername).Scan(&passwordTableMissing, &storedSession); err != nil {
		t.Fatal(err)
	}
	if !passwordTableMissing || len(storedSession) != 32 || bytes.Equal(storedSession, []byte(session.Token)) {
		t.Fatalf("administrator password reached PostgreSQL or session material was not one-way")
	}

	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated := uiCall(t, handler, http.MethodGet, "/domains", nil)
	if unauthenticated.Code != http.StatusSeeOther || !strings.HasPrefix(unauthenticated.Header().Get("Location"), "/login?") {
		t.Fatalf("unauthenticated UI: status=%d location=%q", unauthenticated.Code, unauthenticated.Header().Get("Location"))
	}
	adminCookie := &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"}
	domains := uiCall(t, handler, http.MethodGet, "/domains", nil, adminCookie)
	if domains.Code != http.StatusOK || !bytes.Contains(domains.Body.Bytes(), []byte("Create domain")) ||
		!bytes.Contains(domains.Body.Bytes(), []byte(`/operations/ldap/explorer`)) || !bytes.Contains(domains.Body.Bytes(), []byte("Root owner")) {
		t.Fatalf("administrator domain page: status=%d body=%s", domains.Code, domains.Body.String())
	}
	if bytes.Contains(domains.Body.Bytes(), []byte(`href="/policies"`)) {
		t.Fatal("the navigation still links to policies")
	}
	if err := f.app.ConfigureLDAPReconciler(ctx, 5*time.Minute, "ldaps://directory.example", "ou=groups,dc=example"); err != nil {
		t.Fatal(err)
	}
	if activity := uiCall(t, handler, http.MethodGet, "/activity?when=today&kind=catalog", nil, adminCookie); activity.Code != http.StatusOK ||
		!strings.Contains(activity.Body.String(), `<option value="catalog" selected>Groups, roles and domains (`) {
		t.Fatalf("administrator Activity: status=%d body=%s", activity.Code, activity.Body.String())
	}
	ldapStatus := uiCall(t, handler, http.MethodGet, "/operations/ldap", nil, adminCookie)
	if ldapStatus.Code != http.StatusOK || !bytes.Contains(ldapStatus.Body.Bytes(), []byte("Recent runs")) {
		t.Fatalf("administrator LDAP status: status=%d body=%s", ldapStatus.Code, ldapStatus.Body.String())
	}

	ordinary, err := f.app.CreateUser(ctx, application.CreateUser{Username: "ordinary", DisplayName: "Ordinary", Email: "ordinary@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: "ordinary", Password: adminPassword}); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("ordinary built-in login: %v", err)
	}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"ordinary": "correctly-long-user-password"}, nil); err != nil {
		t.Fatal(err)
	}
	ordinarySession, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "ordinary", Password: "correctly-long-user-password"})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryCookie := &http.Cookie{Name: "grant_session", Value: ordinarySession.Token, Path: "/"}
	for _, path := range []string{"/domains/new", "/groups/new", "/operations/ldap", "/operations/ldap/explorer", "/activity"} {
		if forbidden := uiCall(t, handler, http.MethodGet, path, nil, ordinaryCookie); forbidden.Code != http.StatusForbidden {
			t.Fatalf("ordinary GET %s: status=%d body=%s", path, forbidden.Code, forbidden.Body.String())
		}
	}
	if err := f.setStatus("user", ordinary.ID, "disabled"); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("user", ordinary.ID, "active"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AuthenticateWebSession(ctx, ordinarySession.Token); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("reactivation restored a pre-disable session: %v", err)
	}
	restarted := application.NewWithPool(f.pool, change.PostgresRecorder{})
	if err := restarted.ConfigureAdministratorPassword(ctx, "a-new-correctly-long-admin-secret", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AuthenticateWebSession(ctx, session.Token); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("password change did not revoke session: %v", err)
	}
}

func TestLDAPSignInEligibilityLockoutAndMethodSwitch(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(ctx, "admin recovery password", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	alice := f.user("ldap_alice")
	disabled := f.user("ldap_disabled")
	if err := f.setStatus("user", disabled, "disabled"); err != nil {
		t.Fatal(err)
	}
	service, err := f.app.CreateUser(ctx, application.CreateUser{Username: "ldap_service", DisplayName: "LDAP service", Kind: application.UserKindService})
	if err != nil {
		t.Fatal(err)
	}
	verifier := &recordingLDAPPasswordVerifier{passwords: map[string]string{
		"ldap_alice": "alice password", "unknown": "unknown password",
		"ldap_disabled": "disabled password", "ldap_service": "service password", "locked": "right password",
	}}
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "locked", DisplayName: "Locked", Email: "locked@example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, verifier, nil); err != nil {
		t.Fatal(err)
	}

	if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "ldap_alice", Password: ""}); !application.IsKind(err, application.KindUnauthorized) || len(verifier.calls) != 0 {
		t.Fatalf("empty password: calls=%v err=%v", verifier.calls, err)
	}
	for username, password := range map[string]string{
		"unknown": "unknown password", "ldap_disabled": "disabled password", "ldap_service": "service password",
	} {
		if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: username, Password: password}); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatalf("ineligible %s: %v", username, err)
		}
	}
	if len(verifier.calls) != 3 {
		t.Fatalf("ineligible users did not all perform an LDAP round trip: %v", verifier.calls)
	}

	session, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "ldap_alice", Password: "alice password"})
	if err != nil {
		t.Fatal(err)
	}
	var credentialType string
	if err := f.pool.QueryRow(ctx, `SELECT credential_type FROM web_sessions WHERE token_hash=$1`, sha256Bytes(session.Token)).Scan(&credentialType); err != nil || credentialType != "ldap_password" {
		t.Fatalf("session credential=%q err=%v", credentialType, err)
	}
	if principal, err := f.app.AuthenticateWebSession(ctx, session.Token); err != nil || principal.UserID != alice {
		t.Fatalf("LDAP session principal=%+v err=%v", principal, err)
	}

	beforeLock := len(verifier.calls)
	for range 5 {
		if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "locked", Password: "wrong password"}); !application.IsKind(err, application.KindUnauthorized) {
			t.Fatalf("wrong password: %v", err)
		}
	}
	if _, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "locked", Password: "right password"}); !lockedOut(err) {
		t.Fatalf("locked login: %v", err)
	}
	if got := len(verifier.calls) - beforeLock; got != 5 {
		t.Fatalf("locked attempt contacted LDAP: calls=%d, want 5", got)
	}

	adminSession, err := f.app.SignInBreakGlass(ctx, application.PasswordAttempt{Username: application.BreakGlassUsername, Password: "admin recovery password"})
	if err != nil {
		t.Fatal(err)
	}
	oidc := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, oidc); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.AuthenticateWebSession(ctx, session.Token); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("LDAP session survived switch to OIDC: %v", err)
	}
	if _, err := f.app.AuthenticateWebSession(ctx, adminSession.Token); err != nil {
		t.Fatalf("administrator session was revoked by method switch: %v", err)
	}
	_ = service
}

func TestOIDCLinkMismatchStateUnlinkAndBreakGlassUI(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(ctx, "admin recovery password", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	alice := f.user("oidc_alice")
	disabled := f.user("oidc_disabled")
	if err := f.setStatus("user", disabled, "disabled"); err != nil {
		t.Fatal(err)
	}
	provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{
		"first":    {Issuer: "https://identity.example.test", Subject: "subject-1", Username: "oidc_alice"},
		"again":    {Issuer: "https://identity.example.test", Subject: "subject-1", Username: "renamed_claim"},
		"mismatch": {Issuer: "https://identity.example.test", Subject: "subject-2", Username: "oidc_alice"},
		"disabled": {Issuer: "https://identity.example.test", Subject: "subject-disabled", Username: "oidc_disabled"},
		"admin":    {Issuer: "https://identity.example.test", Subject: "subject-admin", Username: application.BreakGlassUsername},
	}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
		t.Fatal(err)
	}

	attempt, err := f.app.BeginOIDCSignIn(ctx, "/domains")
	if err != nil || !strings.Contains(attempt.URL, "state=") {
		t.Fatalf("begin OIDC: %+v err=%v", attempt, err)
	}
	if _, _, err := f.app.CompleteOIDCSignIn(ctx, "wrong-state", "first"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("wrong state: %v", err)
	}
	session, next, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "first")
	if err != nil || next != "/domains" {
		t.Fatalf("first sign-in: next=%q err=%v", next, err)
	}
	var issuer, subject, method string
	if err := f.pool.QueryRow(ctx, `SELECT oidc_issuer,oidc_subject FROM users WHERE id=$1`, alice).Scan(&issuer, &subject); err != nil || issuer != "https://identity.example.test" || subject != "subject-1" {
		t.Fatalf("link=(%q,%q) err=%v", issuer, subject, err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT credential_type FROM web_sessions WHERE token_hash=$1`, sha256Bytes(session.Token)).Scan(&method); err != nil || method != "oidc" {
		t.Fatalf("OIDC session method=%q err=%v", method, err)
	}
	if _, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "first"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("reused state: %v", err)
	}

	beginAndComplete := func(code string) error {
		t.Helper()
		if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil {
			return err
		}
		_, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, code)
		return err
	}
	if err := beginAndComplete("again"); err != nil {
		t.Fatalf("linked subject with changed username claim: %v", err)
	}
	if err := beginAndComplete("mismatch"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("different subject: %v", err)
	}
	if err := beginAndComplete("disabled"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("disabled person: %v", err)
	}
	if err := beginAndComplete("admin"); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("administrator through OIDC: %v", err)
	}
	var mismatchRecorded bool
	for _, event := range f.recorder.Snapshot() {
		if event.Kind() == "oidc_identity.mismatch" {
			mismatchRecorded = true
		}
	}
	if !mismatchRecorded {
		t.Fatal("OIDC subject mismatch was not recorded")
	}

	cli := change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
	if err := f.app.UnlinkOIDC(cli, "oidc_alice"); err != nil {
		t.Fatal(err)
	}
	var linked bool
	if err := f.pool.QueryRow(ctx, `SELECT oidc_issuer IS NOT NULL FROM users WHERE id=$1`, alice).Scan(&linked); err != nil || linked {
		t.Fatalf("linked=%v err=%v", linked, err)
	}
	if _, err := f.app.AuthenticateWebSession(ctx, session.Token); !application.IsKind(err, application.KindUnauthorized) {
		t.Fatalf("unlink did not revoke OIDC session: %v", err)
	}

	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false, SignInMethod: application.SignInOIDC, ProviderName: "Authelia"})
	if err != nil {
		t.Fatal(err)
	}
	mainLogin := uiCall(t, handler, http.MethodGet, "/login", nil)
	if !strings.Contains(mainLogin.Body.String(), "Sign in with Authelia") || !strings.Contains(mainLogin.Body.String(), "/login/break-glass") {
		t.Fatalf("OIDC login page: %s", mainLogin.Body.String())
	}
	breakGlass := uiCall(t, handler, http.MethodGet, "/login/break-glass", nil)
	csrfCookie := responseCookie(t, breakGlass, "grant_csrf")
	login := uiCall(t, handler, http.MethodPost, "/login/break-glass", url.Values{
		"csrf_token": {formValue(t, breakGlass.Body.String(), "csrf_token")}, "username": {application.BreakGlassUsername},
		"password": {"admin recovery password"}, "next": {"/domains"},
	}, csrfCookie)
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/domains" {
		t.Fatalf("break-glass login: status=%d body=%s", login.Code, login.Body.String())
	}
	ordinary := uiCall(t, handler, http.MethodGet, "/login/break-glass", nil)
	ordinaryCSRF := responseCookie(t, ordinary, "grant_csrf")
	refused := uiCall(t, handler, http.MethodPost, "/login/break-glass", url.Values{
		"csrf_token": {formValue(t, ordinary.Body.String(), "csrf_token")}, "username": {"oidc_alice"},
		"password": {"anything"}, "next": {"/"},
	}, ordinaryCSRF)
	if refused.Code != http.StatusUnauthorized {
		t.Fatalf("ordinary break-glass status=%d", refused.Code)
	}
}

// A sign-in completes only in the browser that began it. Otherwise someone could
// send a person their own callback link and have them signed in as somebody else.
func TestOIDCCallbackNeedsTheBrowserThatBeganTheSignIn(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	f.user("oidc_attacker")
	provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{
		"code": {Issuer: "https://identity.example.test", Subject: "subject-1", Username: "oidc_attacker"},
	}}
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
		t.Fatal(err)
	}
	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false, SignInMethod: application.SignInOIDC, ProviderName: "Provider"})
	if err != nil {
		t.Fatal(err)
	}
	begin := uiCall(t, handler, http.MethodGet, "/login/oidc", nil)
	if begin.Code != http.StatusSeeOther {
		t.Fatalf("begin: status=%d body=%s", begin.Code, begin.Body.String())
	}
	cookie := responseCookie(t, begin, "grant_oidc_state")
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge <= 0 {
		t.Fatalf("state cookie: %+v", cookie)
	}
	callback := "/login/oidc/callback?code=code&state=" + url.QueryEscape(provider.state)
	for name, cookies := range map[string][]*http.Cookie{
		"another browser":           nil,
		"another browser's sign-in": {{Name: "grant_oidc_state", Value: "another-state"}},
	} {
		refused := uiCall(t, handler, http.MethodGet, callback, nil, cookies...)
		if refused.Code != http.StatusUnauthorized || len(refused.Result().Cookies()) != 0 && responseSessionCookie(refused) != nil {
			t.Fatalf("%s: status=%d cookies=%v", name, refused.Code, refused.Result().Cookies())
		}
	}
	// A refused callback doesn't use up the attempt of the browser that began it.
	signedIn := uiCall(t, handler, http.MethodGet, callback, nil, cookie)
	if signedIn.Code != http.StatusSeeOther || responseSessionCookie(signedIn) == nil {
		t.Fatalf("the browser that began the sign-in: status=%d body=%s", signedIn.Code, signedIn.Body.String())
	}
}

func responseSessionCookie(response *httptest.ResponseRecorder) *http.Cookie {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "grant_session" && cookie.Value != "" {
			return cookie
		}
	}
	return nil
}

func TestUILoginOwnersDelegationsRequestsAndRetirement(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapToken(t, f.app)
	if err := f.app.ConfigureAdministratorPassword(ctx, "correctly-long-ui-admin-password", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	ordinaryID := f.user("ordinary")
	if err := f.app.ConfigureSignIn(ctx, application.SignInLDAP, fakeLDAPPasswordVerifier{"ordinary": "correctly-long-ui-user-password"}, nil); err != nil {
		t.Fatal(err)
	}
	f.user("alice")
	handler, err := httpui.New(f.app, httpui.Config{SecureCookies: false, SignInMethod: application.SignInLDAP})
	if err != nil {
		t.Fatal(err)
	}

	loginPage := uiCall(t, handler, http.MethodGet, "/login/break-glass?next=%2Fdomains", nil)
	csrfCookie := responseCookie(t, loginPage, "grant_csrf")
	login := uiCall(t, handler, http.MethodPost, "/login/break-glass", url.Values{
		"csrf_token": {formValue(t, loginPage.Body.String(), "csrf_token")},
		"username":   {application.BreakGlassUsername},
		"password":   {"correctly-long-ui-admin-password"},
		"next":       {"/domains"},
	}, csrfCookie)
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/domains" {
		t.Fatalf("login: status=%d location=%q body=%s", login.Code, login.Header().Get("Location"), login.Body.String())
	}
	admin := responseCookie(t, login, "grant_session")
	if admin.Secure || !admin.HttpOnly || admin.SameSite != http.SameSiteStrictMode || admin.Path != "/" {
		t.Fatalf("unexpected loopback session cookie: %+v", admin)
	}
	csrf := func(path string) string {
		t.Helper()
		return formValue(t, uiCall(t, handler, http.MethodGet, path, nil, admin).Body.String(), "csrf_token")
	}

	// The form shows the g_ prefix; a name typed with it isn't doubled.
	groupForm := uiCall(t, handler, http.MethodGet, "/groups/new", nil, admin)
	if groupForm.Code != http.StatusOK || !bytes.Contains(groupForm.Body.Bytes(), []byte(`<span>g_</span><input id="name" name="name"`)) {
		t.Fatalf("group form: status=%d body=%s", groupForm.Code, groupForm.Body.String())
	}
	created := uiCall(t, handler, http.MethodPost, "/domains/new", url.Values{
		"csrf_token": {csrf("/domains/new")}, "parent": {""}, "name": {"infra"}, "display_name": {"Infrastructure"}, "owners": {"alice"},
	}, admin)
	if created.Code != http.StatusSeeOther || !strings.HasPrefix(created.Header().Get("Location"), "/domains/") {
		t.Fatalf("create domain: status=%d body=%s", created.Code, created.Body.String())
	}
	domainPage := created.Header().Get("Location")
	page := uiCall(t, handler, http.MethodGet, domainPage, nil, admin)
	for _, want := range []string{"alice", "Add owner", "Retire…"} {
		if !strings.Contains(page.Body.String(), want) {
			t.Fatalf("domain page is missing %q: %s", want, page.Body.String())
		}
	}
	if page := uiCall(t, handler, http.MethodGet, domainPage+"/delegations", nil, admin); !strings.Contains(page.Body.String(), "Add delegation") {
		t.Fatalf("delegations tab has no add: %s", page.Body.String())
	}
	// A delegation's role comes from its domain.
	if _, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_onboarding", Domain: "infra", DisplayName: "Onboarding"}); err != nil {
		t.Fatal(err)
	}
	delegated := uiCall(t, handler, http.MethodPost, domainPage+"/delegations/new", url.Values{
		"csrf_token": {csrf(domainPage + "/delegations/new")}, "idempotency_key": {formValue(t, uiCall(t, handler, http.MethodGet, domainPage+"/delegations/new", nil, admin).Body.String(), "idempotency_key")},
		"role": {"r_onboarding"}, "scope": {"domain"}, "actions": {"manage_members", "approve_requests"}, "description": {"Onboarding"},
	}, admin)
	if delegated.Code != http.StatusSeeOther {
		t.Fatalf("delegate: status=%d body=%s", delegated.Code, delegated.Body.String())
	}
	if page := uiCall(t, handler, http.MethodGet, domainPage+"/delegations", nil, admin); !strings.Contains(page.Body.String(), "<div>Add and remove members</div><div>Approve and reject requests</div>") {
		t.Fatalf("domain page lacks the delegation: %s", page.Body.String())
	}
	group := uiCall(t, handler, http.MethodPost, "/groups/new", url.Values{
		"csrf_token": {csrf("/groups/new")}, "name": {"g_ui_access"}, "domain": {"infra"}, "display_name": {"UI access"},
	}, admin)
	if group.Code != http.StatusSeeOther {
		t.Fatalf("create group: status=%d body=%s", group.Code, group.Body.String())
	}
	groupPage := group.Header().Get("Location")
	edited := uiCall(t, handler, http.MethodPost, groupPage+"/edit", url.Values{
		"csrf_token": {csrf(groupPage + "/edit")}, "revision": {"1"}, "name": {"g_ui_access"}, "domain": {"infra"},
		"display_name": {"UI access"}, "description": {""}, "requestable": {"true"}, "approvals_required": {"1"},
	}, admin)
	if edited.Code != http.StatusSeeOther {
		t.Fatalf("edit group settings: status=%d body=%s", edited.Code, edited.Body.String())
	}
	if groupPage != "/groups/g_ui_access" {
		t.Fatalf("created group page: %q", groupPage)
	}
	if page := uiCall(t, handler, http.MethodGet, groupPage+"/members", nil, admin); !strings.Contains(page.Body.String(), "Members only come through approved requests") {
		t.Fatalf("group page lacks its request settings: %s", page.Body.String())
	}

	// The delegation form offers the roles and the groups to pick, so
	// nobody has to look them up first. Limited to some groups, whole-domain
	// actions that were ticked and then hidden don't count.
	form := uiCall(t, handler, http.MethodGet, domainPage+"/delegations/new", nil, admin).Body.String()
	for _, want := range []string{`<option value="r_onboarding"`, `value="group:g_ui_access"`, `name="scope" value="targets"`} {
		if !strings.Contains(form, want) {
			t.Fatalf("delegation form lacks %q: %s", want, form)
		}
	}
	if strings.Contains(form, `value="manage_users"`) {
		t.Fatal("the delegation form below the root offers manage users")
	}
	noTargets := uiCall(t, handler, http.MethodPost, domainPage+"/delegations/new", url.Values{
		"csrf_token": {csrf(domainPage + "/delegations/new")}, "idempotency_key": {formValue(t, form, "idempotency_key")},
		"role": {"r_onboarding"}, "scope": {"targets"}, "actions": {"manage_members"},
	}, admin)
	if noTargets.Code != http.StatusUnprocessableEntity || !strings.Contains(noTargets.Body.String(), "Tick at least one group or role") ||
		!strings.Contains(noTargets.Body.String(), `<option value="r_onboarding" selected>`) {
		t.Fatalf("a limited delegation without targets: %d %s", noTargets.Code, noTargets.Body.String())
	}
	limited := uiCall(t, handler, http.MethodPost, domainPage+"/delegations/new", url.Values{
		"csrf_token": {csrf(domainPage + "/delegations/new")}, "idempotency_key": {formValue(t, form, "idempotency_key")},
		"role": {"r_onboarding"}, "scope": {"targets"}, "target": {"group:g_ui_access"}, "actions": {"manage_members", "manage_domains"},
	}, admin)
	if limited.Code != http.StatusSeeOther {
		t.Fatalf("a limited delegation: %d %s", limited.Code, limited.Body.String())
	}
	if page := uiCall(t, handler, http.MethodGet, domainPage+"/delegations", nil, admin).Body.String(); !strings.Contains(page, `href="/groups/g_ui_access">g_ui_access</a>`) || strings.Contains(page, "Create subdomains") {
		t.Fatalf("domain page lacks the limited delegation: %s", page)
	}

	ordinarySession, err := f.app.SignIn(ctx, application.PasswordAttempt{Username: "ordinary", Password: "correctly-long-ui-user-password"})
	if err != nil {
		t.Fatal(err)
	}
	ordinary := &http.Cookie{Name: "grant_session", Value: ordinarySession.Token, Path: "/"}
	requestPage := uiCall(t, handler, http.MethodGet, "/requests/new?target=g_ui_access", nil, ordinary)
	if !strings.Contains(requestPage.Body.String(), `value="g_ui_access"`) {
		t.Fatalf("request form is not filled in: %s", requestPage.Body.String())
	}
	createRequest := uiCall(t, handler, http.MethodPost, "/requests/new", url.Values{
		"csrf_token":      {formValue(t, requestPage.Body.String(), "csrf_token")},
		"idempotency_key": {formValue(t, requestPage.Body.String(), "idempotency_key")},
		"subject":         {"ordinary"}, "target": {"g_ui_access"}, "reason": {"UI workflow"},
	}, ordinary)
	requestLocation := createRequest.Header().Get("Location")
	if createRequest.Code != http.StatusSeeOther || !strings.HasPrefix(requestLocation, "/requests/") {
		t.Fatalf("create request: status=%d body=%s", createRequest.Code, createRequest.Body.String())
	}
	approvals := uiCall(t, handler, http.MethodGet, "/requests?view=waiting", nil, admin)
	if !strings.Contains(approvals.Body.String(), strings.TrimPrefix(requestLocation, "/requests/")) {
		t.Fatalf("approval inbox: %s", approvals.Body.String())
	}
	decision := uiCall(t, handler, http.MethodPost, requestLocation+"/decision", url.Values{
		"csrf_token": {csrf(requestLocation)}, "decision": {"approve"}, "reason": {"ok"},
	}, admin)
	if decision.Code != http.StatusSeeOther {
		t.Fatalf("approve: status=%d body=%s", decision.Code, decision.Body.String())
	}
	if _, groups, _ := f.app.ResolveUserAccess(ctx, ordinaryID); !contains(names(groups), "g_ui_access") {
		t.Fatalf("the approved group is missing: %v", names(groups))
	}

	// Retiring shows who loses what first.
	confirm := uiCall(t, handler, http.MethodGet, groupPage+"/status?to=retired", nil, admin)
	if confirm.Code != http.StatusOK || !strings.Contains(confirm.Body.String(), "Who loses what") || !strings.Contains(confirm.Body.String(), "ordinary") {
		t.Fatalf("retire confirmation: status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	retired := uiCall(t, handler, http.MethodPost, groupPage+"/status", url.Values{
		"csrf_token": {formValue(t, confirm.Body.String(), "csrf_token")}, "revision": {formValue(t, confirm.Body.String(), "revision")}, "status": {"retired"},
	}, admin)
	if retired.Code != http.StatusSeeOther {
		t.Fatalf("retire: status=%d body=%s", retired.Code, retired.Body.String())
	}
	if page := uiCall(t, handler, http.MethodGet, groupPage, nil, admin); !strings.Contains(page.Body.String(), "Restore") {
		t.Fatalf("retired group page has no restore: %s", page.Body.String())
	}
	// The retired group and role no longer count as inside the domain.
	if err := f.setStatus("role", roleID(t, f, "r_onboarding"), "retired"); err != nil {
		t.Fatal(err)
	}
	domainConfirm := uiCall(t, handler, http.MethodGet, domainPage+"/status", nil, admin)
	if domainConfirm.Code != http.StatusOK || !strings.Contains(domainConfirm.Body.String(), "Nobody loses anything") ||
		strings.Contains(domainConfirm.Body.String(), "Also retire everything inside") {
		t.Fatalf("domain retire confirmation: status=%d body=%s", domainConfirm.Code, domainConfirm.Body.String())
	}
}

func TestPostgresAuditRecorderCommitsActorWithMutation(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	audited := application.NewWithPool(f.pool, change.PostgresRecorder{})
	actor, err := audited.CreateUser(ctx, application.CreateUser{Username: "auditor", DisplayName: "Auditor", Email: "auditor@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	// The auditor may manage the catalog through a delegation.
	role, err := audited.CreateRole(ctx, application.CreateRole{Name: "r_catalog", DisplayName: "Catalog"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audited.AssignRoleToUser(ctx, application.UserRoleCommand{UserID: actor.ID, RoleID: role.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := audited.CreateDelegation(ctx, application.CreateDelegation{Role: "r_catalog", Actions: []string{application.ActionManageCatalog}}); err != nil {
		t.Fatal(err)
	}
	created, err := audited.CreateGroup(change.WithActor(ctx, actor.ID), application.CreateGroup{Name: "g_audited", DisplayName: "Audited"})
	if err != nil {
		t.Fatal(err)
	}
	var eventType, actorID, resourceID string
	err = f.pool.QueryRow(ctx, `SELECT event_type,actor_user_id::text,payload->>'resource_id'
		FROM audit_events WHERE event_type='group.created'`).Scan(&eventType, &actorID, &resourceID)
	if err != nil || actorID != actor.ID || resourceID != created.ID {
		t.Fatalf("audit event=(%q,%q,%q) err=%v", eventType, actorID, resourceID, err)
	}
	var delegationEntities int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_event_entities WHERE entity_type='delegation'`).Scan(&delegationEntities); err != nil || delegationEntities != 1 {
		t.Fatalf("delegation audit entities = %d err=%v", delegationEntities, err)
	}
}

func TestEntityHistoryIndexesBothSidesAndIsLimitedToThoseWhoMayAct(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	audited := application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminToken := bootstrapToken(t, audited)
	admin, err := audited.FindUserByUsername(ctx, application.BreakGlassUsername)
	if err != nil {
		t.Fatal(err)
	}
	if err := audited.ConfigureAdministratorPassword(ctx, "correctly-long-history-password", application.DefaultBuiltinPasswordPolicy()); err != nil {
		t.Fatal(err)
	}
	actorCtx := change.WithSource(change.WithActor(ctx, admin.ID), "ui")
	role, err := audited.CreateRole(actorCtx, application.CreateRole{Name: "r_history", DisplayName: "History role"})
	if err != nil {
		t.Fatal(err)
	}
	group, err := audited.CreateGroup(actorCtx, application.CreateGroup{Name: "g_history", DisplayName: "History group"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audited.AddRoleGroupGrant(actorCtx, application.RoleGroupGrantCommand{SourceRoleID: role.ID, GrantedGroupID: group.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := audited.RemoveRoleGroupGrant(actorCtx, application.RoleGroupGrantCommand{SourceRoleID: role.ID, GrantedGroupID: group.ID}); err != nil {
		t.Fatal(err)
	}
	roleHistory, err := audited.ListEntityHistoryPage(ctx, "role", role.ID, application.Page{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	groupHistory, err := audited.ListEntityHistoryPage(ctx, "group", group.ID, application.Page{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	var removal application.HistoryEvent
	for _, event := range roleHistory.Values {
		if event.EventType == "role_group_grant.removed" {
			removal = event
			break
		}
	}
	if removal.UID == "" || removal.Actor == nil || removal.Actor.Username != application.BreakGlassUsername || removal.Source != "ui" ||
		removal.Summary != "Removed grant: users assigned r_history no longer receive g_history." || len(removal.Entities) != 2 {
		t.Fatalf("role removal history: %+v", removal)
	}
	foundSameEvent := false
	for _, event := range groupHistory.Values {
		foundSameEvent = foundSameEvent || event.UID == removal.UID
	}
	if !foundSameEvent {
		t.Fatalf("group history did not contain shared event %s: %+v", removal.UID, groupHistory.Values)
	}
	root, err := audited.ListEntityHistoryPage(ctx, "user", admin.ID, application.Page{Limit: 20})
	if err != nil || !strings.Contains(historySummaries(root.Values), "Made administrator an owner of") {
		t.Fatalf("break-glass history: %s err=%v", historySummaries(root.Values), err)
	}

	session, err := audited.SignInBreakGlass(ctx, application.PasswordAttempt{Username: admin.Username, Password: "correctly-long-history-password"})
	if err != nil {
		t.Fatal(err)
	}
	ui, err := httpui.New(audited, httpui.Config{SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	page := uiCall(t, ui, http.MethodGet, "/roles/"+role.ID+"/history", nil, &http.Cookie{Name: "grant_session", Value: session.Token, Path: "/"})
	if page.Code != http.StatusOK || !strings.Contains(pageText(page.Body.String()), "Removed grant: users assigned r_history no longer receive g_history.") {
		t.Fatalf("role history UI: status=%d body=%s", page.Code, page.Body.String())
	}
	api := httpapi.New(audited)
	response := apiCall(t, api, http.MethodGet, "/api/v1/roles/r_history/history", nil, map[string]string{"Authorization": "Bearer " + adminToken})
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"event_type":"role_group_grant.removed"`)) {
		t.Fatalf("role history API: status=%d body=%s", response.Code, response.Body.String())
	}
	ordinary, err := audited.CreateUser(actorCtx, application.CreateUser{Username: "history_reader", DisplayName: "History reader", Email: "history.reader@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryToken, err := audited.IssueAPIToken(actorCtx, ordinary.Username, "history-test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := apiCall(t, api, http.MethodGet, "/api/v1/roles/r_history/history", nil, map[string]string{"Authorization": "Bearer " + ordinaryToken.Token})
	if forbidden.Code != http.StatusForbidden {
		t.Fatalf("ordinary history API: status=%d body=%s", forbidden.Code, forbidden.Body.String())
	}
}

func historySummaries(events []application.HistoryEvent) string {
	var out []string
	for _, event := range events {
		out = append(out, event.Summary)
	}
	return strings.Join(out, " | ")
}

// bootstrapToken creates the administrator and its API token, as
// `grant serve` and `grant admin create-token` do.
func bootstrapToken(t *testing.T, app *application.Service) string {
	t.Helper()
	ctx := change.WithSource(context.Background(), "cli")
	if _, err := app.BootstrapBreakGlass(ctx); err != nil {
		t.Fatal(err)
	}
	issued, err := app.CreateAdministratorToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

func bootstrapApprover(t *testing.T, f *fixture) string {
	t.Helper()
	adminID, _ := bootstrapWithToken(t, f)
	return adminID
}

func bootstrapWithToken(t *testing.T, f *fixture) (adminID, token string) {
	t.Helper()
	token = bootstrapToken(t, f.app)
	return userID(t, f, application.BreakGlassUsername), token
}

func requestAccess(t *testing.T, app *application.Service, requesterID, subject, targetType, targetName string) application.AccessRequest {
	t.Helper()
	key := "request-" + subject + "-" + targetName + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	request, _, err := app.CreateAccessRequest(context.Background(), application.CreateAccessRequest{
		RequesterUserID: requesterID, SubjectUsername: subject, TargetType: targetType, TargetName: targetName,
		IdempotencyKey: key, RequestHash: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func requestStatus(t *testing.T, f *fixture, id string) string {
	t.Helper()
	var status string
	if err := f.pool.QueryRow(context.Background(), `SELECT status FROM access_requests WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	return status
}

func revisionOf(t *testing.T, f *fixture, table, id string) int64 {
	t.Helper()
	var revision int64
	if err := f.pool.QueryRow(context.Background(), `SELECT revision FROM `+table+` WHERE id=$1`, id).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	return revision
}

func lookupID(t *testing.T, f *fixture, table, column, name string) string {
	t.Helper()
	var id string
	if err := f.pool.QueryRow(context.Background(), `SELECT id::text FROM `+table+` WHERE `+column+`=$1`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
func userID(t *testing.T, f *fixture, name string) string {
	return lookupID(t, f, "users", "username", name)
}
func groupID(t *testing.T, f *fixture, name string) string {
	return lookupID(t, f, "groups", "name", name)
}
func roleID(t *testing.T, f *fixture, name string) string {
	return lookupID(t, f, "roles", "name", name)
}

func TestRetirementCancelsPendingAccessRequests(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	f.app = app
	adminID := bootstrapApprover(t, f)
	alice, bob := f.user("alice"), f.user("bob")
	roleX := f.role("r_x")
	f.role("r_y")
	groupZ := f.group("g_z")
	aliceX := requestAccess(t, app, alice, "alice", "role", "r_x")
	aliceY := requestAccess(t, app, alice, "alice", "role", "r_y")
	aliceZ := requestAccess(t, app, alice, "alice", "group", "g_z")
	bobY := requestAccess(t, app, bob, "bob", "role", "r_y")
	if err := f.setStatus("role", roleX, "retired"); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("group", groupZ, "retired"); err != nil {
		t.Fatal(err)
	}
	if err := f.setStatus("user", bob, "retired"); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{aliceX.ID: "cancelled", aliceZ.ID: "cancelled", bobY.ID: "cancelled", aliceY.ID: "pending"} {
		if got := requestStatus(t, f, id); got != want {
			t.Fatalf("request %s status = %q, want %q", id, got, want)
		}
	}
	if _, _, err := app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: aliceX.ID, ApproverUserID: adminID, Decision: "approve"}); !application.IsKind(err, application.KindConflict) {
		t.Fatalf("approving a cancelled request: %v", err)
	}
	var cancelledEvents int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='access_request.cancelled'`).Scan(&cancelledEvents); err != nil || cancelledEvents != 3 {
		t.Fatalf("cancelled audit events = %d, err=%v", cancelledEvents, err)
	}
	history, err := app.ListEntityHistoryPage(ctx, "access_request", aliceX.ID, application.Page{Limit: 10})
	if err != nil || len(history.Values) == 0 || history.Values[0].Summary != "Cancelled the request for alice to receive r_x: it is no longer active or takes no requests." {
		t.Fatalf("request history: %s err=%v", historySummaries(history.Values), err)
	}
	if _, _, err := app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: aliceY.ID, ApproverUserID: adminID, Decision: "approve"}); err != nil {
		t.Fatalf("unaffected request approval: %v", err)
	}
}

func TestFinalApprovalRequiresActiveTargetAndSubject(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	alice, bob := f.user("alice"), f.user("bob")
	roleX := f.role("r_x")
	aliceRequest := requestAccess(t, f.app, alice, "alice", "role", "r_x")
	approve := func(id string) error {
		_, _, err := f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: id, ApproverUserID: adminID, Decision: "approve"})
		return err
	}
	// Disabling cancels pending requests for it, so this request is new.
	if err := f.setStatus("role", roleX, "disabled"); err != nil {
		t.Fatal(err)
	}
	if got := requestStatus(t, f, aliceRequest.ID); got != "cancelled" {
		t.Fatalf("request for a disabled role: %s", got)
	}
	if err := f.setStatus("role", roleX, "active"); err != nil {
		t.Fatal(err)
	}
	aliceRequest = requestAccess(t, f.app, alice, "alice", "role", "r_x")
	bobRequest := requestAccess(t, f.app, bob, "bob", "role", "r_x")
	if _, err := f.pool.Exec(ctx, `UPDATE roles SET status='disabled' WHERE id=$1`, roleX); err != nil {
		t.Fatal(err)
	}
	if err := approve(aliceRequest.ID); !application.IsKind(err, application.KindConflict) || requestStatus(t, f, aliceRequest.ID) != "pending" {
		t.Fatalf("approval with disabled target: err=%v status=%s", err, requestStatus(t, f, aliceRequest.ID))
	}
	if _, err := f.pool.Exec(ctx, `UPDATE roles SET status='active' WHERE id=$1`, roleX); err != nil {
		t.Fatal(err)
	}
	if err := approve(aliceRequest.ID); err != nil || requestStatus(t, f, aliceRequest.ID) != "approved" {
		t.Fatalf("approval after reactivation: err=%v status=%s", err, requestStatus(t, f, aliceRequest.ID))
	}
	if _, err := f.pool.Exec(ctx, `UPDATE users SET status='disabled' WHERE id=$1`, bob); err != nil {
		t.Fatal(err)
	}
	if err := approve(bobRequest.ID); !application.IsKind(err, application.KindConflict) || requestStatus(t, f, bobRequest.ID) != "pending" {
		t.Fatalf("approval with disabled subject: err=%v status=%s", err, requestStatus(t, f, bobRequest.ID))
	}
}

func TestConcurrentAccessRequestsKeepOnePending(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	bootstrapApprover(t, f)
	alice := f.user("alice")
	f.role("r_x")
	const attempts = 8
	errs := make([]error, attempts)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			key := "concurrent-" + strconv.Itoa(i)
			_, _, errs[i] = f.app.CreateAccessRequest(ctx, application.CreateAccessRequest{
				RequesterUserID: alice, SubjectUsername: "alice", TargetType: "role", TargetName: "r_x",
				IdempotencyKey: key, RequestHash: key,
			})
		}()
	}
	close(start)
	wg.Wait()
	succeeded := 0
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded++
		case application.IsKind(err, application.KindConflict):
		default:
			t.Fatalf("unexpected concurrent request error: %v", err)
		}
	}
	var pending int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM access_requests WHERE status='pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if succeeded != 1 || pending != 1 {
		t.Fatalf("succeeded=%d pending=%d, want exactly one", succeeded, pending)
	}
}

func TestRetirementAndFinalApprovalDoNotDeadlock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	alice := f.user("alice")
	const rounds = 15
	for i := range rounds {
		name := "r_race_" + strconv.Itoa(i)
		roleID := f.role(name)
		request := requestAccess(t, f.app, alice, "alice", "role", name)
		revision := revisionOf(t, f, "roles", roleID)
		retired := "retired"
		var approveErr, retireErr error
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, _, approveErr = f.app.DecideAccessRequest(ctx, application.DecideAccessRequest{RequestID: request.ID, ApproverUserID: adminID, Decision: "approve"})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, retireErr = f.app.PatchRole(ctx, application.RolePatch{ID: roleID, Status: &retired, ExpectedRevision: revision})
		}()
		close(start)
		wg.Wait()
		var appErr *application.AppError
		if retireErr != nil || (approveErr != nil && !errors.As(approveErr, &appErr)) {
			t.Fatalf("round %d: retire=%v approve=%v", i, retireErr, approveErr)
		}
		var active int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM user_role_assignments WHERE role_id=$1 AND ended_at IS NULL`, roleID).Scan(&active); err != nil || active != 0 {
			t.Fatalf("round %d: active assignments to retired role = %d, err=%v", i, active, err)
		}
		if status := requestStatus(t, f, request.ID); status != "approved" && status != "cancelled" {
			t.Fatalf("round %d: request status = %q", i, status)
		}
	}
}

func TestBreakGlassIdentityIsProtectedOnEveryPath(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID, _ := bootstrapWithToken(t, f)
	f.user("alice")
	revision := revisionOf(t, f, "users", adminID)
	retired, disabled, renamed := "retired", "disabled", "Renamed"
	attempts := map[string]func() error{
		"edit": func() error {
			_, err := f.app.PatchUser(ctx, application.UserPatch{ID: adminID, DisplayName: &renamed, ExpectedRevision: revision})
			return err
		},
		"disable": func() error {
			_, err := f.app.PatchUser(ctx, application.UserPatch{ID: adminID, Status: &disabled, ExpectedRevision: revision})
			return err
		},
		"retire": func() error {
			_, err := f.app.PatchUser(ctx, application.UserPatch{Username: "administrator", Status: &retired, ExpectedRevision: revision})
			return err
		},
		"end root ownership": func() error {
			_, err := f.app.RemoveDomainOwner(ctx, "", "administrator")
			return err
		},
		"group membership": func() error {
			f.group("g_any")
			_, err := f.app.AddUserToGroupByName(ctx, application.UserGroupNameCommand{Username: "administrator", GroupName: "g_any"})
			return err
		},
		"API token": func() error {
			_, err := f.app.IssueAPIToken(ctx, "administrator", "borrowed", time.Hour)
			return err
		},
	}
	for name, attempt := range attempts {
		if err := attempt(); !application.IsKind(err, application.KindImmutable) && !application.IsKind(err, application.KindForbidden) && !application.IsKind(err, application.KindConflict) {
			t.Errorf("%s: err=%v, want it refused", name, err)
		}
	}
	// The database refuses the same changes even when the application is bypassed.
	for _, statement := range []string{
		`UPDATE users SET status='retired' WHERE username='administrator'`,
		`DELETE FROM users WHERE username='administrator'`,
		`UPDATE domain_owners SET ended_at=transaction_timestamp() WHERE user_id='` + adminID + `'`,
		`UPDATE users SET is_break_glass=true WHERE username='alice'`,
	} {
		if _, err := f.pool.Exec(ctx, statement); err == nil || !strings.Contains(err.Error(), "23001") {
			t.Errorf("database accepted %q: %v", statement, err)
		}
	}
	if can, err := f.app.Permissions(ctx, adminID, application.RootScope()); err != nil || !can[application.ActionAdministerSystem] {
		t.Fatalf("break-glass administrator lost root ownership: %v err=%v", can, err)
	}
	if _, err := f.app.BootstrapBreakGlass(ctx); err != nil {
		t.Fatalf("bootstrap is no longer repeatable: %v", err)
	}
}

func TestOwnersAreManagedFromAbove(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	adminID := bootstrapApprover(t, f)
	alice, bob := f.user("alice"), f.user("bob")
	f.user("carol")
	if _, err := f.app.AddDomainOwner(as(adminID), "", "alice"); err != nil {
		t.Fatal(err)
	}
	// A root owner runs everything, including the root's owner list.
	if _, err := f.app.CreateDomain(as(alice), application.CreateDomain{Name: "infra", DisplayName: "Infra", Owners: []string{"bob"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.CreateDomain(as(bob), application.CreateDomain{Parent: "infra", Name: "registry", DisplayName: "Registry"}); err != nil {
		t.Fatal(err)
	}
	// bob owns infra: he changes the owners below it, not of infra itself.
	if _, err := f.app.AddDomainOwner(as(bob), "infra/registry", "carol"); err != nil {
		t.Fatalf("owner adding an owner below: %v", err)
	}
	if _, err := f.app.AddDomainOwner(as(bob), "infra", "carol"); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("owner adding an owner beside himself: %v", err)
	}
	if _, err := f.app.AddDomainOwner(as(bob), "", "bob"); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("owner making himself a root owner: %v", err)
	}
	if can, _ := f.app.Permissions(ctx, bob, application.RootScope()); allowed(can) != 0 {
		t.Fatalf("an infra owner at the root: %v", can)
	}
	if _, err := f.app.RemoveDomainOwner(as(alice), "", "alice"); err != nil {
		t.Fatal(err)
	}
	if can, _ := f.app.Permissions(ctx, alice, application.RootScope()); allowed(can) != 0 {
		t.Fatalf("a former root owner kept permissions: %v", can)
	}
	if can, _ := f.app.Permissions(ctx, adminID, application.RootScope()); !can[application.ActionAdministerSystem] {
		t.Fatal("removing alice affected the break-glass administrator")
	}
	// Retiring an owner ends the ownership.
	if err := f.setStatus("user", bob, "retired"); err != nil {
		t.Fatal(err)
	}
	if owners, err := f.app.ListDomainOwners(ctx, "infra"); err != nil || len(owners) != 0 {
		t.Fatalf("a retired user still owns infra: %+v err=%v", owners, err)
	}
}

func TestAuditRecordsCredentialAndTokenIssuer(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	adminToken := bootstrapToken(t, app)
	f.user("alice")
	f.role("r_x")
	handler := httpapi.New(app)
	admin := map[string]string{"Authorization": "Bearer " + adminToken}
	removed := apiCall(t, handler, http.MethodPost, "/api/v1/users/alice/api-tokens", map[string]any{
		"type": "api_token", "name": "borrowed", "expires_in_seconds": 600,
	}, admin)
	if removed.Code != http.StatusNotFound {
		t.Fatalf("REST token creation still exists: status=%d body=%s", removed.Code, removed.Body.String())
	}
	administrator, err := app.FindUserByUsername(ctx, application.BreakGlassUsername)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := app.IssueAPIToken(as(administrator.ID), "alice", "borrowed", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	created := apiCall(t, handler, http.MethodPost, "/api/v1/access-requests", map[string]any{
		"type": "access_request", "subject": "alice", "target": map[string]any{"type": "role", "name": "r_x"},
	}, map[string]string{"Authorization": "Bearer " + issued.Token, "Idempotency-Key": "borrowed-token-request"})
	var requestBody struct {
		UID string `json:"uid"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &requestBody) != nil {
		t.Fatalf("create request: status=%d body=%s", created.Code, created.Body.String())
	}
	var credentialType, credentialID string
	if err := f.pool.QueryRow(ctx, `SELECT credential_type,credential_id::text FROM audit_events
		WHERE event_type='access_request.created'`).Scan(&credentialType, &credentialID); err != nil {
		t.Fatal(err)
	}
	if credentialType != "api_token" || credentialID != issued.ID {
		t.Fatalf("recorded credential = %s %s, want api_token %s", credentialType, credentialID, issued.ID)
	}
	history, err := app.ListEntityHistoryPage(ctx, "access_request", requestBody.UID, application.Page{Limit: 10})
	if err != nil || len(history.Values) == 0 {
		t.Fatalf("request history: %+v err=%v", history.Values, err)
	}
	event := history.Values[len(history.Values)-1]
	if event.Actor == nil || event.Actor.Username != "alice" || event.Credential == nil || event.Credential.Name != "borrowed" ||
		event.Credential.IssuedBy == nil || event.Credential.IssuedBy.Username != application.BreakGlassUsername {
		t.Fatalf("history does not show the borrowed token: actor=%+v credential=%+v", event.Actor, event.Credential)
	}
	var cliCredential string
	if err := f.pool.QueryRow(ctx, `SELECT COALESCE(credential_type,'') FROM audit_events WHERE event_type='bootstrap.confirmed'`).Scan(&cliCredential); err != nil || cliCredential != "" {
		t.Fatalf("bootstrap without CLI context should record no credential: %q err=%v", cliCredential, err)
	}
}

func mergeHeaders(sets ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, set := range sets {
		for key, value := range set {
			merged[key] = value
		}
	}
	return merged
}

func apiCall(t *testing.T, handler http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var content []byte
	if body != nil {
		var err error
		content, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(content))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func uiCall(t *testing.T, handler http.Handler, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	body := strings.NewReader("")
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request := httptest.NewRequest(method, path, body)
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func responseCookie(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name && cookie.Value != "" && cookie.MaxAge >= 0 {
			return cookie
		}
	}
	t.Fatalf("response did not set cookie %q", name)
	return nil
}

func formValue(t *testing.T, body, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatalf("form field %q not found in %s", name, body)
	}
	start += len(marker)
	end := strings.Index(body[start:], `"`)
	if end < 0 {
		t.Fatalf("form field %q has no closing quote", name)
	}
	return body[start : start+end]
}

type bearerTestHandler struct {
	token string
	next  http.Handler
}

func (h bearerTestHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Header.Set("Authorization", "Bearer "+h.token)
	h.next.ServeHTTP(w, r)
}

func authenticatedAPI(t *testing.T, f *fixture) http.Handler {
	t.Helper()
	token := bootstrapToken(t, f.app)
	return bearerTestHandler{token: token, next: httpapi.New(f.app)}
}

func mustGroupGrant(t *testing.T, app *application.Service, a, b string) {
	t.Helper()
	if _, err := app.AddGroupGrant(context.Background(), application.GroupGrantCommand{SourceGroupID: a, GrantedGroupID: b}); err != nil {
		t.Fatal(err)
	}
}
func names(paths []application.AccessPath) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, p.Name)
	}
	sort.Strings(out)
	return out
}
func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// pageText is a page without its markup, for checking sentences that link names.
func pageText(page string) string {
	return regexp.MustCompile(`<[^>]*>`).ReplaceAllString(page, "")
}

// Management's single sign-on, too, links to someone who administers
// something only after a root owner allows it, and only once.
func TestOIDCLinksAdministratorsOnlyWhenAllowed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	admin := as(bootstrapApprover(t, f))
	owner := f.user("chat_owner")
	if _, err := f.app.CreateDomain(admin, application.CreateDomain{Name: "chat", DisplayName: "Chat", Owners: []string{"chat_owner"}}); err != nil {
		t.Fatal(err)
	}
	provider := &fakeOIDCIdentityProvider{identities: map[string]application.OIDCIdentity{
		"owner": {Issuer: "https://identity.example.test", Subject: "subject-owner", Username: "chat_owner"},
	}}
	notices := &linkNotices{}
	f.app.ConfigureAccessNotices(notices)
	if err := f.app.ConfigureSignIn(ctx, application.SignInOIDC, nil, provider); err != nil {
		t.Fatal(err)
	}
	signIn := func() error {
		t.Helper()
		if _, err := f.app.BeginOIDCSignIn(ctx, "/"); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.app.CompleteOIDCSignIn(ctx, provider.state, "owner")
		return err
	}
	linked := func() bool {
		t.Helper()
		var linked bool
		if err := f.pool.QueryRow(ctx, `SELECT oidc_issuer IS NOT NULL FROM users WHERE id=$1`, owner).Scan(&linked); err != nil {
			t.Fatal(err)
		}
		return linked
	}
	if err := signIn(); !application.IsKind(err, application.KindUnauthorized) || linked() {
		t.Fatalf("a domain owner linked by username: %v", err)
	}
	// Only a root owner allows it: not the domain owner for themself.
	if _, err := f.app.AllowOIDCLink(as(owner), "chat_owner"); !application.IsKind(err, application.KindForbidden) || linked() {
		t.Fatalf("a domain owner allowed their own link: %v", err)
	}
	cli := change.WithCredential(change.WithSource(ctx, "cli"), "cli", "")
	if _, err := f.app.AllowOIDCLink(cli, "nobody_here"); !application.IsKind(err, application.KindNotFound) {
		t.Fatalf("allowed an unknown person: %v", err)
	}
	// The person's page says which of these it is.
	facts := func(want string) {
		t.Helper()
		got, err := f.app.PersonSignIn(cli, owner)
		if err != nil || got.SingleSignOn != want || (want == "allowed") != (got.LinkAllowedUntil != nil) {
			t.Fatalf("single sign-on on the page: %q until %v, want %q: %v", got.SingleSignOn, got.LinkAllowedUntil, want, err)
		}
	}
	facts("held")
	until, err := f.app.AllowOIDCLink(cli, "chat_owner")
	if err != nil || time.Until(until) > time.Hour || time.Until(until) < 59*time.Minute {
		t.Fatalf("allowance until %v: %v", until, err)
	}
	facts("allowed")
	// A root owner may take it back before it is used.
	if err := f.app.WithdrawOIDCLink(as(owner), "chat_owner"); !application.IsKind(err, application.KindForbidden) {
		t.Fatalf("a domain owner withdrew their allowance: %v", err)
	}
	if err := f.app.WithdrawOIDCLink(cli, "chat_owner"); err != nil {
		t.Fatal(err)
	}
	facts("held")
	if _, err := f.app.AllowOIDCLink(cli, "chat_owner"); err != nil {
		t.Fatal(err)
	}
	facts("allowed")
	if len(notices.told) != 0 {
		t.Fatalf("told of a link before one was made: %q", notices.told)
	}
	if err := signIn(); err != nil || !linked() {
		t.Fatalf("the allowed link: %v", err)
	}
	facts("linked")
	// The person's confirmed address hears of the link, so someone who didn't
	// sign in can raise it.
	if len(notices.told) != 1 || notices.told[0] != owner {
		t.Fatalf("told of the link: %q, want %s", notices.told, owner)
	}
	var left bool
	if err := f.pool.QueryRow(ctx, `SELECT oidc_link_allowed_until IS NOT NULL FROM users WHERE id=$1`, owner).Scan(&left); err != nil || left {
		t.Fatalf("the allowance outlived its link: %v", err)
	}
	// Only a root owner unlinks it.
	if err := f.app.UnlinkOIDC(as(owner), "chat_owner"); !application.IsKind(err, application.KindForbidden) || !linked() {
		t.Fatalf("a domain owner unlinked themself: %v", err)
	}
}

// linkNotices records whom single sign-on links are told to.
type linkNotices struct {
	application.AccessNotices
	told []string
}

func (n *linkNotices) QueueOIDCLinkedNotice(_ context.Context, _ pgx.Tx, userID string) (string, error) {
	n.told = append(n.told, userID)
	return "", nil
}
