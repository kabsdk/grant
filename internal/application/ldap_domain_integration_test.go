package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
)

// The built-in ldap domain holds only g_ldap_reader, whose name, domain and
// settings are fixed while its members change as usual.
func TestLDAPDomainHoldsOnlyTheProtectedReaderGroup(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for _, path := range []string{"", application.LDAPDomainPath} {
		if domain, err := f.app.FindDomainByPath(ctx, path); err != nil || !domain.Builtin {
			t.Fatalf("domain %q: %+v err=%v", path, domain, err)
		}
	}
	var readerID string
	if err := f.pool.QueryRow(ctx, `SELECT id::text FROM groups WHERE name=$1`, application.LDAPReaderGroupName).Scan(&readerID); err != nil {
		t.Fatal(err)
	}
	reader, err := f.app.GetGroup(ctx, readerID)
	if err != nil || !reader.Protected || reader.Builtin || reader.Domain != application.LDAPDomainPath ||
		reader.GIDNumber != 2001 || reader.Requestable || !reader.DirectAdd {
		t.Fatalf("reader: %+v err=%v", reader, err)
	}

	// Its catalog fields are fixed.
	renamed, retired, root := "Readers", "retired", ""
	for name, patch := range map[string]application.GroupPatch{
		"display name": {Name: reader.Name, DisplayName: &renamed, ExpectedRevision: reader.Revision},
		"retire":       {Name: reader.Name, Status: &retired, ExpectedRevision: reader.Revision},
		"move":         {Name: reader.Name, Domain: &root, ExpectedRevision: reader.Revision},
	} {
		if _, err := f.app.PatchGroup(ctx, patch); !application.IsKind(err, application.KindImmutable) {
			t.Fatalf("%s: %v", name, err)
		}
	}

	// Its members change as usual.
	f.user("alice")
	member := application.UserGroupNameCommand{Username: "alice", GroupName: reader.Name}
	if _, err := f.app.AddUserToGroupByName(ctx, member); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if _, err := f.app.RemoveUserFromGroupByName(ctx, member); err != nil {
		t.Fatalf("remove member: %v", err)
	}

	// Nothing else goes into the ldap domain.
	ldap := application.LDAPDomainPath
	if _, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_ldap_writer", DisplayName: "Writers", Domain: ldap}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("group in ldap: %v", err)
	}
	if _, err := f.app.CreateRole(ctx, application.CreateRole{Name: "r_ldap_reader", DisplayName: "Readers", Domain: ldap}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("role in ldap: %v", err)
	}
	if _, err := f.app.CreateDomain(ctx, application.CreateDomain{Parent: ldap, Name: "inner", DisplayName: "Inner"}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("subdomain of ldap: %v", err)
	}
	if _, err := f.app.CreateUser(ctx, application.CreateUser{Username: "u_ldap_bot", DisplayName: "Bot", Kind: application.UserKindService, Domain: ldap}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("service account in ldap: %v", err)
	}
	other, err := f.app.CreateGroup(ctx, application.CreateGroup{Name: "g_other", DisplayName: "Other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.app.PatchGroup(ctx, application.GroupPatch{Name: other.Name, Domain: &ldap, ExpectedRevision: other.Revision}); !application.IsKind(err, application.KindImmutable) {
		t.Fatalf("move into ldap: %v", err)
	}

	// Neither built-in domain can be retired.
	for _, path := range []string{"", ldap} {
		if _, err := f.app.SetDomainStatus(ctx, application.DomainStatus{Path: path, Status: "retired"}); !application.IsKind(err, application.KindImmutable) {
			t.Fatalf("retire %q: %v", path, err)
		}
	}
}
