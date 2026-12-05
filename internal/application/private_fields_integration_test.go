package application_test

import (
	"context"
	"testing"

	"grant/internal/application"
	"grant/internal/change"
)

// People's email addresses and Linux accounts are for those who manage
// people, and for the person themselves; everyone else sees names.
func TestPeoplesDetailsAreForThoseWhoManagePeople(t *testing.T) {
	f := setup(t)
	app := application.NewWithPool(f.pool, change.PostgresRecorder{})
	admin := as(bootstrapApprover(t, f))
	alice, err := app.CreateUser(admin, application.CreateUser{Username: "alice", DisplayName: "Alice", Email: "alice@example.test"})
	mustAllow(t, "create alice", err)
	bob, err := app.CreateUser(admin, application.CreateUser{Username: "bob", DisplayName: "Bob", Email: "bob@example.test"})
	mustAllow(t, "create bob", err)
	asBob := as(bob.ID)

	read, err := app.GetUser(asBob, alice.ID)
	mustAllow(t, "bob reads alice", err)
	if !read.Withheld || read.Email != "" || read.UIDNumber != 0 || read.HomeDirectory != "" || read.LoginShell != "" || read.IsBreakGlass() {
		t.Errorf("bob reads alice: withheld %t, email %q, uid %d, break-glass %t", read.Withheld, read.Email, read.UIDNumber, read.IsBreakGlass())
	}
	own, err := app.GetUser(asBob, bob.ID)
	mustAllow(t, "bob reads himself", err)
	if own.Withheld || own.Email != "bob@example.test" || own.UIDNumber == 0 {
		t.Errorf("bob reads himself: withheld %t, email %q, uid %d", own.Withheld, own.Email, own.UIDNumber)
	}
	managed, err := app.GetUser(admin, alice.ID)
	mustAllow(t, "a root owner reads alice", err)
	if managed.Withheld || managed.Email != "alice@example.test" || managed.UIDNumber == 0 {
		t.Errorf("a root owner reads alice: withheld %t, email %q", managed.Withheld, managed.Email)
	}

	page, err := app.ListUsersPage(asBob, application.Page{Limit: 50})
	mustAllow(t, "bob lists users", err)
	for _, u := range page.Values {
		if u.ID == alice.ID && (!u.Withheld || u.Email != "") || u.ID == bob.ID && u.Withheld {
			t.Errorf("bob lists %s: withheld %t, email %q", u.Username, u.Withheld, u.Email)
		}
	}

	// Nor can they find people by an address.
	for _, c := range []struct {
		ctx   context.Context
		who   string
		finds bool
	}{{asBob, "bob", false}, {admin, "a root owner", true}} {
		people, err := app.ListPeople(c.ctx, application.ListFilter{Query: "alice@example.test", Limit: 10})
		mustAllow(t, c.who+" lists people", err)
		if (people.Total == 1) != c.finds || people.Emails != c.finds {
			t.Errorf("%s looks for alice's address on People: %d found, emails shown %t", c.who, people.Total, people.Emails)
		}
		for _, row := range people.Rows {
			if !c.finds && row.Email != "" {
				t.Errorf("%s sees %s's address on People", c.who, row.Username)
			}
		}
		hits, _, err := app.Search(c.ctx, "alice@example.test", 10)
		mustAllow(t, c.who+" searches", err)
		if (len(hits) > 0) != c.finds {
			t.Errorf("%s searches for alice's address: %d hits", c.who, len(hits))
		}
	}
}
