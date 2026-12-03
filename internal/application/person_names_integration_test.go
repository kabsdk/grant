package application_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"grant/internal/application"
)

// Management and the API create and edit people through CreateUser and
// PatchUser, which apply internal/profile's rules: names are stored in NFC,
// and invisible characters are refused.
func TestPersonNamesAreNFCWithoutInvisibleCharacters(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	refused := func(err error, field string) {
		t.Helper()
		var appErr *application.AppError
		if !errors.As(err, &appErr) || appErr.Kind != application.KindValidation || appErr.Field != field || !strings.Contains(appErr.Message, "invisible characters") {
			t.Fatalf("got %v, want %s refused for invisible characters", err, field)
		}
	}
	for i, name := range []string{"Alice\u202eecilA", "Al\u200bice", "\ufeffAlice", "Ali\u00adce", "Alice\U000e0041", "Alice\ue000", "Alice\ufdd0", "\u3164"} {
		_, err := f.app.CreateUser(ctx, application.CreateUser{Username: "refused", DisplayName: name, Email: "refused@example.test"})
		refused(err, "display_name")
		_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "refused", DisplayName: "Refused", Surname: name, Email: "refused@example.test"})
		refused(err, "surname")
		if i == 0 {
			// The single-line rule keeps its own message.
			_, err = f.app.CreateUser(ctx, application.CreateUser{Username: "refused", DisplayName: "Two\nlines", Email: "refused@example.test"})
			var appErr *application.AppError
			if !errors.As(err, &appErr) || appErr.Field != "display_name" || !strings.Contains(appErr.Message, "single line") {
				t.Fatalf("two-line name: %v", err)
			}
		}
	}

	created, err := f.app.CreateUser(ctx, application.CreateUser{Username: "jose", DisplayName: " Jose\u0301 Nu\u0301n\u0303ez ", Surname: "Nu\u0301n\u0303ez", Email: "jose@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if created.DisplayName != "Jos\u00e9 N\u00fa\u00f1ez" || created.Surname != "N\u00fa\u00f1ez" {
		t.Fatalf("created %+q %+q", created.DisplayName, created.Surname)
	}
	stored := func() (string, string, int64) {
		t.Helper()
		var displayName, surname string
		var revision int64
		if err := f.pool.QueryRow(ctx, `SELECT display_name,surname,revision FROM users WHERE id=$1`, created.ID).Scan(&displayName, &surname, &revision); err != nil {
			t.Fatal(err)
		}
		return displayName, surname, revision
	}
	if displayName, surname, _ := stored(); displayName != created.DisplayName || surname != created.Surname {
		t.Fatalf("stored %+q %+q", displayName, surname)
	}

	// The same name in its other Unicode form is no change.
	decomposed := "Jose\u0301 Nu\u0301n\u0303ez"
	same, err := f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, DisplayName: &decomposed, ExpectedRevision: created.Revision})
	if err != nil || same.Revision != created.Revision {
		t.Fatalf("an equivalent name changed the person: %+v %v", same, err)
	}
	for _, name := range []string{"Bj\u00f8rn\u202e", "Bj\u00f8rn\u200d"} {
		_, err = f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, DisplayName: &name, ExpectedRevision: created.Revision})
		refused(err, "display_name")
		_, err = f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, Surname: &name, ExpectedRevision: created.Revision})
		refused(err, "surname")
	}
	angstrom := "\u212bse \u00c6rb\u00f8"
	edited, err := f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, DisplayName: &angstrom, Surname: &angstrom, ExpectedRevision: created.Revision})
	if err != nil || edited.DisplayName != "\u00c5se \u00c6rb\u00f8" || edited.Surname != "\u00c5se \u00c6rb\u00f8" {
		t.Fatalf("edited %+v %v", edited, err)
	}
	if displayName, surname, _ := stored(); displayName != "\u00c5se \u00c6rb\u00f8" || surname != "\u00c5se \u00c6rb\u00f8" {
		t.Fatalf("stored %+q %+q", displayName, surname)
	}
}

// A name saved before these rules stays until someone edits it, so it never
// blocks other changes to the person, such as the management form saving an
// email with every field sent back, or disabling them.
func TestOlderNamesDontBlockOtherChanges(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	created, err := f.app.CreateUser(ctx, application.CreateUser{Username: "legacy", DisplayName: "Legacy", Email: "legacy@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	legacy := "Leg\u200dacy"
	if _, err = f.pool.Exec(ctx, `UPDATE users SET display_name=$2,surname=$2 WHERE id=$1`, created.ID, legacy); err != nil {
		t.Fatal(err)
	}
	email := "legacy.new@example.test"
	edited, err := f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, DisplayName: &legacy, Surname: &legacy, Email: &email, ExpectedRevision: created.Revision})
	if err != nil || edited.Email != email || edited.DisplayName != legacy {
		t.Fatalf("email change with the saved name sent back: %+v %v", edited, err)
	}
	disabled := "disabled"
	if edited, err = f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, Status: &disabled, ExpectedRevision: edited.Revision}); err != nil || edited.Status != "disabled" {
		t.Fatalf("disable: %+v %v", edited, err)
	}
	// Changing the name applies the rules.
	other := "Leg\u200dacy B"
	if _, err = f.app.PatchUser(ctx, application.UserPatch{ID: created.ID, DisplayName: &other, ExpectedRevision: edited.Revision}); !application.IsKind(err, application.KindValidation) {
		t.Fatalf("new invisible name: %v", err)
	}
}
