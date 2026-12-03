package accounts

import (
	"context"
	"testing"

	p "grant/internal/accountprotocol"
)

// My account applies internal/profile's name rules: names are stored in NFC,
// and invisible characters are refused before anything is saved.
func TestOwnProfileNamesAreNFCWithoutInvisibleCharacters(t *testing.T) {
	f := accountSetup(t, nil)
	ctx := context.Background()
	credential := f.login(t)
	account, err := f.service.OwnAccount(ctx, credential.Token)
	if err != nil {
		t.Fatal(err)
	}
	save := func(displayName, surname string) (*p.Profile, error) {
		return f.service.UpdateOwnProfile(ctx, credential.Token, p.ProfileUpdate{DisplayName: displayName, Surname: surname,
			ExpectedRevision: account.Profile.Revision, BrowserContext: f.browser(credential.CSRFToken)})
	}
	for _, refused := range [][2]string{
		{"Alice\u202eecilA", "Person"}, // right-to-left override
		{"Alice\u2066", "Person"},      // left-to-right isolate
		{"Al\u200bice", "Person"},      // zero-width space
		{"\ufeffAlice", "Person"},      // byte order mark
		{"Ali\u00adce", "Person"},      // soft hyphen
		{"Alice\U000e0041", "Person"},  // tag character
		{"Alice\ue000", "Person"},      // private use
		{"Alice\ufdd0", "Person"},      // unassigned
		{"Alice", "Per\u200dson"},      // zero-width joiner in the surname
		{"Alice", "Person\u202c"},      // direction control at the end of the surname
		{" Alice ", " \u3164 "},        // a Hangul filler, drawn as nothing
	} {
		if _, err := save(refused[0], refused[1]); err == nil {
			t.Fatalf("saved %+q %+q", refused[0], refused[1])
		} else {
			code(t, err, "invalid_request")
		}
	}
	var displayName, surname string
	var revision int64
	if err = f.pool.QueryRow(ctx, `SELECT display_name,surname,revision FROM users WHERE id=$1`, f.userID).Scan(&displayName, &surname, &revision); err != nil {
		t.Fatal(err)
	}
	if displayName != "Profile person" || surname != "Person" || revision != int64(account.Profile.Revision) {
		t.Fatalf("a refused name was saved: %+q %+q %d", displayName, surname, revision)
	}

	// "e" plus a combining acute accent is saved as the single letter.
	saved, err := save(" Jose\u0301 Nu\u0301n\u0303ez ", "Nu\u0301n\u0303ez")
	if err != nil {
		t.Fatal(err)
	}
	if saved.DisplayName != "Jos\u00e9 N\u00fa\u00f1ez" || saved.Surname != "N\u00fa\u00f1ez" {
		t.Fatalf("returned %+q %+q", saved.DisplayName, saved.Surname)
	}
	if err = f.pool.QueryRow(ctx, `SELECT display_name,surname FROM users WHERE id=$1`, f.userID).Scan(&displayName, &surname); err != nil {
		t.Fatal(err)
	}
	if displayName != "Jos\u00e9 N\u00fa\u00f1ez" || surname != "N\u00fa\u00f1ez" {
		t.Fatalf("stored %+q %+q", displayName, surname)
	}
	// The same name in its other Unicode form is no change.
	account.Profile.Revision = saved.Revision
	again, err := save("Jose\u0301 Nu\u0301n\u0303ez", "N\u00fa\u00f1ez")
	if err != nil || again.Revision != saved.Revision {
		t.Fatalf("an equivalent name changed the profile: %+v %v", again, err)
	}
	for _, name := range []string{"S\u00f8ren \u00c6rb\u00f8 \u00c5gaard", "\u0395\u03bb\u03ad\u03bd\u03b7", "\u5c71\u7530 \u592a\u90ce", "\u05d9\u05e2\u05dc \u05db\u05d4\u05df", "\u0645\u062d\u0645\u062f"} {
		if saved, err = save(name, name); err != nil || saved.DisplayName != name {
			t.Fatalf("ordinary name %q refused: %v", name, err)
		}
		account.Profile.Revision = saved.Revision
	}
}
