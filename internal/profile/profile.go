// Package profile contains text rules shared by management and own-account
// commands. It has no authentication or directory dependencies.
package profile

import (
	"errors"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// ErrText means the text is empty where a value is required, too long, not
// UTF-8, more than one line, or contains control characters.
var ErrText = errors.New("invalid profile text")

// ErrInvisible means the text contains a character that isn't shown as
// itself: a format character, a private-use character or a code point
// Unicode hasn't assigned.
var ErrInvisible = errors.New("profile text contains invisible characters")

// Normalize returns value in Unicode NFC, the form Grant stores names in.
// "é" typed as "e" plus a combining accent and "é" typed as one character
// look the same, so they must be the same name: otherwise two people could
// have names that look identical but differ, and searches, LDAP filters and
// the applications that receive the name would treat them as different.
// Every command that saves a name calls Normalize before the rules below.
func Normalize(value string) string { return norm.NFC.String(value) }

func DisplayName(value string) error { return text(value, true, 256) }
func Surname(value string) error     { return text(value, false, 255) }

func text(value string, required bool, max int) error {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > max || required && strings.TrimSpace(value) == "" {
		return ErrText
	}
	// The rules check what will be stored, so a value has to be normalised
	// already. A command that forgot Normalize fails here instead of quietly
	// storing a second spelling of the same name.
	if !norm.NFC.IsNormalString(value) {
		return ErrText
	}
	for _, r := range value {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ErrText
		}
		if !visible(r) {
			return ErrInvisible
		}
	}
	return nil
}

// visible reports whether r may appear in a name. A display name becomes the
// person's LDAP cn, and sign-in passes it to every application as the OIDC
// name claim, so characters that aren't shown as themselves let one person
// look like another: a right-to-left override reverses what follows it,
// zero-width characters and soft hyphens make two different names look the
// same, and tag characters carry text nobody sees.
//
// The general categories split every code point, so allowing letters (L),
// marks (M), numbers (N), punctuation (P), symbols (S) and spaces (Zs)
// refuses exactly the rest: controls (Cc), format characters (Cf, which holds
// the direction controls U+202A-U+202E and U+2066-U+2069, zero-width
// characters, the byte order mark, the soft hyphen and the U+E0000 tag
// block), surrogates (Cs), private use (Co), unassigned code points (Cn) and
// the line and paragraph separators (Zl, Zp). Unassigned is as of the Unicode
// version Go was built with, so a character added since is refused until Go
// knows it.
//
// Other_Default_Ignorable_Code_Point adds the few letters and marks that are
// also drawn as nothing, such as the Hangul fillers (U+3164 is a known way to
// make a name look empty) and the combining grapheme joiner. Variation
// selectors stay allowed: they choose how a visible character is drawn, and
// Japanese names use the ideographic ones for the right form of a kanji.
func visible(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs) &&
		!unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// Email says whether value is a mailbox Grant can store, mail and write to
// LDAP: a plain address of printable ASCII, at most 254 characters. LDAP's
// mail attribute is IA5, so an internationalized address would leave the
// person without an entry.
func Email(value string) bool {
	if len(value) < 3 || len(value) > 254 || !strings.Contains(value, "@") {
		return false
	}
	for _, r := range value {
		if r <= ' ' || r > '~' || strings.ContainsRune(`<>"`, r) {
			return false
		}
	}
	a, err := mail.ParseAddress(value)
	return err == nil && a.Address == value && a.Name == ""
}

// Path says whether value is an absolute path LDAP's IA5 homeDirectory and
// loginShell can hold: printable ASCII, at most 255 characters.
func Path(value string) bool {
	if !strings.HasPrefix(value, "/") || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}
