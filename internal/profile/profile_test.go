package profile

import (
	"errors"
	"strings"
	"testing"
	"unicode"
)

func TestSingleLineUnicodeProfileRules(t *testing.T) {
	for _, value := range []string{"Person", "É 名", "O'Connor", "<script>display only</script>", strings.Repeat("é", 255)} {
		if DisplayName(value) != nil || Surname(value) != nil {
			t.Fatal("ordinary Unicode profile rejected")
		}
	}
	for _, value := range []string{"line\nfeed", "carriage\rreturn", "tab\tname", "nul\x00name", "escape\x1bname", "next\u0085line", "line\u2028separator", "paragraph\u2029separator", string([]byte{0xff}), strings.Repeat("a", 257)} {
		if !errors.Is(DisplayName(value), ErrText) || !errors.Is(Surname(value), ErrText) {
			t.Fatalf("invalid text accepted: %+q", value)
		}
	}
	if DisplayName("   ") == nil || DisplayName("") == nil || Surname("") != nil || Surname(strings.Repeat("a", 256)) == nil {
		t.Fatal("name required/length rules changed")
	}
}

// Names in everyday use, in many scripts, with no direction controls or
// zero-width characters. Each is checked as a command would: normalised, then
// checked.
func TestNamesInManyScriptsPass(t *testing.T) {
	for _, name := range []string{
		"José Ñúñez", "François Lefèvre-Dupré", "Zoë Brontë", "Łukasz Żółć", "Antonín Dvořák", "Nguyễn Thị Minh Khai",
		"Mary-Jane O’Neil", "Jean-Luc d'Artagnan",
		"Søren Kierkegaard", "Ærø Æbelø", "Åse Bjørnstad", "Jørgen Ærtebølle-Ågård",
		"Ελένη Παπαδοπούλου", "Дмитрий Шостакович", "Ђорђе Јовановић",
		"王小明", "山田 太郎", "山田\u3000太郎", "김민준", "葛\U000E0100飾 北斎",
		"محمد عبد الله", "عائشة", "יעל כהן", "שָׁלוֹם",
		"अर्जुन शर्मा", "สมชาย ใจดี", "ნინო ბერიძე", "Արամ Խաչատրյան", "Ana 🌻",
	} {
		normal := Normalize(name)
		if err := DisplayName(normal); err != nil {
			t.Errorf("display name %q refused: %v", name, err)
		}
		if err := Surname(normal); err != nil {
			t.Errorf("surname %q refused: %v", name, err)
		}
	}
}

// A decomposed letter is stored as the composed one, so the same name has one
// spelling. Unnormalised text is refused, which catches a command that
// forgot Normalize.
func TestNamesAreStoredInNFC(t *testing.T) {
	for decomposed, composed := range map[string]string{
		"Jose\u0301":              "Jos\u00e9",
		"Ange\u0300le":            "Ang\u00e8le",
		"S\u00f8ren A\u030ange":   "S\u00f8ren \u00c5nge",
		"\u212bngstr\u00f6m":      "\u00c5ngstr\u00f6m", // the Angstrom sign becomes A with a ring
		"\u1112\u1161\u11ab":      "\ud55c",             // conjoining jamo become one Hangul syllable
		"Nguye\u0302\u0303n":      "Nguy\u1ec5n",
		"\u00c5se Bj\u00f8rnstad": "\u00c5se Bj\u00f8rnstad", // already composed
	} {
		if got := Normalize(decomposed); got != composed {
			t.Errorf("Normalize(%q) = %q, want %q", decomposed, got, composed)
		}
		if DisplayName(Normalize(decomposed)) != nil || Surname(Normalize(decomposed)) != nil {
			t.Errorf("normalised %q refused", decomposed)
		}
		if decomposed != composed && (!errors.Is(DisplayName(decomposed), ErrText) || !errors.Is(Surname(decomposed), ErrText)) {
			t.Errorf("unnormalised %q accepted", decomposed)
		}
	}
	// Normalising can lengthen text; the limit applies to what is stored.
	if got := Normalize("\u0958"); got != "\u0915\u093c" {
		t.Fatalf("Normalize(U+0958) = %q", got)
	}
	if DisplayName(Normalize(strings.Repeat("\u0958", 128))) != nil || DisplayName(Normalize(strings.Repeat("\u0958", 129))) == nil {
		t.Fatal("length is not counted after normalising")
	}
}

func TestInvisibleCharactersAreRefused(t *testing.T) {
	for class, runes := range map[string][]rune{
		"direction controls": {'\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069', '\u200e', '\u200f', '\u061c'},
		"zero-width":         {'\u200b', '\u200c', '\u200d', '\u2060', '\u180e'},
		"byte order mark":    {'\ufeff'},
		"soft hyphen":        {'\u00ad'},
		"other format":       {'\u2061', '\u2064', '\ufff9', '\u0600', '\U0001d173'},
		"tags":               {'\U000e0001', '\U000e0020', '\U000e0041', '\U000e007f'},
		"private use":        {'\ue000', '\uf8ff', '\U000f0000', '\U000ffffd', '\U00100000', '\U0010fffd'},
		"unassigned":         {'\ufdd0', '\ufdef', '\ufffe', '\uffff', '\U0001fffe', '\U0010ffff', '\U000e0080'},
		"drawn as nothing":   {'\u3164', '\u115f', '\u1160', '\uffa0', '\u034f', '\u17b4'},
	} {
		for _, r := range runes {
			for _, value := range []string{string(r), "Alice" + string(r), string(r) + "Alice", "Al" + string(r) + "ice"} {
				value = Normalize(value)
				if !errors.Is(DisplayName(value), ErrInvisible) || !errors.Is(Surname(value), ErrInvisible) {
					t.Errorf("%s U+%04X accepted in %+q", class, r, value)
				}
			}
		}
	}
	// Every format and private-use character Go knows, not only the ones
	// above.
	for name, table := range map[string]*unicode.RangeTable{"Cf": unicode.Cf, "Co": unicode.Co} {
		count := 0
		for _, r16 := range table.R16 {
			for r := rune(r16.Lo); r <= rune(r16.Hi); r += rune(r16.Stride) {
				count += refused(t, name, r)
			}
		}
		for _, r32 := range table.R32 {
			for r := rune(r32.Lo); r <= rune(r32.Hi); r += rune(r32.Stride) {
				count += refused(t, name, r)
			}
		}
		if count == 0 {
			t.Fatalf("no %s characters checked", name)
		}
	}
	// A surrogate can't be in valid UTF-8, so its encoding is refused too.
	for _, value := range []string{"\xed\xa0\x80", "Alice\xed\xbf\xbf"} {
		if !errors.Is(DisplayName(value), ErrText) || !errors.Is(Surname(value), ErrText) {
			t.Errorf("encoded surrogate accepted in %+q", value)
		}
	}
}

func refused(t *testing.T, category string, r rune) int {
	t.Helper()
	value := Normalize("Alice" + string(r))
	if !errors.Is(DisplayName(value), ErrInvisible) || !errors.Is(Surname(value), ErrInvisible) {
		t.Errorf("%s U+%04X accepted", category, r)
	}
	return 1
}

// LDAP's mail, homeDirectory and loginShell are IA5: ASCII only.
func TestEmailAndPathAreASCII(t *testing.T) {
	for value, want := range map[string]bool{
		"alice@example.test": true, "a.b+tag@sub.example.test": true,
		"ålice@example.test": false, "alice@exämple.test": false, "Alice <alice@example.test>": false,
		"alice example@test": false, "alice": false, "": false, "\"a b\"@example.test": false,
	} {
		if got := Email(value); got != want {
			t.Errorf("Email(%q) = %v", value, got)
		}
	}
	for value, want := range map[string]bool{
		"/home/alice": true, "/home/a b": true, "/bin/bash": true,
		"home/alice": false, "/home/åse": false, "/home/a\nb": false, "/" + strings.Repeat("a", 255): false,
	} {
		if got := Path(value); got != want {
			t.Errorf("Path(%q) = %v", value, got)
		}
	}
}
