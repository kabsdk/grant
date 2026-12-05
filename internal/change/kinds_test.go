package change

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Every history kind the code that records history names is registered, so
// none is recorded without saying whose History it belongs in. Kinds are
// found as string literals shaped like one.
func TestEveryKindTheCodeNamesIsRegistered(t *testing.T) {
	shaped := regexp.MustCompile(`^[a-z][a-z_]*\.[a-z_]+$`)
	ids := map[string]string{"user_id": "u", "group_id": "g", "role_id": "r", "relationship_id": "x",
		"source_group_id": "g", "granted_group_id": "g", "source_role_id": "r"}
	seen := 0
	for _, root := range []string{"../application", "../accounts"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				literal, ok := n.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				kind, err := strconv.Unquote(literal.Value)
				if err != nil || !shaped.MatchString(kind) {
					return true
				}
				seen++
				if _, ok := genericKinds[kind]; ok || databaseKinds[kind] {
					return true
				}
				if _, err := NewEvent(kind, ids, time.Time{}); err != nil {
					t.Errorf("%s names %q, which is not a registered history kind", path, kind)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 100 {
		t.Fatalf("found only %d kinds; the search is broken", seen)
	}
}

// Kinds made at run time.
func TestDynamicKindsAreRegistered(t *testing.T) {
	for _, kind := range []string{"person_password.succeeded", "person_password.rejected", "person_password.not_sent",
		"person_password.uncertain", "builtin_login.failed", "ldap_login.failed", "oidc_login.failed"} {
		if _, ok := genericKinds[kind]; !ok {
			t.Errorf("%q is not registered", kind)
		}
	}
	if _, err := NewGenericEvent("nobody.registered_this", nil, time.Time{}); err == nil {
		t.Fatal("an unregistered kind was accepted")
	}
}
