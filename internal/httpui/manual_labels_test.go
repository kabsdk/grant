package httpui

import (
	"html"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The manual and Grant's own messages send people to the UI by its words:
// "under System → Directory sync", "choose Add person". Each of those words
// must be ones Grant shows.
func TestQuotedUILabelsExist(t *testing.T) {
	// What Grant shows comes from its templates and the packages that
	// render pages, mail and history; every Go file may quote it.
	var product strings.Builder
	var messages []string
	ui := []string{"../../web/templates", "../../internal/httpui", "../../internal/accounthttp", "../../internal/accountmail", "../../internal/application"}
	for _, root := range []string{"../../web/templates", "../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") ||
				!(strings.HasSuffix(path, ".go") || strings.HasSuffix(path, ".html")) {
				return err
			}
			if strings.HasSuffix(path, ".go") {
				messages = append(messages, path)
			}
			for _, dir := range ui {
				if filepath.Dir(path) == filepath.Clean(dir) {
					body, err := os.ReadFile(path)
					product.WriteString(html.UnescapeString(string(body)))
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	shown := product.String()
	check := func(where, quote string) {
		t.Helper()
		for _, label := range strings.Split(quote, " → ") {
			label = strings.TrimSuffix(strings.TrimSpace(label), " …")
			if !strings.Contains(shown, label) && !strings.Contains(shown, strings.TrimSuffix(label, ".")) {
				t.Errorf("%s quotes %q; Grant shows no %q", where, quote, label)
			}
		}
	}

	manual, err := os.ReadFile("../../website/index.html")
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile(`\b(?:chooses?|press(?:es)?|unticks?|ticks?|says|shows?|clicks?|opens?|follow|under|as|marked)\s+<strong>([^<]+)</strong>`)
	for _, m := range quoted.FindAllStringSubmatch(string(manual), -1) {
		check("the manual", html.UnescapeString(m[1]))
	}
	for _, m := range regexp.MustCompile(`<strong>([^<]*→[^<]*)</strong>`).FindAllStringSubmatch(string(manual), -1) {
		check("the manual", html.UnescapeString(m[1]))
	}
	menuPath := regexp.MustCompile(`\b(?:System|Activity|People|Service accounts|Groups|Roles|Services|Domains|Requests) → [A-Z][A-Za-z]*(?: [a-z]+){0,2}`)
	for _, path := range messages {
		body, _ := os.ReadFile(path)
		for _, m := range menuPath.FindAllString(string(body), -1) {
			check(path, m)
		}
	}
}
