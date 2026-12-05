package postgres

import (
	"bytes"
	"context"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
)

// A gate stays shut while its check fails and says so once, then once more
// when the worker resumes.
func TestGatePausesAndResumesOnce(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	results := []error{nil, errSchemaNewer, errSchemaNewer, nil, nil}
	gate := &Gate{Name: "test worker", Check: func(context.Context) error {
		err := results[0]
		results = results[1:]
		return err
	}}
	var opened []bool
	for range 5 {
		opened = append(opened, gate.Open(context.Background()))
	}
	if want := []bool{true, false, false, true, true}; !slices.Equal(opened, want) {
		t.Fatalf("opened %v, want %v", opened, want)
	}
	if strings.Count(out.String(), "test worker paused: "+errSchemaNewer.Error()) != 1 || strings.Count(out.String(), "test worker resumed") != 1 {
		t.Fatalf("log:\n%s", out.String())
	}
}
