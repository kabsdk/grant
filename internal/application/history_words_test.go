package application

import (
	"strings"
	"testing"

	"grant/internal/change"
)

// History shows a sentence for every kind of entry, never its raw name.
func TestEveryHistoryKindHasWords(t *testing.T) {
	kinds := change.GenericKinds()
	for _, resource := range []string{"user", "group", "role"} {
		for _, action := range []string{"created", "updated", "active", "disabled", "retired", "restored"} {
			kinds = append(kinds, resource+"."+action)
		}
	}
	for _, relationship := range []string{"membership", "role_assignment", "group_grant", "role_group_grant"} {
		kinds = append(kinds, relationship+".added", relationship+".removed")
	}
	kinds = append(kinds, "membership.expired", "role_assignment.expired")
	// Database triggers write these.
	kinds = append(kinds, "account_enrollment.ended", "account_recovery.ended")
	for _, kind := range kinds {
		if got := describeHistoryEvent(HistoryEvent{EventType: kind}); got == strings.ReplaceAll(kind, "_", " ")+"." {
			t.Errorf("%s has no words", kind)
		}
	}
}
