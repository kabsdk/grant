package application

import "testing"

// A request's page says its history in words, without the IDs and
// technical names Management's history carries.
func TestRequestStepsAreWords(t *testing.T) {
	for _, c := range []struct {
		kind    string
		details map[string]string
		want    string
	}{
		{"access_request.created", map[string]string{"duration": "3m"}, "Asked for it for 3 months."},
		{"access_request.created", map[string]string{"duration": "1m", "keep_longer": "true"}, "Asked to keep it longer, for 1 month from approval."},
		{"approval_decision.recorded", map[string]string{"decision": "approve", "duration": "1m", "asked": "3m"}, "Approved it for 1 month; asked for 3 months."},
		{"approval_decision.recorded", map[string]string{"decision": "reject", "reason": "Use the team account."}, "Rejected it: Use the team account."},
		{"access_request.approved", map[string]string{"ends_on": "2027-03-04"}, "Access given until 4 Mar 2027."},
		{"access_request.approved", map[string]string{"ends_on": ""}, "Access given with no end."},
		{"access_request.rejected", map[string]string{"access_request_id": "00000000-0000-7000-8000-000000000001"}, "Rejected."},
		{"access_request.cancelled", map[string]string{"reason": "withdrawn"}, "Withdrawn."},
		{"access_request.cancelled", map[string]string{"reason": "cancelled"}, "Cancelled."},
		{"role_assignment.added", map[string]string{"ends_on": "2027-03-04", "relationship_id": "00000000-0000-7000-8000-000000000002"}, "Given until 4 Mar 2027."},
		{"membership.end_changed", map[string]string{"ends_on": "2027-06-01"}, "Last day moved to 1 Jun 2027."},
	} {
		if got := RequestStep(HistoryEvent{EventType: c.kind, Details: c.details, Summary: "summary"}); got != c.want {
			t.Errorf("%s %v: %q, want %q", c.kind, c.details, got, c.want)
		}
	}
}
