package application

import "testing"

// The notice after a decision says what it did, and says the requester is
// told why only when they are.
func TestDecidedNoticeSaysWhatTheDecisionDid(t *testing.T) {
	for _, c := range []struct {
		notice DecidedNotice
		want   string
	}{
		{DecidedNotice{Status: "approved", Subject: "Bob Holm", Target: "Jenkins viewer", EndsOn: "4 Nov 2026"}, "Approved. Bob Holm has Jenkins viewer until 4 Nov 2026."},
		{DecidedNotice{Status: "approved", Subject: "Bob Holm", Target: "Jenkins viewer", EndsOn: "4 Nov 2026", Keep: true}, "Approved. Bob Holm keeps Jenkins viewer until 4 Nov 2026."},
		{DecidedNotice{Status: "approved", Subject: "Bob Holm", Target: "Jenkins viewer"}, "Approved. Bob Holm has Jenkins viewer now, with no end."},
		{DecidedNotice{Status: "rejected", Subject: "Bob Holm", Requester: "Erin Lund", Told: true}, "Rejected. Erin Lund is told why."},
		{DecidedNotice{Status: "rejected", Subject: "Bob Holm", Requester: "Erin Lund"}, "Rejected."},
		{DecidedNotice{Status: "pending", StillNeeds: 1}, "Approved. It still needs 1 more approval."},
		{DecidedNotice{Status: "pending", StillNeeds: 2}, "Approved. It still needs 2 more approvals."},
	} {
		if got := c.notice.String(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.notice, got, c.want)
		}
	}
}
