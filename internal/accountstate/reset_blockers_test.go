package accountstate

import (
	"slices"
	"testing"
)

// One line per blocking group, naming every way the person gets it, in the
// words people read in My account, their email and management.
func TestDescribeResetBlockers(t *testing.T) {
	sys := ResetBlocker{GroupID: "1", GroupName: "g_sys_admin", GroupDisplayName: "System administrators"}
	direct, viaGroup, viaRole := sys, sys, sys
	direct.Via, direct.ViaName, direct.ViaDisplayName = ViaDirect, "g_sys_admin", "System administrators"
	viaGroup.Via, viaGroup.ViaName, viaGroup.ViaDisplayName = ViaGroup, "g_infra_admin", "Infrastructure administrators"
	viaRole.Via, viaRole.ViaName, viaRole.ViaDisplayName = ViaRole, "r_ops", "r_ops"
	audit := ResetBlocker{GroupID: "2", GroupName: "g_audit", GroupDisplayName: "g_audit", Via: ViaGroup, ViaName: "g_team", ViaDisplayName: "Team"}
	for _, c := range []struct {
		in   []ResetBlocker
		want []string
	}{
		{nil, nil},
		{[]ResetBlocker{viaGroup}, []string{"System administrators (g_sys_admin) — through Infrastructure administrators (g_infra_admin)"}},
		{[]ResetBlocker{direct, viaGroup, viaRole}, []string{"System administrators (g_sys_admin) — directly, through Infrastructure administrators (g_infra_admin) and through the role r_ops"}},
		{[]ResetBlocker{direct, audit}, []string{"System administrators (g_sys_admin) — directly", "g_audit — through Team (g_team)"}},
	} {
		if got := DescribeResetBlockers(c.in); !slices.Equal(got, c.want) {
			t.Errorf("DescribeResetBlockers(%v) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := BlockerGroupNames([]ResetBlocker{direct, viaGroup, audit}); got != "g_sys_admin,g_audit" {
		t.Errorf("BlockerGroupNames = %q", got)
	}
}
