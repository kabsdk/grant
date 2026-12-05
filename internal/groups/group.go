package groups

import "time"

// Group is what LDAP, Authelia, and Linux see. Its name is unique everywhere
// and is also its LDAP name. Domain is the path of the domain that manages
// it; empty for the root domain.
type Group struct {
	ID          string
	Name        string
	Domain      string
	DisplayName string
	Description string
	Status      string
	Revision    int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// GIDNumber is the Linux GID; it never changes.
	GIDNumber int
	// Request settings: whether people can request the group, how many
	// approvals a request needs, and whether owners may add people directly.
	Requestable       bool
	ApprovalsRequired int
	DirectAdd         bool
	// Builtin marks g_iam_user, which can't be changed.
	Builtin bool
	// Protected marks g_ldap_reader: its name, domain and settings are
	// fixed, but its members change as usual.
	Protected bool
	// SelfServicePasswordReset is false when the group turns Forgot password
	// off for its members, so their mailbox alone can't set their password.
	// Only root owners change it.
	SelfServicePasswordReset bool
	// TimeLimit is the longest anyone may have the group directly or
	// through a request: 1w, 1m, 3m, 6m or 1y; empty for no limit.
	TimeLimit string
}

func (g Group) Active() bool { return g.Status == "active" }
