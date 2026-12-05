package roles

import "time"

// Role is a bundle of groups. Its name is unique everywhere. Domain is the
// path of the domain that manages it; empty for the root domain.
type Role struct {
	ID          string
	Name        string
	Domain      string
	DisplayName string
	Description string
	Status      string
	Revision    int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
	// Request settings, as on groups.
	Requestable       bool
	ApprovalsRequired int
	DirectAdd         bool
	// Builtin marks r_iam_user, which every user has and can't be changed.
	Builtin bool
	// TimeLimit is as on groups.
	TimeLimit string
}

func (r Role) Active() bool { return r.Status == "active" }
