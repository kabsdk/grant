package application

import (
	"context"

	"grant/internal/change"
	"grant/internal/identity"
)

// mayReadPeople reports whether the actor may read people's email addresses
// and Linux accounts: those who manage people, and Grant itself.
// Everyone else who is signed in sees names and usernames, which requests
// and memberships show anyway.
func (s *Service) mayReadPeople(ctx context.Context) (bool, error) {
	actor := change.Actor(ctx)
	if actor == "" {
		source := change.Source(ctx)
		return source == "system" || source == "cli", nil
	}
	actions, err := permittedActions(ctx, s.pool, actor, RootScope())
	return actions[ActionManageUsers], err
}

// withhold clears a person's email address and Linux account unless the
// actor may read them or is that person. It reports whether it did.
func withhold(ctx context.Context, user *identity.User, may bool) bool {
	if may || user.Kind != UserKindPerson || user.ID == change.Actor(ctx) {
		return false
	}
	user.Email, user.UIDNumber, user.HomeDirectory, user.LoginShell, user.Withheld = "", 0, "", "", true
	return true
}
