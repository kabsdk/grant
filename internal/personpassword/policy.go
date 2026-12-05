// Package personpassword contains Grant's person-password input contract.
// It has no LDAP, browser, management or password-storage dependency.
package personpassword

import (
	"context"
	_ "embed"
	"errors"
	"strings"
	"unicode/utf8"

	"grant/internal/accountstate"
)

const DenylistRevision = "seclists-10k-913b32731749-grant2"

const MinimumLength = 8
const MaximumLength = 64

//go:embed common.txt
var common string

var denylist = func() map[string]bool {
	out := map[string]bool{}
	for _, value := range strings.Split(common, "\n") {
		if value != "" {
			out[strings.ToLower(value)] = true
		}
	}
	for _, value := range []string{"password1!", "password123!", "passwordpassword", "password123456789", "123456789012345", "1234567890123456", "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "correct horse battery staple"} {
		out[value] = true
	}
	return out
}()

// Common reports whether value is on the list of common passwords that
// people's passwords are checked against, ignoring case.
func Common(value string) bool { return denylist[strings.ToLower(value)] }

var ErrCurrent = errors.New("current directory password refused")
var ErrDrift = errors.New("effective person password policy differs")

var ErrInput = errors.New("person password input does not meet policy")
var ErrTooLong = errors.New("password must be no more than 64 characters")

type Policy struct {
	Revision                                                                    int64
	MinimumLength, MaximumLength, MaximumBytes, MaximumAgeSeconds, HistoryCount int
	DenylistRevision, ProjectionStatus                                          string
	// RequireMix asks for an uppercase and a lowercase letter and a digit;
	// RequireSpecial for a character other than those.
	RequireMix, RequireSpecial bool
	AppliedRevision            *int64
}

func Read(ctx context.Context, db accountstate.DB) (Policy, error) {
	var p Policy
	err := db.QueryRow(ctx, `SELECT revision,minimum_length,maximum_length,maximum_bytes,maximum_age_seconds,
		history_count,denylist_revision,projection_status,applied_revision,require_mix,require_special FROM person_password_policy`).Scan(
		&p.Revision, &p.MinimumLength, &p.MaximumLength, &p.MaximumBytes, &p.MaximumAgeSeconds, &p.HistoryCount,
		&p.DenylistRevision, &p.ProjectionStatus, &p.AppliedRevision, &p.RequireMix, &p.RequireSpecial)
	return p, err
}

func (p Policy) Ready() bool {
	return p.Projected() && p.DenylistRevision == DenylistRevision
}

// Projected reports whether LDAP holds this revision of the policy.
func (p Policy) Projected() bool {
	return p.ProjectionStatus == "applied" && p.AppliedRevision != nil && *p.AppliedRevision == p.Revision
}

// ValidCurrent imposes input bounds only: old values may predate today's policy.
func ValidCurrent(value string) bool {
	return value != "" && utf8.ValidString(value) && len(value) <= 4096 && utf8.RuneCountInString(value) <= 1024 && !strings.ContainsAny(value, "\x00\r\n")
}

func Validate(value, confirmation string, p Policy) error {
	n := utf8.RuneCountInString(value)
	if n > MaximumLength || n > p.MaximumLength || utf8.RuneCountInString(confirmation) > MaximumLength {
		return ErrTooLong
	}
	if !ValidCurrent(value) || n < MinimumLength || n < p.MinimumLength || n > p.MaximumLength || len(value) > p.MaximumBytes || value != confirmation || denylist[strings.ToLower(value)] {
		return ErrInput
	}
	var upper, lower, digit, special bool
	for _, r := range value {
		u, l, d := r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9'
		upper = upper || u
		lower = lower || l
		digit = digit || d
		special = special || r >= '!' && r <= '~' && !u && !l && !d
	}
	if p.RequireMix && (!upper || !lower || !digit) || p.RequireSpecial && !special {
		return ErrInput
	}
	return nil
}
