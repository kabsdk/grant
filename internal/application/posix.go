package application

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"grant/internal/profile"

	"github.com/jackc/pgx/v5"
)

// Grant is the only allocator of Linux UID and GID numbers. The counters live
// in PostgreSQL rather than on an LDAP server, so rebuilding a directory
// server cannot rewind them, and a number is never handed out twice.
const (
	DefaultPOSIXIDMinimum = 10000
	DefaultPOSIXIDMaximum = 59999

	posixIDLowest  = 1000
	posixIDHighest = 2147483646
	nobodyID       = 65534
)

// POSIXIDRange bounds the numbers Grant allocates. Numbers given explicitly,
// for example when importing existing accounts, may lie outside it.
type POSIXIDRange struct{ Minimum, Maximum int }

func (r POSIXIDRange) validate() error {
	if r.Minimum < posixIDLowest || r.Maximum > posixIDHighest || r.Minimum > r.Maximum {
		return fmt.Errorf("the UID/GID range must lie between %d and %d with the minimum not above the maximum", posixIDLowest, posixIDHighest)
	}
	if r.Minimum <= nobodyID && nobodyID <= r.Maximum {
		return fmt.Errorf("the UID/GID range must not contain %d (nobody)", nobodyID)
	}
	return nil
}

// SetPOSIXIDRange changes the range new UID and GID numbers come from.
func (s *Service) SetPOSIXIDRange(r POSIXIDRange) error {
	if err := r.validate(); err != nil {
		return err
	}
	s.posixRange = r
	return nil
}

// assignPOSIXID returns the explicit number when one is given, and otherwise
// the next number above every number ever used. kind is "uid" or "gid".
//
// Choosing a number is for moving an existing account or group to Grant with
// its file ownership intact. Numbers are shared by the whole installation
// and last forever, so only root owners choose one. Automatic numbers go on
// above a chosen number inside their range; one outside the range can never
// meet an automatic number and leaves the counter alone, or a single large
// number would end automatic numbering for everyone.
func (s *Service) assignPOSIXID(ctx context.Context, tx pgx.Tx, kind string, explicit int) (int, error) {
	if explicit != 0 {
		if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); IsKind(err, KindForbidden) {
			return 0, &AppError{Kind: KindForbidden, Field: kind + "_number", Message: fmt.Sprintf(
				"only a root owner may choose a %s number; leave it out and Grant gives the next free one", strings.ToUpper(kind))}
		} else if err != nil {
			return 0, err
		}
		_, err := tx.Exec(ctx, `UPDATE posix_id_counters SET last_value=GREATEST(last_value,$2::integer)
			WHERE kind=$1 AND $2::integer<=$3::integer`, kind, explicit, s.posixRange.Maximum)
		return explicit, err
	}
	var value int
	err := tx.QueryRow(ctx, `UPDATE posix_id_counters SET last_value=GREATEST(last_value+1,$2)
		WHERE kind=$1 RETURNING last_value`, kind, s.posixRange.Minimum).Scan(&value)
	if err != nil {
		return 0, err
	}
	if value > s.posixRange.Maximum {
		return 0, &AppError{Kind: KindConflict, Field: kind + "_number", Message: fmt.Sprintf(
			"no %s numbers are left in the range %d–%d", strings.ToUpper(kind), s.posixRange.Minimum, s.posixRange.Maximum)}
	}
	return value, nil
}

func validatePOSIXID(field string, value int) error {
	if value == 0 {
		return nil
	}
	if value < posixIDLowest || value > posixIDHighest || value == nobodyID {
		return &AppError{Kind: KindValidation, Field: field, Message: fmt.Sprintf(
			"%s must be between %d and %d and not %d", field, posixIDLowest, posixIDHighest, nobodyID)}
	}
	return nil
}

// Directory account defaults. People get a home directory and a shell;
// service accounts cannot log in.
const (
	UserKindPerson  = "person"
	UserKindService = "service"
)

func defaultHomeDirectory(kind, username string) string {
	if kind == UserKindService {
		return "/nonexistent"
	}
	return "/home/" + username
}

func defaultLoginShell(kind string) string {
	if kind == UserKindService {
		return "/sbin/nologin"
	}
	return "/bin/bash"
}

func validateUserKind(kind string) error {
	if kind != UserKindPerson && kind != UserKindService {
		return &AppError{Kind: KindValidation, Field: "kind", Message: "kind must be person or service"}
	}
	return nil
}

func validateAbsolutePath(field, value string) error {
	if !strings.HasPrefix(value, "/") || len(value) > 255 || strings.ContainsAny(value, "\x00\r\n") {
		return &AppError{Kind: KindValidation, Field: field, Message: field + " must be an absolute path of at most 255 characters"}
	}
	return nil
}

// invisibleNames is how management and the API explain profile.ErrInvisible.
const invisibleNames = " must not contain invisible characters, such as zero-width spaces, text direction controls or private-use characters"

// validateSurname and validatePersonDisplayName check a value that went
// through profile.Normalize, as normalizeCreateUser and PatchUser do.
func validateSurname(value string) error {
	if err := profile.Surname(value); errors.Is(err, profile.ErrInvisible) {
		return &AppError{Kind: KindValidation, Field: "surname", Message: "surname" + invisibleNames}
	} else if err != nil {
		return &AppError{Kind: KindValidation, Field: "surname", Message: "surname must be a single line of at most 255 characters"}
	}
	return nil
}

func validatePersonDisplayName(value string) error {
	if err := profile.DisplayName(value); errors.Is(err, profile.ErrInvisible) {
		return &AppError{Kind: KindValidation, Field: "display_name", Message: "display_name" + invisibleNames}
	} else if err != nil {
		return &AppError{Kind: KindValidation, Field: "display_name", Message: "display_name must be a nonempty single line of at most 256 characters"}
	}
	return nil
}
