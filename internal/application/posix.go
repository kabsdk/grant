package application

import (
	"context"
	"errors"
	"fmt"
	"slices"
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

// RaisePOSIXCounters moves the counters above the highest of uids and gids,
// numbers the directory holds, that lie in the range: after an older database
// is restored, numbers given out since are in the directory and on disk, and
// must not be given again. A number outside the range, such as a system
// account's, doesn't count. It returns those highest numbers and whether
// either counter moved.
func (s *Service) RaisePOSIXCounters(ctx context.Context, uids, gids []int) (uid, gid int, raised bool, err error) {
	highest := func(numbers []int) int {
		out := 0
		for _, n := range numbers {
			if n >= s.posixRange.Minimum && n <= s.posixRange.Maximum {
				out = max(out, n)
			}
		}
		return out
	}
	uid, gid = highest(uids), highest(gids)
	tag, err := s.pool.Exec(ctx, `UPDATE posix_id_counters counter SET last_value=highest.value
		FROM (VALUES('uid',$1::integer),('gid',$2::integer)) highest(kind,value)
		WHERE counter.kind=highest.kind AND highest.value>counter.last_value`, uid, gid)
	if err != nil {
		return uid, gid, false, databaseError(err, "UID and GID counters")
	}
	return uid, gid, tag.RowsAffected() > 0, nil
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

const (
	UserKindPerson  = "person"
	UserKindService = "service"

	// maxUsernameLength is the longest username validateUsername allows.
	maxUsernameLength = 31
)

// defaultReservedUsernames are the system accounts of Debian's base-passwd
// and Fedora's setup package that Grant's username rule allows (www-data and
// the like have hyphens), and those of the daemons that read directory
// logins. A directory account by one of these names would meet a local
// account on every machine. grant.yaml's reserved_usernames adds to them.
var defaultReservedUsernames = []string{
	"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "backup", "list",
	"irc", "nobody", "adm", "shutdown", "halt", "operator", "ftp",
	"sshd", "sssd", "nscd", "nslcd", "dbus", "messagebus", "polkitd", "chrony", "tss",
}

// SetReservedUsernames refuses these names, besides the system accounts,
// for new people and service accounts. Existing accounts keep their names.
func (s *Service) SetReservedUsernames(names []string) {
	reserved := map[string]bool{}
	for _, name := range append(slices.Clone(defaultReservedUsernames), names...) {
		reserved[strings.ToLower(strings.TrimSpace(name))] = true
	}
	s.reservedUsernames = reserved
}

// usernameFree refuses a reserved name for a new account.
func (s *Service) usernameFree(username string) error {
	if s.reservedUsernames[username] {
		return &AppError{Kind: KindValidation, Field: "username", Message: "username " + username +
			" is reserved: machines have a local account by that name"}
	}
	return nil
}

// POSIXDefaults are a new account's home directory and shell when nobody
// chooses them. People get a home under HomeBase and Shell; service accounts
// have no home and can't log in. Existing accounts keep theirs.
type POSIXDefaults struct{ HomeBase, Shell, ServiceShell string }

// DefaultPOSIXDefaults are what grant.yaml's posix_defaults start from.
func DefaultPOSIXDefaults() POSIXDefaults {
	return POSIXDefaults{HomeBase: "/home", Shell: "/bin/bash", ServiceShell: "/sbin/nologin"}
}

// SetPOSIXDefaults changes the home base and shells new accounts get.
func (s *Service) SetPOSIXDefaults(d POSIXDefaults) error {
	d.HomeBase = strings.TrimRight(d.HomeBase, "/")
	// The longest username's home must still fit.
	if !profile.Path(d.HomeBase + "/" + strings.Repeat("a", maxUsernameLength)) {
		return fmt.Errorf("home_base must be an absolute path of at most %d ASCII characters", 254-maxUsernameLength)
	}
	for _, v := range []struct{ field, value string }{{"shell", d.Shell}, {"service_shell", d.ServiceShell}} {
		if !profile.Path(v.value) {
			return fmt.Errorf("%s must be an absolute path of at most 255 ASCII characters", v.field)
		}
	}
	s.posixDefaults = d
	return nil
}

// POSIXDefaults are the home base and shells new accounts get.
func (s *Service) POSIXDefaults() POSIXDefaults { return s.posixDefaults }

// Home is the home directory a new account gets.
func (d POSIXDefaults) Home(kind, username string) string {
	if kind == UserKindService {
		return "/nonexistent"
	}
	return d.HomeBase + "/" + username
}

// serviceShellAllowed lets only root owners give a service account another
// shell than service_shell: with one, its password, which its domain's
// owners can read, signs in to the machines that take directory logins.
func (s *Service) serviceShellAllowed(ctx context.Context, tx pgx.Tx, shell string) error {
	if shell == s.posixDefaults.ServiceShell {
		return nil
	}
	err := authorize(ctx, tx, ActionAdministerSystem, RootScope())
	if IsKind(err, KindForbidden) {
		return &AppError{Kind: KindForbidden, Field: "login_shell", Message: fmt.Sprintf(
			"only a root owner may give a service account a login shell other than %s", s.posixDefaults.ServiceShell)}
	}
	return err
}

// LoginShell is the shell a new account gets.
func (d POSIXDefaults) LoginShell(kind string) string {
	if kind == UserKindService {
		return d.ServiceShell
	}
	return d.Shell
}

func validateUserKind(kind string) error {
	if kind != UserKindPerson && kind != UserKindService {
		return &AppError{Kind: KindValidation, Field: "kind", Message: "kind must be person or service"}
	}
	return nil
}

func validateAbsolutePath(field, value string) error {
	if !profile.Path(value) {
		return &AppError{Kind: KindValidation, Field: field, Message: field + " must be an absolute path of at most 255 ASCII characters"}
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
