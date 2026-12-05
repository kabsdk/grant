package application

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"grant/internal/accountstate"
	"grant/internal/change"
	"grant/internal/groups"
	"grant/internal/identity"
	"grant/internal/profile"
	"grant/internal/roles"

	"github.com/jackc/pgx/v5"
)

// Users, groups, and roles: creating them, changing them, moving them between
// domains, and switching them off, retiring, and restoring them.
//
// A disabled user, group, or role gives no access but keeps its members. A
// retired one loses its members and links; restoring it brings back the same
// name and number, empty. Names and numbers are never reused.

type CreateUser struct {
	Username, DisplayName, Email string
	// Domain is the path of a service account's domain, empty for the root
	// domain. People don't belong to a domain.
	Domain string
	// Kind is person (the default) or service. UIDNumber is allocated when
	// zero; HomeDirectory and LoginShell default by kind when empty.
	Kind, Surname               string
	UIDNumber                   int
	HomeDirectory, LoginShell   string
	IdempotencyKey, RequestHash string
	// SendPasswordLink emails a new person a link to set their password,
	// queued in the creation transaction. Grant never emails a new person
	// otherwise, so creating people from a script or a backup sends nothing.
	SendPasswordLink bool
}

type CreateGroup struct {
	Name, Domain, DisplayName, Description string
	// GIDNumber is allocated when zero.
	GIDNumber int
	// Requests is how people get it; nil leaves the defaults: requestable,
	// one approval, and direct adds.
	Requests                    *RequestSettings
	IdempotencyKey, RequestHash string
}

type CreateRole struct {
	Name, Domain, DisplayName, Description string
	Requests                               *RequestSettings
	IdempotencyKey, RequestHash            string
}

// RequestSettings say whether people may ask for a group or role, how many
// approvals a request needs, whether owners may add members directly, and
// the time limit, empty for none.
type RequestSettings struct {
	Requestable, DirectAdd bool
	ApprovalsRequired      int
	TimeLimit              string
}

// requestSettings are the settings a create stores.
func requestSettings(given *RequestSettings) (RequestSettings, error) {
	if given == nil {
		return RequestSettings{Requestable: true, DirectAdd: true, ApprovalsRequired: 1}, nil
	}
	if err := validateTimeLimit(given.TimeLimit); err != nil {
		return *given, err
	}
	return *given, validateSettings(given.ApprovalsRequired)
}

// UserPatch changes the given fields of a user found by ID, or by username
// when ID is empty. The API's PATCH and the UI's forms share it.
type UserPatch struct {
	ID, Username     string
	DisplayName      *string
	Email            *string
	Surname          *string
	HomeDirectory    *string
	LoginShell       *string
	Status           *string
	Domain           *string
	ExpectedRevision int64
}

// GroupPatch changes a group found by ID, or by name when ID is empty.
type GroupPatch struct {
	ID, Name          string
	DisplayName       *string
	Description       *string
	Status            *string
	Domain            *string
	Requestable       *bool
	ApprovalsRequired *int
	DirectAdd         *bool
	// SelfServicePasswordReset turns Forgot password on or off for the
	// group's members. Only root owners change it.
	SelfServicePasswordReset *bool
	// TimeLimit is one of TimeLimits, or empty for none. A shorter limit
	// moves the end of longer direct memberships to the new limit.
	TimeLimit        *string
	ExpectedRevision int64
}

// RolePatch is GroupPatch for roles.
type RolePatch struct {
	ID, Name          string
	DisplayName       *string
	Description       *string
	Status            *string
	Domain            *string
	Requestable       *bool
	ApprovalsRequired *int
	DirectAdd         *bool
	TimeLimit         *string
	ExpectedRevision  int64
}

const userColumns = `id::text,username,display_name,email,status,revision,created_at,updated_at,kind,surname,COALESCE(uid_number,0),home_directory,login_shell,
	COALESCE((SELECT path FROM domains WHERE domains.id=users.domain_id),'')`

func userTargets(u *identity.User) []any {
	return []any{&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Status, &u.Revision, &u.CreatedAt, &u.UpdatedAt,
		&u.Kind, &u.Surname, &u.UIDNumber, &u.HomeDirectory, &u.LoginShell, &u.Domain}
}

const groupColumns = `grp.id::text,grp.name,(SELECT path FROM domains WHERE domains.id=grp.domain_id),grp.display_name,grp.description,
	grp.status,grp.revision,grp.created_at,grp.updated_at,grp.gid_number,grp.requestable,grp.approvals_required,grp.direct_add,grp.builtin,grp.protected,
	grp.self_service_password_reset,COALESCE(grp.time_limit,'')`

func groupTargets(g *groups.Group) []any {
	return []any{&g.ID, &g.Name, &g.Domain, &g.DisplayName, &g.Description, &g.Status, &g.Revision, &g.CreatedAt, &g.UpdatedAt,
		&g.GIDNumber, &g.Requestable, &g.ApprovalsRequired, &g.DirectAdd, &g.Builtin, &g.Protected, &g.SelfServicePasswordReset, &g.TimeLimit}
}

const roleColumns = `role.id::text,role.name,(SELECT path FROM domains WHERE domains.id=role.domain_id),role.display_name,role.description,
	role.status,role.revision,role.created_at,role.updated_at,role.requestable,role.approvals_required,role.direct_add,role.builtin,
	COALESCE(role.time_limit,'')`

func roleTargets(r *roles.Role) []any {
	return []any{&r.ID, &r.Name, &r.Domain, &r.DisplayName, &r.Description, &r.Status, &r.Revision, &r.CreatedAt, &r.UpdatedAt,
		&r.Requestable, &r.ApprovalsRequired, &r.DirectAdd, &r.Builtin, &r.TimeLimit}
}

func normalizeCreateUser(cmd CreateUser) CreateUser {
	cmd.DisplayName, cmd.Email, cmd.Surname = profile.Normalize(clean(cmd.DisplayName)), clean(cmd.Email), profile.Normalize(clean(cmd.Surname))
	cmd.HomeDirectory, cmd.LoginShell = clean(cmd.HomeDirectory), clean(cmd.LoginShell)
	if cmd.Kind = clean(cmd.Kind); cmd.Kind == "" {
		cmd.Kind = UserKindPerson
	}
	return cmd
}

func validateCreateUser(cmd CreateUser) error {
	if err := validateUsername(cmd.Username); err != nil {
		return err
	}
	if err := validatePersonDisplayName(cmd.DisplayName); err != nil {
		return err
	}
	if err := validateEmail(cmd.Email); err != nil {
		return err
	}
	if err := validateUserKind(cmd.Kind); err != nil {
		return err
	}
	switch cmd.Kind {
	case UserKindPerson:
		if cmd.Email == "" {
			return &AppError{Kind: KindValidation, Field: "email", Message: "a person needs an email address"}
		}
	case UserKindService:
		if cmd.Email != "" {
			return &AppError{Kind: KindValidation, Field: "email", Message: "a service account cannot have an email address"}
		}
		if cmd.SendPasswordLink {
			return &AppError{Kind: KindValidation, Field: "send_password_link", Message: "only people get a link to set a password"}
		}
	}
	if err := validateSurname(cmd.Surname); err != nil {
		return err
	}
	if err := validatePOSIXID("uid_number", cmd.UIDNumber); err != nil {
		return err
	}
	if err := validateDomainPath("domain", cmd.Domain, true); err != nil {
		return err
	}
	if cmd.Kind == UserKindPerson && cmd.Domain != "" {
		return personWithoutDomain()
	}
	return validateAccountPaths(cmd.HomeDirectory, cmd.LoginShell)
}

func personWithoutDomain() error {
	return &AppError{Kind: KindValidation, Field: "domain", Message: "people don't belong to a domain; only service accounts do"}
}

// validateAccountPaths checks optional home directory and shell values.
func validateAccountPaths(home, shell string) error {
	if home != "" {
		if err := validateAbsolutePath("home_directory", home); err != nil {
			return err
		}
	}
	if shell != "" {
		return validateAbsolutePath("login_shell", shell)
	}
	return nil
}

func validateEmail(value string) error {
	if value == "" {
		return nil
	}
	if !profile.Email(value) {
		return &AppError{Kind: KindValidation, Field: "email", Message: "email must be a plain address in ASCII letters, digits and symbols"}
	}
	return nil
}

func validateCatalogCreate(kind, name, domain, displayName string) error {
	if err := validateTypedName("name", name, kind); err != nil {
		return err
	}
	if err := validateDomainPath("domain", domain, true); err != nil {
		return err
	}
	return required("display_name", displayName)
}

// insertUser adds a validated user and gives it a UID number. People are
// managed from the root. A service account is managed by the owners above its
// required domain.
func (s *Service) insertUser(ctx context.Context, tx pgx.Tx, cmd CreateUser) (identity.User, error) {
	var user identity.User
	var domainID *string
	if cmd.Kind == UserKindService {
		domain, err := resolvePlacement(ctx, tx, cmd.Domain)
		if err != nil {
			return user, err
		}
		if err := authorize(ctx, tx, ActionManageUsers, Scope{DomainID: domain.ID}); err != nil {
			return user, err
		}
		domainID = &domain.ID
	} else if err := authorize(ctx, tx, ActionManageUsers, RootScope()); err != nil {
		return user, err
	} else if err := emailFree(ctx, tx, cmd.Email, ""); err != nil {
		return user, err
	}
	uid, err := s.assignPOSIXID(ctx, tx, "uid", cmd.UIDNumber)
	if err != nil {
		return user, err
	}
	home, shell := cmd.HomeDirectory, cmd.LoginShell
	if home == "" {
		home = s.posixDefaults.Home(cmd.Kind, cmd.Username)
	}
	if shell == "" {
		shell = s.posixDefaults.LoginShell(cmd.Kind)
	}
	if cmd.Kind == UserKindService {
		if err := s.serviceShellAllowed(ctx, tx, shell); err != nil {
			return user, err
		}
	}
	err = tx.QueryRow(ctx, `INSERT INTO users (username,display_name,email,kind,surname,uid_number,home_directory,login_shell,domain_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+userColumns,
		cmd.Username, cmd.DisplayName, cmd.Email, cmd.Kind, cmd.Surname, uid, home, shell, domainID).Scan(userTargets(&user)...)
	if err != nil {
		return user, databaseError(err, "user "+cmd.Username)
	}
	return user, nil
}

// emailFree refuses an address that a person other than userID has
// confirmed. An unconfirmed address doesn't count, so nobody can block its
// owner by typing it in first.
func emailFree(ctx context.Context, tx pgx.Tx, email, userID string) error {
	var taken bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_security_state
		WHERE verified_email=lower($1) AND user_id IS DISTINCT FROM NULLIF($2,'')::uuid)`, email, userID).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return &AppError{Kind: KindDuplicate, Field: "email", Message: "another person has confirmed that email address"}
	}
	return nil
}

func (s *Service) CreateUser(ctx context.Context, cmd CreateUser) (identity.User, error) {
	cmd = normalizeCreateUser(cmd)
	if err := validateCreateUser(cmd); err != nil {
		return identity.User{}, err
	}
	if err := s.usernameFree(cmd.Username); err != nil {
		return identity.User{}, err
	}
	var user identity.User
	err := s.transact(ctx, func(tx pgx.Tx) error {
		snapshot, replayed, err := s.claimCreate(ctx, tx, "users", cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if replayed {
			// People aren't in a domain: they are managed at the root.
			domain := ""
			if cmd.Kind == UserKindService {
				domain = cmd.Domain
			}
			if err := authorizeReplay(ctx, tx, ActionManageUsers, domain); err != nil {
				return err
			}
			return json.Unmarshal(snapshot, &user)
		}
		if user, err = s.insertUser(ctx, tx, cmd); err != nil {
			return err
		}
		if err := s.finishCreate(ctx, tx, "users", cmd.IdempotencyKey, cmd.RequestHash, user.ID, user); err != nil {
			return err
		}
		if err := s.record(ctx, tx, "user.created", map[string]string{"user_id": user.ID}); err != nil {
			return err
		}
		// A new service account gets its first password with it. Without a
		// key it starts with none, like an imported account.
		if user.Kind == UserKindService && s.passwordCipher != nil {
			return s.addPendingPassword(ctx, tx, user.ID)
		}
		if cmd.SendPasswordLink {
			if s.personOnboarding == nil {
				return &AppError{Kind: KindUnavailable, Message: "set-password emails are not enabled"}
			}
			// Only a group that every person gets, through r_iam_user,
			// can turn self-service reset off for someone this new.
			if err := refuseEmailedReset(ctx, tx, user.ID, user.Username); err != nil {
				return err
			}
			if err := s.personOnboarding.QueueNewPersonInvitation(ctx, tx, user.ID); err != nil {
				return &AppError{Kind: KindUnavailable, Message: "The set-password email could not be queued. Try creating the person again."}
			}
		}
		return nil
	})
	return user, err
}

// insertGroup adds a validated group and gives it a GID number. The caller
// records the audit event.
func (s *Service) insertGroup(ctx context.Context, tx pgx.Tx, cmd CreateGroup) (groups.Group, error) {
	var group groups.Group
	domain, err := resolvePlacement(ctx, tx, cmd.Domain)
	if err != nil {
		return group, err
	}
	if err := authorize(ctx, tx, ActionManageCatalog, Scope{DomainID: domain.ID}); err != nil {
		return group, err
	}
	gid, err := s.assignPOSIXID(ctx, tx, "gid", cmd.GIDNumber)
	if err != nil {
		return group, err
	}
	settings, err := requestSettings(cmd.Requests)
	if err != nil {
		return group, err
	}
	err = tx.QueryRow(ctx, `WITH grp AS (INSERT INTO groups (name,domain_id,display_name,description,gid_number,requestable,approvals_required,direct_add,time_limit)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,'')) RETURNING *) SELECT `+groupColumns+` FROM grp`,
		cmd.Name, domain.ID, cmd.DisplayName, cmd.Description, gid, settings.Requestable, settings.ApprovalsRequired, settings.DirectAdd,
		settings.TimeLimit).Scan(groupTargets(&group)...)
	if err != nil {
		return group, databaseError(err, "group "+cmd.Name)
	}
	return group, nil
}

func (s *Service) CreateGroup(ctx context.Context, cmd CreateGroup) (groups.Group, error) {
	cmd.DisplayName, cmd.Description = clean(cmd.DisplayName), clean(cmd.Description)
	if err := validateCatalogCreate("group", cmd.Name, cmd.Domain, cmd.DisplayName); err != nil {
		return groups.Group{}, err
	}
	if err := validatePOSIXID("gid_number", cmd.GIDNumber); err != nil {
		return groups.Group{}, err
	}
	var group groups.Group
	err := s.transact(ctx, func(tx pgx.Tx) error {
		snapshot, replayed, err := s.claimCreate(ctx, tx, "groups", cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if replayed {
			if err := authorizeReplay(ctx, tx, ActionManageCatalog, cmd.Domain); err != nil {
				return err
			}
			return json.Unmarshal(snapshot, &group)
		}
		if group, err = s.insertGroup(ctx, tx, cmd); err != nil {
			return err
		}
		if err := s.finishCreate(ctx, tx, "groups", cmd.IdempotencyKey, cmd.RequestHash, group.ID, group); err != nil {
			return err
		}
		return s.record(ctx, tx, "group.created", map[string]string{"group_id": group.ID})
	})
	return group, err
}

func (s *Service) CreateRole(ctx context.Context, cmd CreateRole) (roles.Role, error) {
	cmd.DisplayName, cmd.Description = clean(cmd.DisplayName), clean(cmd.Description)
	if err := validateCatalogCreate("role", cmd.Name, cmd.Domain, cmd.DisplayName); err != nil {
		return roles.Role{}, err
	}
	var role roles.Role
	err := s.transact(ctx, func(tx pgx.Tx) error {
		snapshot, replayed, err := s.claimCreate(ctx, tx, "roles", cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if replayed {
			if err := authorizeReplay(ctx, tx, ActionManageCatalog, cmd.Domain); err != nil {
				return err
			}
			return json.Unmarshal(snapshot, &role)
		}
		domain, err := resolvePlacement(ctx, tx, cmd.Domain)
		if err != nil {
			return err
		}
		if err := authorize(ctx, tx, ActionManageCatalog, Scope{DomainID: domain.ID}); err != nil {
			return err
		}
		settings, err := requestSettings(cmd.Requests)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `WITH role AS (INSERT INTO roles (name,domain_id,display_name,description,requestable,approvals_required,direct_add,time_limit)
			VALUES ($1,$2,$3,$4,$5,$6,$7,NULLIF($8,'')) RETURNING *) SELECT `+roleColumns+` FROM role`,
			cmd.Name, domain.ID, cmd.DisplayName, cmd.Description, settings.Requestable, settings.ApprovalsRequired, settings.DirectAdd,
			settings.TimeLimit).Scan(roleTargets(&role)...)
		if err != nil {
			return databaseError(err, "role "+cmd.Name)
		}
		if err := s.finishCreate(ctx, tx, "roles", cmd.IdempotencyKey, cmd.RequestHash, role.ID, role); err != nil {
			return err
		}
		return s.record(ctx, tx, "role.created", map[string]string{"role_id": role.ID})
	})
	return role, err
}

// moveTo checks that the acting user may put an object into the domain at
// path, and returns its ID.
func moveTo(ctx context.Context, tx pgx.Tx, action, path string) (string, error) {
	domain, err := resolvePlacement(ctx, tx, path)
	if err != nil {
		return "", err
	}
	return domain.ID, authorize(ctx, tx, action, Scope{DomainID: domain.ID})
}

// noteChange records a changed field in an update's history: its new value
// under its name, the old one under previous_ and its name, and its name in
// changed. Nothing secret goes through here; the private fields a person's
// history keeps from those who don't manage them are in privateFields.
func noteChange(data map[string]string, field, before, after string) {
	if before == after {
		return
	}
	if data["changed"] != "" {
		data["changed"] += ","
	}
	data["changed"] += field
	data[field], data["previous_"+field] = after, before
}

// noteSettings records the request settings a group or role changed.
func noteSettings(data map[string]string, before, after settingsNote) {
	noteChange(data, "requestable", strconv.FormatBool(before.requestable), strconv.FormatBool(after.requestable))
	noteChange(data, "approvals_required", strconv.Itoa(before.approvals), strconv.Itoa(after.approvals))
	noteChange(data, "direct_add", strconv.FormatBool(before.directAdd), strconv.FormatBool(after.directAdd))
}

type settingsNote struct {
	requestable, directAdd bool
	approvals              int
}

func statusEvent(kind, before, after string) string {
	switch {
	case before == after:
		return kind + ".updated"
	case before == "retired" && after == "active":
		return kind + ".restored"
	default:
		return kind + "." + after
	}
}

func (s *Service) PatchUser(ctx context.Context, cmd UserPatch) (identity.User, error) {
	where, key := "id=$1", cmd.ID
	if cmd.ID == "" {
		if err := validateMachineName("username", cmd.Username); err != nil {
			return identity.User{}, err
		}
		where, key = "username=$1", cmd.Username
	}
	var out identity.User
	err := s.transact(ctx, func(tx pgx.Tx) error {
		// Resolve an immutable ID without a row lock, then take the shared
		// writer-exclusion namespace before locking the user. Profile-only
		// saves keep their existing row/revision transaction.
		if cmd.Email != nil || cmd.Status != nil {
			var userID string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE `+where, key).Scan(&userID); err != nil {
				return databaseError(scanNotFound(err, "user"), "user")
			}
			if err := accountstate.LockUsers(ctx, tx, userID); err != nil {
				return databaseError(err, "user")
			}
		}
		err := tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE `+where+` FOR UPDATE`, key).Scan(userTargets(&out)...)
		if err != nil {
			return databaseError(scanNotFound(err, "user"), "user")
		}
		if err := authorizeObject(ctx, tx, ActionManageUsers, "user", out.ID); err != nil {
			return err
		}
		if out.Kind == UserKindPerson {
			if err := authorizeAccountOf(ctx, tx, out.ID); err != nil {
				return err
			}
		}
		if out.Revision != cmd.ExpectedRevision {
			return precondition("user")
		}
		next := out
		// Names are normalised before the comparison below, so sending a
		// saved name back in another Unicode form changes nothing.
		if cmd.DisplayName != nil {
			next.DisplayName = profile.Normalize(clean(*cmd.DisplayName))
		}
		if cmd.Email != nil {
			next.Email = clean(*cmd.Email)
		}
		if cmd.Surname != nil {
			next.Surname = profile.Normalize(clean(*cmd.Surname))
		}
		if cmd.HomeDirectory != nil {
			next.HomeDirectory = clean(*cmd.HomeDirectory)
		}
		if cmd.LoginShell != nil {
			next.LoginShell = clean(*cmd.LoginShell)
		}
		if cmd.Status != nil {
			next.Status = *cmd.Status
		}
		if cmd.Domain != nil {
			next.Domain = *cmd.Domain
		}
		if next == out {
			return nil
		}
		if err := rejectBreakGlassUser(ctx, tx, out.ID); err != nil {
			return err
		}
		if out.Status == "retired" && next.Status == "retired" {
			return &AppError{Kind: KindImmutable, Message: "a retired user is unchanged until it is restored"}
		}
		if out.Status == "retired" {
			var pseudonymised bool
			if err := tx.QueryRow(ctx, `SELECT pseudonymised_at IS NOT NULL FROM users WHERE id=$1`, out.ID).Scan(&pseudonymised); err != nil {
				return err
			}
			if pseudonymised {
				return &AppError{Kind: KindImmutable, Message: "this person's names were replaced with a pseudonym, so they can't be restored; create them again instead"}
			}
		}
		// A name is checked when it changes. One saved under older, looser
		// rules stays until someone edits it, so it never stops anyone from
		// retiring the person or correcting their email; the management form
		// sends every field back, changed or not.
		if next.DisplayName != out.DisplayName {
			if err := validatePersonDisplayName(next.DisplayName); err != nil {
				return err
			}
		}
		if err := validateEmail(next.Email); err != nil {
			return err
		}
		if out.Kind == UserKindPerson && next.Email == "" {
			return &AppError{Kind: KindValidation, Field: "email", Message: "a person needs an email address"}
		}
		if out.Kind == UserKindService && next.Email != "" {
			return &AppError{Kind: KindValidation, Field: "email", Message: "a service account cannot have an email address"}
		}
		// The previous address hears of the change if it was confirmed; an
		// unconfirmed one may not be the person's.
		previousConfirmed := false
		if out.Kind == UserKindPerson && next.Email != out.Email {
			if err := emailFree(ctx, tx, next.Email, out.ID); err != nil {
				return err
			}
			if err := authorizeRecoveryOf(ctx, tx, out.ID); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT verified_email_version=email_version FROM account_security_state WHERE user_id=$1),false)`,
				out.ID).Scan(&previousConfirmed); err != nil {
				return err
			}
		}
		if next.Surname != out.Surname {
			if err := validateSurname(next.Surname); err != nil {
				return err
			}
		}
		if err := validateAbsolutePath("home_directory", next.HomeDirectory); err != nil {
			return err
		}
		if err := validateAbsolutePath("login_shell", next.LoginShell); err != nil {
			return err
		}
		if out.Kind == UserKindService && next.LoginShell != out.LoginShell {
			if err := s.serviceShellAllowed(ctx, tx, next.LoginShell); err != nil {
				return err
			}
		}
		if err := validLifecycle("user", next.Status); err != nil {
			return err
		}
		domainID := ""
		if next.Domain != out.Domain {
			if out.Kind != UserKindService {
				return personWithoutDomain()
			}
			if domainID, err = moveTo(ctx, tx, ActionManageUsers, next.Domain); err != nil {
				return err
			}
		}
		if next.Status != out.Status && next.Status != "active" {
			if err := s.cancelPendingAccessRequests(ctx, tx, "user", out.ID); err != nil {
				return err
			}
		}
		if next.Status == "retired" && out.Status != "retired" {
			if _, err := s.endActiveRelationships(ctx, tx, "user", out.ID); err != nil {
				return err
			}
			if err := s.revokeAllAPITokens(ctx, tx, out.ID, "user retired"); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `UPDATE users SET display_name=$1,email=$2,status=$3,surname=$4,home_directory=$5,login_shell=$6,
			domain_id=COALESCE(NULLIF($7,'')::uuid,domain_id),revision=revision+1,updated_at=transaction_timestamp()
			WHERE id=$8 RETURNING `+userColumns, next.DisplayName, next.Email, next.Status, next.Surname,
			next.HomeDirectory, next.LoginShell, domainID, out.ID).Scan(userTargets(&next)...)
		if err != nil {
			return databaseError(err, "user")
		}
		if next.Status != "active" {
			if _, err := tx.Exec(ctx, `UPDATE web_sessions SET revoked_at=transaction_timestamp()
				WHERE user_id=$1 AND revoked_at IS NULL`, out.ID); err != nil {
				return err
			}
		}
		if previousConfirmed && s.accessNotices != nil {
			if _, err := s.accessNotices.QueueEmailChangedNotice(ctx, tx, out.ID, out.Email, change.Actor(ctx)); err != nil {
				var refused interface{ AccountCode() string }
				if errors.As(err, &refused) {
					return &AppError{Kind: KindUnavailable, Message: "the mail queue is full, so Grant can't tell the person's previous address about the change; try again later"}
				}
				return err
			}
		}
		data := map[string]string{"user_id": out.ID}
		if next.Domain != out.Domain {
			data["moved_from"], data["moved_to"] = displayPath(out.Domain), displayPath(next.Domain)
		}
		noteChange(data, "display_name", out.DisplayName, next.DisplayName)
		noteChange(data, "surname", out.Surname, next.Surname)
		noteChange(data, "email", out.Email, next.Email)
		noteChange(data, "home_directory", out.HomeDirectory, next.HomeDirectory)
		noteChange(data, "login_shell", out.LoginShell, next.LoginShell)
		event := statusEvent("user", out.Status, next.Status)
		out = next
		return s.record(ctx, tx, event, data)
	})
	return out, err
}

// catalogChange is the shared part of patching a group or role.
type catalogChange struct {
	kind, table, id, name, domain string
	status, nextStatus            string
	builtin, protected            bool
	nextDomain                    string
}

// applyCatalogChange checks a group or role change and performs its side
// effects: moving, retiring, and cancelling requests. It returns the new
// domain ID when the object moves.
func (s *Service) applyCatalogChange(ctx context.Context, tx pgx.Tx, change catalogChange) (string, error) {
	if change.builtin {
		return "", &AppError{Kind: KindImmutable, Message: change.name + " is built in and can't be changed"}
	}
	if change.protected {
		return "", &AppError{Kind: KindImmutable, Message: change.name + " is built in; only its members can change"}
	}
	if change.status == "retired" && change.nextStatus == "retired" {
		return "", &AppError{Kind: KindImmutable, Message: "a retired " + change.kind + " is unchanged until it is restored"}
	}
	if err := validLifecycle(change.kind, change.nextStatus); err != nil {
		return "", err
	}
	domainID := ""
	if change.nextDomain != change.domain {
		var err error
		if domainID, err = moveTo(ctx, tx, ActionManageCatalog, change.nextDomain); err != nil {
			return "", err
		}
		if change.kind == "role" {
			if err := roleStaysInItsDelegations(ctx, tx, change.id, domainID); err != nil {
				return "", err
			}
		}
	}
	if change.nextStatus != change.status && change.nextStatus != "active" {
		if err := s.cancelPendingAccessRequests(ctx, tx, change.kind, change.id); err != nil {
			return "", err
		}
	}
	if change.nextStatus == "retired" && change.status != "retired" {
		if _, err := s.endActiveRelationships(ctx, tx, change.kind, change.id); err != nil {
			return "", err
		}
	}
	return domainID, nil
}

// roleStaysInItsDelegations refuses to move a role that carries a delegation
// out of that delegation's domain, where CreateDelegation required it.
func roleStaysInItsDelegations(ctx context.Context, tx pgx.Tx, roleID, domainID string) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT delegation.domain_id::text,domain.path FROM delegations delegation
		JOIN domains domain ON domain.id=delegation.domain_id WHERE delegation.role_id=$1 AND delegation.ended_at IS NULL`, roleID)
	if err != nil {
		return err
	}
	type held struct{ id, path string }
	domains, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (held, error) {
		var d held
		return d, row.Scan(&d.id, &d.path)
	})
	if err != nil {
		return err
	}
	for _, d := range domains {
		inside, err := inSubtree(ctx, tx, d.id, domainID)
		if err != nil {
			return err
		}
		if !inside {
			return &AppError{Kind: KindConflict, Field: "domain", Message: "this role carries a delegation in domain " + displayPath(d.path) + ", so it stays inside it; end the delegation first"}
		}
	}
	return nil
}

func validateSettings(approvals int) error {
	if approvals < 1 || approvals > 5 {
		return &AppError{Kind: KindValidation, Field: "approvals_required", Message: "approvals_required must be between 1 and 5"}
	}
	return nil
}

func (s *Service) PatchGroup(ctx context.Context, cmd GroupPatch) (groups.Group, error) {
	where, key := "grp.id=$1", cmd.ID
	if cmd.ID == "" {
		if err := validateTypedName("name", cmd.Name, "group"); err != nil {
			return groups.Group{}, err
		}
		where, key = "grp.name=$1", cmd.Name
	}
	var out groups.Group
	err := s.transact(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+groupColumns+` FROM groups grp WHERE `+where+` FOR UPDATE`, key).Scan(groupTargets(&out)...)
		if err != nil {
			return databaseError(scanNotFound(err, "group"), "group")
		}
		if err := authorizeObject(ctx, tx, ActionManageCatalog, "group", out.ID); err != nil {
			return err
		}
		if out.Revision != cmd.ExpectedRevision {
			return precondition("group")
		}
		next := out
		applyStrings(&next.DisplayName, cmd.DisplayName, &next.Description, cmd.Description, &next.Status, cmd.Status, &next.Domain, cmd.Domain)
		applySettings(&next.Requestable, cmd.Requestable, &next.ApprovalsRequired, cmd.ApprovalsRequired, &next.DirectAdd, cmd.DirectAdd)
		if cmd.SelfServicePasswordReset != nil {
			next.SelfServicePasswordReset = *cmd.SelfServicePasswordReset
		}
		if cmd.TimeLimit != nil {
			next.TimeLimit = *cmd.TimeLimit
		}
		if next == out {
			return nil
		}
		resetChanged := next.SelfServicePasswordReset != out.SelfServicePasswordReset
		if resetChanged {
			if err := authorizePasswordResetSwitch(ctx, tx); err != nil {
				return err
			}
		}
		if err := required("display_name", next.DisplayName); err != nil {
			return err
		}
		if err := validateSettings(next.ApprovalsRequired); err != nil {
			return err
		}
		if err := validateTimeLimit(next.TimeLimit); err != nil {
			return err
		}
		domainID, err := s.applyCatalogChange(ctx, tx, catalogChange{kind: "group", table: "groups", id: out.ID, name: out.Name,
			domain: out.Domain, status: out.Status, nextStatus: next.Status, builtin: out.Builtin, protected: out.Protected,
			nextDomain: next.Domain})
		if err != nil {
			return err
		}
		if !next.DirectAdd && out.DirectAdd {
			if err := rejectGivenTarget(ctx, tx, out.ID, out.Name); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `WITH grp AS (UPDATE groups SET display_name=$1,description=$2,status=$3,
			requestable=$4,approvals_required=$5,direct_add=$6,domain_id=COALESCE(NULLIF($7,'')::uuid,domain_id),
			self_service_password_reset=$9,time_limit=NULLIF($10,''),revision=revision+1,updated_at=transaction_timestamp() WHERE id=$8 RETURNING *)
			SELECT `+groupColumns+` FROM grp`, next.DisplayName, next.Description, next.Status, next.Requestable,
			next.ApprovalsRequired, next.DirectAdd, domainID, out.ID, next.SelfServicePasswordReset, next.TimeLimit).Scan(groupTargets(&next)...)
		if err != nil {
			return databaseError(err, "group")
		}
		data := map[string]string{"group_id": out.ID}
		if next.Domain != out.Domain {
			data["moved_from"], data["moved_to"] = displayPath(out.Domain), displayPath(next.Domain)
		}
		noteChange(data, "display_name", out.DisplayName, next.DisplayName)
		noteChange(data, "description", out.Description, next.Description)
		noteSettings(data, settingsNote{out.Requestable, out.DirectAdd, out.ApprovalsRequired}, settingsNote{next.Requestable, next.DirectAdd, next.ApprovalsRequired})
		event := statusEvent("group", out.Status, next.Status)
		previous := out
		out = next
		if err := s.record(ctx, tx, event, data); err != nil {
			return err
		}
		if err := s.changeTimeLimit(ctx, tx, "group", out.ID, previous.TimeLimit, next.TimeLimit); err != nil {
			return err
		}
		if !resetChanged {
			return nil
		}
		// group.updated records only that the group changed; this records
		// what, because it decides whose mailbox can set their password.
		setting := "allowed"
		if !next.SelfServicePasswordReset {
			setting = "off"
		}
		return s.recordGeneric(ctx, tx, "group_password_reset.changed", map[string]string{"group_id": out.ID, "self_service_password_reset": setting})
	})
	return out, err
}

func (s *Service) PatchRole(ctx context.Context, cmd RolePatch) (roles.Role, error) {
	where, key := "role.id=$1", cmd.ID
	if cmd.ID == "" {
		if err := validateTypedName("name", cmd.Name, "role"); err != nil {
			return roles.Role{}, err
		}
		where, key = "role.name=$1", cmd.Name
	}
	var out roles.Role
	err := s.transact(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+roleColumns+` FROM roles role WHERE `+where+` FOR UPDATE`, key).Scan(roleTargets(&out)...)
		if err != nil {
			return databaseError(scanNotFound(err, "role"), "role")
		}
		if err := authorizeObject(ctx, tx, ActionManageCatalog, "role", out.ID); err != nil {
			return err
		}
		if out.Revision != cmd.ExpectedRevision {
			return precondition("role")
		}
		next := out
		applyStrings(&next.DisplayName, cmd.DisplayName, &next.Description, cmd.Description, &next.Status, cmd.Status, &next.Domain, cmd.Domain)
		applySettings(&next.Requestable, cmd.Requestable, &next.ApprovalsRequired, cmd.ApprovalsRequired, &next.DirectAdd, cmd.DirectAdd)
		if cmd.TimeLimit != nil {
			next.TimeLimit = *cmd.TimeLimit
		}
		if next == out {
			return nil
		}
		if err := required("display_name", next.DisplayName); err != nil {
			return err
		}
		if err := validateSettings(next.ApprovalsRequired); err != nil {
			return err
		}
		if err := validateTimeLimit(next.TimeLimit); err != nil {
			return err
		}
		domainID, err := s.applyCatalogChange(ctx, tx, catalogChange{kind: "role", table: "roles", id: out.ID, name: out.Name,
			domain: out.Domain, status: out.Status, nextStatus: next.Status, builtin: out.Builtin, nextDomain: next.Domain})
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `WITH role AS (UPDATE roles SET display_name=$1,description=$2,status=$3,
			requestable=$4,approvals_required=$5,direct_add=$6,domain_id=COALESCE(NULLIF($7,'')::uuid,domain_id),
			time_limit=NULLIF($9,''),revision=revision+1,updated_at=transaction_timestamp() WHERE id=$8 RETURNING *)
			SELECT `+roleColumns+` FROM role`, next.DisplayName, next.Description, next.Status, next.Requestable,
			next.ApprovalsRequired, next.DirectAdd, domainID, out.ID, next.TimeLimit).Scan(roleTargets(&next)...)
		if err != nil {
			return databaseError(err, "role")
		}
		data := map[string]string{"role_id": out.ID}
		if next.Domain != out.Domain {
			data["moved_from"], data["moved_to"] = displayPath(out.Domain), displayPath(next.Domain)
		}
		noteChange(data, "display_name", out.DisplayName, next.DisplayName)
		noteChange(data, "description", out.Description, next.Description)
		noteSettings(data, settingsNote{out.Requestable, out.DirectAdd, out.ApprovalsRequired}, settingsNote{next.Requestable, next.DirectAdd, next.ApprovalsRequired})
		event := statusEvent("role", out.Status, next.Status)
		previous := out
		out = next
		if err := s.record(ctx, tx, event, data); err != nil {
			return err
		}
		return s.changeTimeLimit(ctx, tx, "role", out.ID, previous.TimeLimit, next.TimeLimit)
	})
	return out, err
}

// authorizePasswordResetSwitch allows only root owners to change a group's
// self-service password reset setting, as with the password rules. Turning it
// back on lets a mailbox set the password of every member, so it isn't a
// catalog setting for group editors or a manage_catalog delegation; they see
// it but can't change it.
func authorizePasswordResetSwitch(ctx context.Context, tx pgx.Tx) error {
	if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); IsKind(err, KindForbidden) {
		return &AppError{Kind: KindForbidden, Field: "self_service_password_reset", Message: "only a root owner may change self-service password reset"}
	} else if err != nil {
		return err
	}
	return nil
}

// rejectGivenTarget refuses making a group take requests only while roles or
// other groups give it, because they would be a way around its approvers.
func rejectGivenTarget(ctx context.Context, tx pgx.Tx, groupID, name string) error {
	var given bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM group_grants WHERE granted_group_id=$1 AND ended_at IS NULL)
		OR EXISTS(SELECT 1 FROM role_group_grants WHERE granted_group_id=$1 AND ended_at IS NULL)`, groupID).Scan(&given); err != nil {
		return err
	}
	if given {
		return &AppError{Kind: KindConflict, Field: "direct_add", Message: "roles or groups still give " + name + "; remove those links first"}
	}
	return nil
}

func applyStrings(pairs ...any) {
	for index := 0; index < len(pairs); index += 2 {
		if value := pairs[index+1].(*string); value != nil {
			*pairs[index].(*string) = clean(*value)
		}
	}
}

func applySettings(requestable *bool, nextRequestable *bool, approvals *int, nextApprovals *int, directAdd *bool, nextDirectAdd *bool) {
	if nextRequestable != nil {
		*requestable = *nextRequestable
	}
	if nextApprovals != nil {
		*approvals = *nextApprovals
	}
	if nextDirectAdd != nil {
		*directAdd = *nextDirectAdd
	}
}

// retire retires a user, group, or role inside a transaction, for retiring a
// whole domain.
func (s *Service) retire(ctx context.Context, tx pgx.Tx, kind, id string) error {
	table := kind + "s"
	if _, err := s.endActiveRelationships(ctx, tx, kind, id); err != nil {
		return err
	}
	if err := s.cancelPendingAccessRequests(ctx, tx, kind, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE `+table+` SET status='retired',revision=revision+1,updated_at=transaction_timestamp() WHERE id=$1`, id); err != nil {
		return databaseError(err, kind)
	}
	if kind == "user" {
		if err := s.revokeAllAPITokens(ctx, tx, id, "user retired"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE web_sessions SET revoked_at=transaction_timestamp() WHERE user_id=$1 AND revoked_at IS NULL`, id); err != nil {
			return err
		}
	}
	return s.record(ctx, tx, kind+".retired", map[string]string{kind + "_id": id})
}

type relationshipEndSpec struct {
	query                    string
	event, leftKey, rightKey string
}

// endActiveRelationships ends every link of a retiring user, group, or role
// and records each one.
func (s *Service) endActiveRelationships(ctx context.Context, tx pgx.Tx, resource, id string) (int64, error) {
	var specs []relationshipEndSpec
	switch resource {
	case "group":
		specs = []relationshipEndSpec{
			{`UPDATE user_group_memberships SET ended_at=transaction_timestamp() WHERE group_id=$1 AND ended_at IS NULL RETURNING id::text,user_id::text,group_id::text`, "membership", "user_id", "group_id"},
			{`UPDATE group_grants SET ended_at=transaction_timestamp() WHERE (source_group_id=$1 OR granted_group_id=$1) AND ended_at IS NULL RETURNING id::text,source_group_id::text,granted_group_id::text`, "group_grant", "source_group_id", "granted_group_id"},
			{`UPDATE role_group_grants SET ended_at=transaction_timestamp() WHERE granted_group_id=$1 AND ended_at IS NULL RETURNING id::text,source_role_id::text,granted_group_id::text`, "role_group_grant", "source_role_id", "granted_group_id"},
		}
	case "role":
		if err := s.stopOfferingRole(ctx, tx, id); err != nil {
			return 0, err
		}
		specs = []relationshipEndSpec{
			{`UPDATE user_role_assignments SET ended_at=transaction_timestamp() WHERE role_id=$1 AND ended_at IS NULL RETURNING id::text,user_id::text,role_id::text`, "role_assignment", "user_id", "role_id"},
			{`UPDATE role_group_grants SET ended_at=transaction_timestamp() WHERE source_role_id=$1 AND ended_at IS NULL RETURNING id::text,source_role_id::text,granted_group_id::text`, "role_group_grant", "source_role_id", "granted_group_id"},
		}
	case "user":
		specs = []relationshipEndSpec{
			{`UPDATE user_group_memberships SET ended_at=transaction_timestamp() WHERE user_id=$1 AND ended_at IS NULL RETURNING id::text,user_id::text,group_id::text`, "membership", "user_id", "group_id"},
			{`UPDATE user_role_assignments SET ended_at=transaction_timestamp() WHERE user_id=$1 AND ended_at IS NULL RETURNING id::text,user_id::text,role_id::text`, "role_assignment", "user_id", "role_id"},
		}
		rows, err := tx.Query(ctx, `UPDATE domain_owners SET ended_at=transaction_timestamp() WHERE user_id=$1 AND ended_at IS NULL RETURNING domain_id::text`, id)
		if err != nil {
			return 0, databaseError(err, "ownership")
		}
		domains, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return 0, err
		}
		for _, domainID := range domains {
			if err := s.recordGeneric(ctx, tx, "domain_owner.removed", map[string]string{"domain_id": domainID, "user_id": id}); err != nil {
				return 0, err
			}
		}
	}
	var ended int64
	for _, spec := range specs {
		rows, err := tx.Query(ctx, spec.query, id)
		if err != nil {
			return 0, databaseError(err, resource+" relationships")
		}
		type endedRow struct{ id, left, right string }
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (endedRow, error) {
			var item endedRow
			return item, row.Scan(&item.id, &item.left, &item.right)
		})
		if err != nil {
			return 0, err
		}
		for _, item := range items {
			if err := s.record(ctx, tx, spec.event+".removed", map[string]string{
				"relationship_id": item.id, spec.leftKey: item.left, spec.rightKey: item.right,
			}); err != nil {
				return 0, err
			}
		}
		ended += int64(len(items))
	}
	return ended, nil
}
