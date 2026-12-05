package application

import (
	"context"
	"errors"
	"time"

	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

// groupGraphLock serializes changes to group includes, which must never form
// a cycle. It is an arbitrary application constant.
const groupGraphLock int64 = 0x4772616e74475250 // "GrantGRP"

type RelationshipStatus string

const (
	Added          RelationshipStatus = "added"
	AlreadyPresent RelationshipStatus = "already_present"
	Removed        RelationshipStatus = "removed"
	AlreadyAbsent  RelationshipStatus = "already_absent"
)

type RelationshipResult struct {
	Status RelationshipStatus
	ID     string
}

// UserGroupCommand adds a user to a group or removes them. EndsOn is the last
// day of a new membership: nil gives the group's time limit from today, or no
// end when it has none. Removing ignores it.
type UserGroupCommand struct {
	UserID, GroupID string
	EndsOn          *time.Time
}

// UserRoleCommand is UserGroupCommand for roles.
type UserRoleCommand struct {
	UserID, RoleID string
	EndsOn         *time.Time
}

// GroupGrantCommand means members of the source group also receive the
// granted group: the source includes it.
type GroupGrantCommand struct{ SourceGroupID, GrantedGroupID string }

// RoleGroupGrantCommand means the role gives the group.
type RoleGroupGrantCommand struct{ SourceRoleID, GrantedGroupID string }

type UserGroupNameCommand struct {
	Username, GroupName string
	EndsOn              *time.Time
}
type UserRoleNameCommand struct {
	Username, RoleName string
	EndsOn             *time.Time
}
type GroupGrantNameCommand struct{ GroupName, GrantedGroupName string }
type RoleGroupNameCommand struct{ RoleName, GroupName string }

// relationSpec describes one kind of link. A membership links a user to a
// group or role; a grant links a group or role to a group it gives.
type relationSpec struct {
	table, leftColumn, rightColumn  string
	leftID, rightID                 string
	leftTable, rightTable           string
	leftKind, rightKind             string
	leftName, rightName             string
	leftNameColumn, rightNameColumn string
	eventPrefix                     string
	// endsOn is the last day a new membership asks for.
	endsOn *time.Time
}

func (spec relationSpec) until(endsOn *time.Time) relationSpec {
	spec.endsOn = endsOn
	return spec
}

func (spec relationSpec) membership() bool { return spec.leftKind == "user" }

func membershipSpec(userID, username, groupID, groupName string) relationSpec {
	spec := relationSpec{table: "user_group_memberships", leftColumn: "user_id", rightColumn: "group_id",
		leftID: userID, rightID: groupID, leftTable: "users", rightTable: "groups", leftKind: "user", rightKind: "group",
		eventPrefix: "membership"}
	if username != "" {
		spec.leftName, spec.leftNameColumn = username, "username"
	}
	if groupName != "" {
		spec.rightName, spec.rightNameColumn = groupName, "name"
	}
	return spec
}

func assignmentSpec(userID, username, roleID, roleName string) relationSpec {
	spec := relationSpec{table: "user_role_assignments", leftColumn: "user_id", rightColumn: "role_id",
		leftID: userID, rightID: roleID, leftTable: "users", rightTable: "roles", leftKind: "user", rightKind: "role",
		eventPrefix: "role_assignment"}
	if username != "" {
		spec.leftName, spec.leftNameColumn = username, "username"
	}
	if roleName != "" {
		spec.rightName, spec.rightNameColumn = roleName, "name"
	}
	return spec
}

func groupGrantSpec(sourceID, sourceName, grantedID, grantedName string) relationSpec {
	spec := relationSpec{table: "group_grants", leftColumn: "source_group_id", rightColumn: "granted_group_id",
		leftID: sourceID, rightID: grantedID, leftTable: "groups", rightTable: "groups", leftKind: "group", rightKind: "group",
		eventPrefix: "group_grant"}
	if sourceName != "" {
		spec.leftName, spec.leftNameColumn = sourceName, "name"
	}
	if grantedName != "" {
		spec.rightName, spec.rightNameColumn = grantedName, "name"
	}
	return spec
}

func roleGroupSpec(roleID, roleName, groupID, groupName string) relationSpec {
	spec := relationSpec{table: "role_group_grants", leftColumn: "source_role_id", rightColumn: "granted_group_id",
		leftID: roleID, rightID: groupID, leftTable: "roles", rightTable: "groups", leftKind: "role", rightKind: "group",
		eventPrefix: "role_group_grant"}
	if roleName != "" {
		spec.leftName, spec.leftNameColumn = roleName, "name"
	}
	if groupName != "" {
		spec.rightName, spec.rightNameColumn = groupName, "name"
	}
	return spec
}

func (s *Service) AddUserToGroup(ctx context.Context, cmd UserGroupCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, membershipSpec(cmd.UserID, "", cmd.GroupID, "").until(cmd.EndsOn))
}
func (s *Service) AddUserToGroupByName(ctx context.Context, cmd UserGroupNameCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, membershipSpec("", cmd.Username, "", cmd.GroupName).until(cmd.EndsOn))
}
func (s *Service) RemoveUserFromGroup(ctx context.Context, cmd UserGroupCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, membershipSpec(cmd.UserID, "", cmd.GroupID, ""))
}
func (s *Service) RemoveUserFromGroupByName(ctx context.Context, cmd UserGroupNameCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, membershipSpec("", cmd.Username, "", cmd.GroupName))
}
func (s *Service) AssignRoleToUser(ctx context.Context, cmd UserRoleCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, assignmentSpec(cmd.UserID, "", cmd.RoleID, "").until(cmd.EndsOn))
}
func (s *Service) AssignRoleToUserByName(ctx context.Context, cmd UserRoleNameCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, assignmentSpec("", cmd.Username, "", cmd.RoleName).until(cmd.EndsOn))
}
func (s *Service) RemoveRoleFromUser(ctx context.Context, cmd UserRoleCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, assignmentSpec(cmd.UserID, "", cmd.RoleID, ""))
}
func (s *Service) RemoveRoleFromUserByName(ctx context.Context, cmd UserRoleNameCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, assignmentSpec("", cmd.Username, "", cmd.RoleName))
}

// AddGroupGrant makes members of the source group also members of the granted
// group.
func (s *Service) AddGroupGrant(ctx context.Context, cmd GroupGrantCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, groupGrantSpec(cmd.SourceGroupID, "", cmd.GrantedGroupID, ""))
}
func (s *Service) AddGroupGrantByName(ctx context.Context, cmd GroupGrantNameCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, groupGrantSpec("", cmd.GroupName, "", cmd.GrantedGroupName))
}
func (s *Service) RemoveGroupGrant(ctx context.Context, cmd GroupGrantCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, groupGrantSpec(cmd.SourceGroupID, "", cmd.GrantedGroupID, ""))
}
func (s *Service) RemoveGroupGrantByName(ctx context.Context, cmd GroupGrantNameCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, groupGrantSpec("", cmd.GroupName, "", cmd.GrantedGroupName))
}
func (s *Service) AddRoleGroupGrant(ctx context.Context, cmd RoleGroupGrantCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, roleGroupSpec(cmd.SourceRoleID, "", cmd.GrantedGroupID, ""))
}
func (s *Service) AddRoleGroupGrantByName(ctx context.Context, cmd RoleGroupNameCommand) (RelationshipResult, error) {
	return s.ensureRelationship(ctx, roleGroupSpec("", cmd.RoleName, "", cmd.GroupName))
}
func (s *Service) RemoveRoleGroupGrant(ctx context.Context, cmd RoleGroupGrantCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, roleGroupSpec(cmd.SourceRoleID, "", cmd.GrantedGroupID, ""))
}
func (s *Service) RemoveRoleGroupGrantByName(ctx context.Context, cmd RoleGroupNameCommand) (RelationshipResult, error) {
	return s.endRelationship(ctx, roleGroupSpec("", cmd.RoleName, "", cmd.GroupName))
}

// targetSettings are a group's or role's request settings.
type targetSettings struct {
	name, status       string
	directAdd, builtin bool
	timeLimit          string
}

func loadTargetSettings(ctx context.Context, tx pgx.Tx, table, kind, id string) (targetSettings, error) {
	var settings targetSettings
	err := tx.QueryRow(ctx, `SELECT name,status,direct_add,builtin,COALESCE(time_limit,'') FROM `+table+` WHERE id=$1 FOR SHARE`, id).
		Scan(&settings.name, &settings.status, &settings.directAdd, &settings.builtin, &settings.timeLimit)
	return settings, databaseError(scanNotFound(err, kind), kind)
}

// authorizeRelation requires manage_members on the group or role a user joins
// or leaves, and manage_catalog on both ends of a grant.
func authorizeRelation(ctx context.Context, tx pgx.Tx, spec relationSpec, leftID, rightID string) error {
	if spec.membership() {
		if err := authorizeObject(ctx, tx, ActionManageMembers, spec.rightKind, rightID); err != nil {
			return err
		}
		if spec.rightKind == "role" {
			return authorizeDelegatedRole(ctx, tx, rightID)
		}
		return nil
	}
	if err := authorizeObject(ctx, tx, ActionManageCatalog, spec.leftKind, leftID); err != nil {
		return err
	}
	return authorizeObject(ctx, tx, ActionManageCatalog, spec.rightKind, rightID)
}

// selfGiven reports whether the actor is giving userID's access to
// themself, and refuses it unless they are a root owner: nobody else gives
// access to themself, however much they manage. They ask, like everyone else.
func selfGiven(ctx context.Context, tx pgx.Tx, userID string) (bool, error) {
	if actor := change.Actor(ctx); actor == "" || actor != userID {
		return false, nil
	}
	if err := authorize(ctx, tx, ActionAdministerSystem, RootScope()); IsKind(err, KindForbidden) {
		return true, &AppError{Kind: KindForbidden, Message: "nobody but a root owner gives access to themself: ask for it instead"}
	} else if err != nil {
		return true, err
	}
	return true, nil
}

func (s *Service) ensureRelationship(ctx context.Context, spec relationSpec) (RelationshipResult, error) {
	result := RelationshipResult{Status: AlreadyPresent}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if spec.table == "group_grants" {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, groupGraphLock); err != nil {
				return err
			}
		}
		leftID, rightID, err := resolveRelationIDs(ctx, tx, spec)
		if err != nil {
			return err
		}
		if err := authorizeRelation(ctx, tx, spec, leftID, rightID); err != nil {
			return err
		}
		query := `SELECT id::text FROM ` + spec.table + ` WHERE ` + spec.leftColumn + `=$1 AND ` + spec.rightColumn + `=$2 AND ended_at IS NULL`
		err = tx.QueryRow(ctx, query, leftID, rightID).Scan(&result.ID)
		if err == nil {
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return databaseError(err, "relationship")
		}
		target, err := loadTargetSettings(ctx, tx, spec.rightTable, spec.rightKind, rightID)
		if err != nil {
			return err
		}
		if target.status != "active" {
			return &AppError{Kind: KindConflict, Message: target.name + " must be active"}
		}
		var endsOn *time.Time
		self := false
		if spec.membership() {
			if self, err = selfGiven(ctx, tx, leftID); err != nil {
				return err
			}
			if err := requireActive(ctx, tx, "users", "user", leftID); err != nil {
				return err
			}
			if err := rejectBreakGlassUser(ctx, tx, leftID); err != nil {
				return err
			}
			if target.builtin {
				return &AppError{Kind: KindImmutable, Message: "everyone has " + target.name + " automatically"}
			}
			// A group that takes requests only is joined through an
			// approved request, even by its owners.
			if !target.directAdd {
				return &AppError{Kind: KindGoverned, Message: target.name + " takes requests only; submit an access request"}
			}
			if endsOn, err = chooseEnd(target.name, target.timeLimit, spec.endsOn, Today()); err != nil {
				return err
			}
		} else {
			source, err := loadTargetSettings(ctx, tx, spec.leftTable, spec.leftKind, leftID)
			if err != nil {
				return err
			}
			if source.status != "active" {
				return &AppError{Kind: KindConflict, Message: source.name + " must be active"}
			}
			if source.builtin && spec.leftKind == "group" {
				return &AppError{Kind: KindImmutable, Message: "to give a group to everyone, add it to r_iam_user"}
			}
			if target.builtin {
				return &AppError{Kind: KindImmutable, Message: "everyone has " + target.name + " automatically"}
			}
			// Nothing may give a group that takes requests only; otherwise a
			// role or another group would be a way around its approvers.
			if !target.directAdd {
				return &AppError{Kind: KindGoverned, Message: target.name + " takes requests only, so no group or role may give it"}
			}
			if spec.table == "group_grants" {
				cycle, err := createsCycle(ctx, tx, leftID, rightID)
				if err != nil {
					return err
				}
				if cycle {
					return &AppError{Kind: KindCycle, Message: "that would make the groups include each other"}
				}
			}
		}
		query = `INSERT INTO ` + spec.table + ` (` + spec.leftColumn + `,` + spec.rightColumn + `) VALUES ($1,$2)
			ON CONFLICT (` + spec.leftColumn + `,` + spec.rightColumn + `) WHERE ended_at IS NULL DO NOTHING RETURNING id::text`
		args := []any{leftID, rightID}
		if spec.membership() {
			query = `INSERT INTO ` + spec.table + ` (` + spec.leftColumn + `,` + spec.rightColumn + `,ends_on,end_set_at,created_by)
				VALUES ($1,$2,$3::date,CASE WHEN $3::date IS NULL THEN NULL ELSE transaction_timestamp() END,NULLIF($4,'')::uuid)
				ON CONFLICT (` + spec.leftColumn + `,` + spec.rightColumn + `) WHERE ended_at IS NULL DO NOTHING RETURNING id::text`
			args = append(args, endsOn, change.Actor(ctx))
		}
		err = tx.QueryRow(ctx, query, args...).Scan(&result.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.QueryRow(ctx, `SELECT id::text FROM `+spec.table+` WHERE `+spec.leftColumn+`=$1 AND `+spec.rightColumn+`=$2 AND ended_at IS NULL`,
				leftID, rightID).Scan(&result.ID)
		}
		if err != nil {
			return databaseError(err, "relationship")
		}
		result.Status = Added
		data := map[string]string{spec.leftColumn: leftID, spec.rightColumn: rightID, "relationship_id": result.ID, "ends_on": dayText(endsOn)}
		if self {
			data["self_given"] = "true"
		}
		return s.record(ctx, tx, spec.eventPrefix+".added", data)
	})
	return result, err
}

func (s *Service) endRelationship(ctx context.Context, spec relationSpec) (RelationshipResult, error) {
	result := RelationshipResult{Status: AlreadyAbsent}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		leftID, rightID, err := resolveRelationIDs(ctx, tx, spec)
		if err != nil {
			return err
		}
		if err := authorizeRelation(ctx, tx, spec, leftID, rightID); err != nil {
			return err
		}
		if !spec.membership() {
			var builtin bool
			if err := tx.QueryRow(ctx, `SELECT builtin FROM `+spec.leftTable+` WHERE id=$1`, leftID).Scan(&builtin); err != nil {
				return err
			}
			var protected bool
			if err := tx.QueryRow(ctx, `SELECT builtin FROM groups WHERE id=$1`, rightID).Scan(&protected); err != nil {
				return err
			}
			if builtin && protected {
				return &AppError{Kind: KindImmutable, Message: "r_iam_user always gives g_iam_user"}
			}
		}
		query := `UPDATE ` + spec.table + ` SET ended_at=transaction_timestamp()
			WHERE ` + spec.leftColumn + `=$1 AND ` + spec.rightColumn + `=$2 AND ended_at IS NULL RETURNING id::text`
		err = tx.QueryRow(ctx, query, leftID, rightID).Scan(&result.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError(err, "relationship")
		}
		result.Status = Removed
		return s.record(ctx, tx, spec.eventPrefix+".removed", map[string]string{spec.leftColumn: leftID, spec.rightColumn: rightID, "relationship_id": result.ID})
	})
	return result, err
}

func resolveRelationIDs(ctx context.Context, tx pgx.Tx, spec relationSpec) (string, string, error) {
	leftID, rightID := spec.leftID, spec.rightID
	var err error
	if spec.leftNameColumn != "" {
		leftID, err = resolveName(ctx, tx, spec.leftTable, spec.leftNameColumn, spec.leftKind, spec.leftName)
		if err != nil {
			return "", "", err
		}
	}
	if spec.rightNameColumn != "" {
		rightID, err = resolveName(ctx, tx, spec.rightTable, spec.rightNameColumn, spec.rightKind, spec.rightName)
		if err != nil {
			return "", "", err
		}
	}
	return leftID, rightID, nil
}

func resolveName(ctx context.Context, tx pgx.Tx, table, column, kind, name string) (string, error) {
	field := kind
	if kind == "user" {
		if err := validateMachineName("username", name); err != nil {
			return "", err
		}
	} else if err := validateTypedName(field, name, kind); err != nil {
		return "", err
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT id::text FROM `+table+` WHERE `+column+`=$1`, name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &AppError{Kind: KindNotFound, Field: field, Message: kind + " " + name + " was not found"}
	}
	return id, err
}

func requireActive(ctx context.Context, tx pgx.Tx, table, kind, id string) error {
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM `+table+` WHERE id=$1 FOR SHARE`, id).Scan(&status); err != nil {
		return databaseError(scanNotFound(err, kind), kind)
	}
	if status != "active" {
		return &AppError{Kind: KindConflict, Message: "the " + kind + " must be active"}
	}
	return nil
}

// rejectBreakGlassUser refuses changing the break-glass administrator, which
// is managed only from the command line. A database trigger enforces the same
// rule; this gives callers a clear error first.
func rejectBreakGlassUser(ctx context.Context, tx pgx.Tx, userID string) error {
	var protected bool
	if err := tx.QueryRow(ctx, `SELECT is_break_glass FROM users WHERE id=$1`, userID).Scan(&protected); err != nil {
		return databaseError(scanNotFound(err, "user"), "user")
	}
	if protected {
		return &AppError{Kind: KindImmutable, Message: "the break-glass administrator cannot be edited, disabled, or retired; it is managed only from the command line"}
	}
	return nil
}

// createsCycle reports whether the source group is already reachable from the
// granted group. Callers hold the group graph lock.
func createsCycle(ctx context.Context, tx pgx.Tx, sourceID, grantedID string) (bool, error) {
	if sourceID == grantedID {
		return true, nil
	}
	var cycle bool
	err := tx.QueryRow(ctx, `WITH RECURSIVE reachable(id) AS (
		SELECT granted_group_id FROM group_grants WHERE source_group_id=$1 AND ended_at IS NULL
		UNION SELECT edge.granted_group_id FROM group_grants edge
		JOIN reachable ON edge.source_group_id=reachable.id WHERE edge.ended_at IS NULL
	) SELECT EXISTS(SELECT 1 FROM reachable WHERE id=$2)`, grantedID, sourceID).Scan(&cycle)
	return cycle, err
}
