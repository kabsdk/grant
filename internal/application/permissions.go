package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"grant/internal/accountstate"
	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

// queryer is satisfied by both a pool and a transaction.
type queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Who may do what. Owners of a domain may do everything in it and in every
// domain below it. A delegation gives the holders of a role some of these
// actions in a domain, or only on some of its groups and roles.
const (
	ActionManageUsers     = "manage_users"
	ActionManageMembers   = "manage_members"
	ActionApproveRequests = "approve_requests"
	ActionManageCatalog   = "manage_catalog"
	ActionManageDomains   = "manage_domains"
	// See and change the passwords Grant keeps for service accounts. It is
	// apart from manage_users: making accounts is not holding their passwords.
	ActionManageServicePasswords = "manage_service_passwords"
	// Only owners: change the owner lists of the domains below theirs, and
	// create delegations.
	ActionManageOwners = "manage_owners"
	ActionDelegate     = "delegate"
	// Only root owners: LDAP operations, API tokens, and the whole audit log.
	ActionAdministerSystem = "administer_system"
)

// DelegableActions are the actions a delegation can give, in display order.
var DelegableActions = []string{ActionManageUsers, ActionManageServicePasswords, ActionManageMembers, ActionApproveRequests, ActionManageCatalog, ActionManageDomains}

// ActionDescriptions explains each delegable action in forms and pages.
var ActionDescriptions = map[string]string{
	ActionManageUsers:            "Create and change users",
	ActionManageServicePasswords: "See and change service-account passwords",
	ActionManageMembers:          "Add and remove members",
	ActionApproveRequests:        "Approve and reject requests",
	ActionManageCatalog:          "Create and change groups and roles",
	ActionManageDomains:          "Create subdomains",
}

// WholeDomainActions apply to a whole domain only, never to single groups or
// roles.
var WholeDomainActions = []string{ActionManageServicePasswords, ActionManageDomains, ActionManageUsers}

var actionPhrases = map[string]string{
	ActionManageUsers:            "manage users",
	ActionManageServicePasswords: "see or change service-account passwords",
	ActionManageMembers:          "manage members",
	ActionApproveRequests:        "approve requests",
	ActionManageCatalog:          "manage groups and roles",
	ActionManageDomains:          "manage domains",
	ActionManageOwners:           "change owners",
	ActionDelegate:               "create delegations",
	ActionAdministerSystem:       "administer Grant",
}

// Scope is what an action applies to: a domain and everything below it, or
// one group or role in a domain.
type Scope struct {
	DomainID   string
	TargetType string // "group", "role", or empty
	TargetID   string
}

// RootScope covers everything.
func RootScope() Scope { return Scope{DomainID: RootDomainID} }

// authorize returns an error unless the acting user may perform action in
// scope. A command with no acting user comes from the command line or from
// Grant itself and is trusted; the API and UI always set one.
func authorize(ctx context.Context, db queryer, action string, scope Scope) error {
	actor := change.Actor(ctx)
	if actor == "" {
		if source := change.Source(ctx); source == "system" || source == "cli" {
			return nil
		}
		return &AppError{Kind: KindUnauthorized, Message: "valid authentication credentials are required"}
	}
	actions, err := permittedActions(ctx, db, actor, scope)
	if err != nil {
		return err
	}
	if !actions[action] {
		return &AppError{Kind: KindForbidden, Message: "you may not " + actionPhrases[action] + " here"}
	}
	return nil
}

// authorizeAny allows the acting user if they may do anything in scope. It
// guards history, which everyone who administers an object may read.
func authorizeAny(ctx context.Context, db queryer, scope Scope) error {
	actor := change.Actor(ctx)
	if actor == "" {
		return authorize(ctx, db, ActionAdministerSystem, scope)
	}
	actions, err := permittedActions(ctx, db, actor, scope)
	if err != nil {
		return err
	}
	if len(actions) == 0 {
		return &AppError{Kind: KindForbidden, Message: "you don't administer this"}
	}
	return nil
}

// actorRoles are the active roles an active user holds, r_iam_user included.
const actorRoles = `actor_roles(id) AS (
		SELECT role.id FROM role_holders holder
		JOIN users member ON member.id=holder.user_id AND member.status='active'
		JOIN roles role ON role.id=holder.role_id AND role.status='active'
		WHERE holder.user_id=$1
	)`

// permittedActions returns the actions userID may perform in scope.
func permittedActions(ctx context.Context, db queryer, userID string, scope Scope) (map[string]bool, error) {
	var owner, rootOwner bool
	var delegated []string
	err := db.QueryRow(ctx, `WITH RECURSIVE `+actorRoles+`, chain(id,parent_id) AS (
		SELECT id,parent_id FROM domains WHERE id=$2 AND status='active'
		UNION ALL
		SELECT parent.id,parent.parent_id FROM domains parent JOIN chain child ON parent.id=child.parent_id
	), owned AS (
		SELECT owner.domain_id FROM domain_owners owner JOIN users member ON member.id=owner.user_id AND member.status='active'
		WHERE owner.user_id=$1 AND owner.ended_at IS NULL
	)
	SELECT EXISTS(SELECT 1 FROM owned WHERE domain_id IN (SELECT id FROM chain)),
		EXISTS(SELECT 1 FROM owned WHERE domain_id=$5::uuid),
		COALESCE(ARRAY(SELECT DISTINCT unnest(delegation.actions)
			FROM delegations delegation JOIN actor_roles ON actor_roles.id=delegation.role_id
			WHERE delegation.ended_at IS NULL AND delegation.domain_id IN (SELECT id FROM chain)
			  AND (NOT EXISTS (SELECT 1 FROM delegation_targets target WHERE target.delegation_id=delegation.id)
			    OR EXISTS (SELECT 1 FROM delegation_targets target WHERE target.delegation_id=delegation.id
			      AND (($3='group' AND target.group_id::text=$4) OR ($3='role' AND target.role_id::text=$4))))),
			ARRAY[]::text[])`,
		userID, scope.DomainID, scope.TargetType, scope.TargetID, RootDomainID).Scan(&owner, &rootOwner, &delegated)
	if err != nil {
		return nil, err
	}
	actions := map[string]bool{}
	if owner {
		for _, action := range DelegableActions {
			actions[action] = true
		}
		actions[ActionManageOwners], actions[ActionDelegate] = true, true
		actions[ActionAdministerSystem] = rootOwner
		// People are scoped to the root, while a service account is scoped to
		// its domain. This same action therefore lets root owners manage people
		// and lets domain owners manage service accounts below them.
	}
	for _, action := range delegated {
		actions[action] = true
	}
	return actions, nil
}

// Permissions returns the actions userID may perform in scope, for showing
// only the controls a user can use. Commands check again themselves.
func (s *Service) Permissions(ctx context.Context, userID string, scope Scope) (map[string]bool, error) {
	return permittedActions(ctx, s.pool, userID, scope)
}

// PermissionsAnywhere returns the actions userID may perform somewhere.
func (s *Service) PermissionsAnywhere(ctx context.Context, userID string) (map[string]bool, error) {
	var owner, rootOwner bool
	var delegated []string
	err := s.pool.QueryRow(ctx, `WITH RECURSIVE `+actorRoles+`, owned AS (
		SELECT owner.domain_id FROM domain_owners owner JOIN users member ON member.id=owner.user_id AND member.status='active'
		JOIN domains domain ON domain.id=owner.domain_id AND domain.status='active'
		WHERE owner.user_id=$1 AND owner.ended_at IS NULL
	)
	SELECT EXISTS(SELECT 1 FROM owned), EXISTS(SELECT 1 FROM owned WHERE domain_id=$2::uuid),
		COALESCE(ARRAY(SELECT DISTINCT unnest(delegation.actions) FROM delegations delegation
			JOIN actor_roles ON actor_roles.id=delegation.role_id WHERE delegation.ended_at IS NULL), ARRAY[]::text[])`,
		userID, RootDomainID).Scan(&owner, &rootOwner, &delegated)
	if err != nil {
		return nil, err
	}
	actions := map[string]bool{}
	if owner {
		for _, action := range DelegableActions {
			actions[action] = true
		}
		actions[ActionManageOwners], actions[ActionDelegate] = true, true
		actions[ActionAdministerSystem] = rootOwner
		// Root owners manage people. Every domain owner can manage service
		// accounts somewhere, so manage_users remains visible to the UI.
	}
	for _, action := range delegated {
		actions[action] = true
	}
	return actions, nil
}

// ScopeOf returns the scope of a user, group, role, delegation, or domain.
func (s *Service) ScopeOf(ctx context.Context, kind, id string) (Scope, error) {
	return scopeOf(ctx, s.pool, kind, id)
}

func scopeOf(ctx context.Context, db queryer, kind, id string) (Scope, error) {
	var table string
	switch kind {
	case "user":
		table = "users"
	case "group":
		table = "groups"
	case "role":
		table = "roles"
	case "delegation":
		table = "delegations"
	case "service":
		table = "services"
	case "domain":
		return Scope{DomainID: id}, nil
	default:
		return Scope{}, fmt.Errorf("no scope for %q", kind)
	}
	// People belong to no domain: they are managed from the root.
	var domainID string
	if err := db.QueryRow(ctx, `SELECT COALESCE(domain_id,$2)::text FROM `+table+` WHERE id=$1`, id, RootDomainID).Scan(&domainID); err != nil {
		return Scope{}, databaseError(scanNotFound(err, kind), kind)
	}
	scope := Scope{DomainID: domainID}
	if kind == "group" || kind == "role" {
		scope.TargetType, scope.TargetID = kind, id
	}
	return scope, nil
}

// authorizeObject authorizes action on a user, group, or role.
func authorizeObject(ctx context.Context, db queryer, action, kind, id string) error {
	scope, err := scopeOf(ctx, db, kind, id)
	if err != nil {
		return err
	}
	return authorize(ctx, db, action, scope)
}

// authorizeAccountOf is checked, after manage_users, for what hands over or
// ends a person's account: changing it, sending a set-password link, and
// disabling or retiring it. Whoever may do that to someone can act as them, or
// switch them off. Done to a person who owns a domain or holds a delegation,
// it would give the holder of a manage_users delegation rights that nobody
// delegated, so such people are managed by root owners only.
func authorizeAccountOf(ctx context.Context, db queryer, userID string) error {
	if change.Actor(ctx) == "" {
		return nil // the command line or Grant itself, authorized already
	}
	administers, err := accountstate.Administers(ctx, db, userID)
	if err != nil || !administers {
		return err
	}
	if err := authorize(ctx, db, ActionAdministerSystem, RootScope()); IsKind(err, KindForbidden) {
		return &AppError{Kind: KindForbidden, Message: "only a root owner may manage the account of someone who owns a domain or holds a delegation"}
	} else if err != nil {
		return err
	}
	return nil
}

// authorizeRecoveryOf is checked, after authorizeAccountOf, for changing a
// person's email and making them a reset link. A group that turns
// self-service password reset off for its members says a mailbox isn't
// enough to choose their password; whoever could change the address or hand
// out a link could choose it anyway. So for such people only root owners
// may.
func authorizeRecoveryOf(ctx context.Context, db queryer, userID string) error {
	if change.Actor(ctx) == "" {
		return nil // the command line or Grant itself, authorized already
	}
	blockers, err := accountstate.ResetBlockers(ctx, db, userID)
	if err != nil || len(blockers) == 0 {
		return err
	}
	if err := authorize(ctx, db, ActionAdministerSystem, RootScope()); IsKind(err, KindForbidden) {
		return &AppError{Kind: KindForbidden, Message: "self-service password reset is off for this person, so only a root owner may change their email or make them a reset link"}
	} else if err != nil {
		return err
	}
	return nil
}

// AccountRefusal says why the actor may not manage an account at all, "they
// own a domain or hold a delegation", or is empty when they may, so pages
// offer only what will work.
func (s *Service) AccountRefusal(ctx context.Context, userID string) (string, error) {
	err := authorizeAccountOf(ctx, s.pool, userID)
	if IsKind(err, KindForbidden) {
		return "they own a domain or hold a delegation", nil
	}
	return "", err
}

// RecoveryRefusal says why the actor may not change a person's email or
// make them a reset link, such as "forgot password is off for them", or is
// empty when they may, so pages offer only what will work.
func (s *Service) RecoveryRefusal(ctx context.Context, userID string) (string, error) {
	if refusal, err := s.AccountRefusal(ctx, userID); refusal != "" || err != nil {
		return refusal, err
	}
	err := authorizeRecoveryOf(ctx, s.pool, userID)
	if IsKind(err, KindForbidden) {
		return "forgot password is off for them", nil
	}
	return "", err
}

// authorizeDelegatedRole is checked, after manage_members or approve_requests,
// for giving a role to someone or taking it from them. A role that carries a
// delegation hands its holders that delegation's rights, so deciding who
// holds it is deciding who gets them: it takes the right to create the
// delegation, in every domain where the role carries one. Otherwise someone
// allowed only to manage members could add themself to a role that carries
// more.
func authorizeDelegatedRole(ctx context.Context, db queryer, roleID string) error {
	actor := change.Actor(ctx)
	if actor == "" {
		return nil // the command line or Grant itself, authorized already
	}
	if ok, err := mayGiveDelegatedRole(ctx, db, actor, roleID); err != nil || ok {
		return err
	}
	return &AppError{Kind: KindForbidden, Message: "this role carries a delegation, so only the owners who may create that delegation decide who holds it"}
}

// mayGiveDelegatedRole reports whether userID may create every delegation
// roleID carries. A role that carries none is nobody's to refuse here.
func mayGiveDelegatedRole(ctx context.Context, db queryer, userID, roleID string) (bool, error) {
	rows, err := db.Query(ctx, `SELECT DISTINCT domain_id::text FROM delegations WHERE role_id=$1 AND ended_at IS NULL`, roleID)
	if err != nil {
		return false, err
	}
	domains, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, err
	}
	for _, domainID := range domains {
		actions, err := permittedActions(ctx, db, userID, Scope{DomainID: domainID})
		if err != nil || !actions[ActionDelegate] {
			return false, err
		}
	}
	return true, nil
}

// inSubtree reports whether domainID is ancestorID or below it.
func inSubtree(ctx context.Context, db queryer, ancestorID, domainID string) (bool, error) {
	var inside bool
	err := db.QueryRow(ctx, `WITH RECURSIVE chain(id,parent_id) AS (
		SELECT id,parent_id FROM domains WHERE id=$2
		UNION ALL
		SELECT parent.id,parent.parent_id FROM domains parent JOIN chain child ON parent.id=child.parent_id
	) SELECT EXISTS(SELECT 1 FROM chain WHERE id=$1)`, ancestorID, domainID).Scan(&inside)
	return inside, err
}

// Target names a group or role.
type Target struct {
	Type string `json:"type"`
	Name string `json:"name"`
	UID  string `json:"uid,omitempty"`
}

// Delegation gives the holders of Role some of an owner's actions in Domain
// and below it, or only on Targets.
type Delegation struct {
	ID          string     `json:"uid"`
	Domain      string     `json:"domain"`
	DomainID    string     `json:"domain_uid"`
	Role        string     `json:"role"`
	RoleID      string     `json:"role_uid"`
	Actions     []string   `json:"actions"`
	Targets     []Target   `json:"targets"`
	Description string     `json:"description"`
	CreatedAt   time.Time  `json:"created_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
}

type CreateDelegation struct {
	Domain, Role, Description   string
	Actions                     []string
	Targets                     []Target
	IdempotencyKey, RequestHash string
}

func validateDelegation(cmd CreateDelegation) error {
	if err := validateDomainPath("domain", cmd.Domain, true); err != nil {
		return err
	}
	if err := validateTypedName("role", cmd.Role, "role"); err != nil {
		return err
	}
	if len(cmd.Actions) == 0 {
		return &AppError{Kind: KindValidation, Field: "actions", Message: "choose at least one action"}
	}
	for index, action := range cmd.Actions {
		if !slices.Contains(DelegableActions, action) {
			return &AppError{Kind: KindValidation, Field: "actions", Message: fmt.Sprintf("unknown action %q", action)}
		}
		if slices.Contains(cmd.Actions[:index], action) {
			return &AppError{Kind: KindValidation, Field: "actions", Message: "actions must not repeat"}
		}
		if len(cmd.Targets) > 0 && slices.Contains(WholeDomainActions, action) {
			return &AppError{Kind: KindValidation, Field: "actions", Message: actionPhrases[action] + " applies to a whole domain, not to single groups or roles"}
		}
	}
	for index, target := range cmd.Targets {
		if target.Type != "group" && target.Type != "role" {
			return &AppError{Kind: KindValidation, Field: "targets", Message: "each target must be a group or a role"}
		}
		if err := validateTypedName("targets", target.Name, target.Type); err != nil {
			return err
		}
		for _, earlier := range cmd.Targets[:index] {
			if earlier.Type == target.Type && earlier.Name == target.Name {
				return &AppError{Kind: KindValidation, Field: "targets", Message: "targets must not repeat"}
			}
		}
	}
	return nil
}

// CreateDelegation needs the acting user to own the domain. Owners can do
// everything there, so they never hand out more than they have.
func (s *Service) CreateDelegation(ctx context.Context, cmd CreateDelegation) (Delegation, error) {
	cmd.Description = clean(cmd.Description)
	if err := validateDelegation(cmd); err != nil {
		return Delegation{}, err
	}
	var out Delegation
	err := s.transact(ctx, func(tx pgx.Tx) error {
		snapshot, replayed, err := s.claimCreate(ctx, tx, "delegations", cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if replayed {
			if err := authorizeReplay(ctx, tx, ActionDelegate, cmd.Domain); err != nil {
				return err
			}
			return json.Unmarshal(snapshot, &out)
		}
		domain, err := resolveDomain(ctx, tx, cmd.Domain)
		if err != nil {
			return err
		}
		if err := authorize(ctx, tx, ActionDelegate, Scope{DomainID: domain.ID}); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		if domain.ID != RootDomainID && slices.Contains(cmd.Actions, ActionManageUsers) {
			return &AppError{Kind: KindValidation, Field: "actions", Message: "users don't belong to domains, so manage users can only be given in the root domain"}
		}
		roleID, err := resolveName(ctx, tx, "roles", "name", "role", cmd.Role)
		if err != nil {
			return err
		}
		if err := requireActive(ctx, tx, "roles", "role", roleID); err != nil {
			return err
		}
		// The role comes from the delegation's domain, like its targets, and
		// isn't r_iam_user, which would give the rights to everyone.
		var roleDomainID string
		var builtin bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(domain_id,$2)::text,builtin FROM roles WHERE id=$1`, roleID, RootDomainID).Scan(&roleDomainID, &builtin); err != nil {
			return databaseError(err, "role")
		}
		if builtin {
			return &AppError{Kind: KindValidation, Field: "role", Message: cmd.Role + " is every user's role, so it can't carry a delegation"}
		}
		if inside, err := inSubtree(ctx, tx, domain.ID, roleDomainID); err != nil {
			return err
		} else if !inside {
			return &AppError{Kind: KindValidation, Field: "role", Message: cmd.Role + " is outside domain " + displayPath(domain.Path)}
		}
		targetIDs := make([]string, len(cmd.Targets))
		for index, target := range cmd.Targets {
			id, err := resolveName(ctx, tx, target.Type+"s", "name", target.Type, target.Name)
			if err != nil {
				return err
			}
			scope, err := scopeOf(ctx, tx, target.Type, id)
			if err != nil {
				return err
			}
			inside, err := inSubtree(ctx, tx, domain.ID, scope.DomainID)
			if err != nil {
				return err
			}
			if !inside {
				return &AppError{Kind: KindValidation, Field: "targets", Message: target.Name + " is outside domain " + displayPath(domain.Path)}
			}
			targetIDs[index] = id
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO delegations(domain_id,role_id,actions,description) VALUES($1,$2,$3,$4) RETURNING id::text`,
			domain.ID, roleID, cmd.Actions, cmd.Description).Scan(&id); err != nil {
			return databaseError(err, "delegation")
		}
		for index, target := range cmd.Targets {
			if _, err := tx.Exec(ctx, `INSERT INTO delegation_targets(delegation_id,`+target.Type+`_id) VALUES($1,$2)`, id, targetIDs[index]); err != nil {
				return databaseError(err, "delegation target")
			}
		}
		if out, err = loadDelegation(ctx, tx, id); err != nil {
			return err
		}
		if err := s.recordGeneric(ctx, tx, "delegation.created", map[string]string{"delegation_id": id, "role_id": roleID, "domain_id": domain.ID}); err != nil {
			return err
		}
		return s.finishCreate(ctx, tx, "delegations", cmd.IdempotencyKey, cmd.RequestHash, id, out)
	})
	return out, err
}

// EndDelegation stops a delegation; its record stays in the history.
func (s *Service) EndDelegation(ctx context.Context, id string) (bool, error) {
	ended := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		delegation, err := loadDelegation(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := authorize(ctx, tx, ActionDelegate, Scope{DomainID: delegation.DomainID}); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE delegations SET ended_at=transaction_timestamp() WHERE id=$1 AND ended_at IS NULL`, id)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		ended = true
		return s.recordGeneric(ctx, tx, "delegation.ended", map[string]string{"delegation_id": id, "role_id": delegation.RoleID, "domain_id": delegation.DomainID})
	})
	return ended, err
}

func (s *Service) GetDelegation(ctx context.Context, id string) (Delegation, error) {
	return loadDelegation(ctx, s.pool, id)
}

// ListDelegations lists active delegations, in one domain or everywhere.
func (s *Service) ListDelegations(ctx context.Context, domainPath string) ([]Delegation, error) {
	if domainPath == "" {
		return listDelegations(ctx, s.pool, "")
	}
	domain, err := s.FindDomainByPath(ctx, domainPath)
	if err != nil {
		return nil, err
	}
	return listDelegations(ctx, s.pool, domain.ID)
}

const delegationColumns = `delegation.id::text,domain.path,domain.id::text,role.name,role.id::text,delegation.actions,
	delegation.description,delegation.created_at,delegation.ended_at`

func scanDelegation(row pgx.Row) (Delegation, error) {
	var d Delegation
	err := row.Scan(&d.ID, &d.Domain, &d.DomainID, &d.Role, &d.RoleID, &d.Actions, &d.Description, &d.CreatedAt, &d.EndedAt)
	return d, err
}

func listDelegations(ctx context.Context, db queryer, domainID string) ([]Delegation, error) {
	rows, err := db.Query(ctx, `SELECT `+delegationColumns+` FROM delegations delegation
		JOIN domains domain ON domain.id=delegation.domain_id JOIN roles role ON role.id=delegation.role_id
		WHERE delegation.ended_at IS NULL AND ($1='' OR delegation.domain_id::text=$1)
		ORDER BY domain.path,role.name,delegation.id`, domainID)
	if err != nil {
		return nil, err
	}
	values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Delegation, error) { return scanDelegation(row) })
	if err != nil {
		return nil, err
	}
	for index := range values {
		if values[index].Targets, err = delegationTargets(ctx, db, values[index].ID); err != nil {
			return nil, err
		}
	}
	return values, nil
}

func loadDelegation(ctx context.Context, db queryer, id string) (Delegation, error) {
	d, err := scanDelegation(db.QueryRow(ctx, `SELECT `+delegationColumns+` FROM delegations delegation
		JOIN domains domain ON domain.id=delegation.domain_id JOIN roles role ON role.id=delegation.role_id
		WHERE delegation.id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return d, &AppError{Kind: KindNotFound, Message: "delegation was not found"}
	}
	if err != nil {
		return d, databaseError(err, "delegation")
	}
	d.Targets, err = delegationTargets(ctx, db, id)
	return d, err
}

func delegationTargets(ctx context.Context, db queryer, id string) ([]Target, error) {
	rows, err := db.Query(ctx, `SELECT CASE WHEN target.role_id IS NOT NULL THEN 'role' ELSE 'group' END,
		COALESCE(role.name,grp.name),COALESCE(role.id,grp.id)::text
		FROM delegation_targets target LEFT JOIN roles role ON role.id=target.role_id LEFT JOIN groups grp ON grp.id=target.group_id
		WHERE target.delegation_id=$1 ORDER BY 1,2`, id)
	if err != nil {
		return nil, err
	}
	values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Target, error) {
		var target Target
		return target, row.Scan(&target.Type, &target.Name, &target.UID)
	})
	if values == nil {
		values = []Target{}
	}
	return values, err
}

// CatalogChoice is a group or role offered in a form, with its domain path.
type CatalogChoice struct {
	Name, Domain string
}

// DelegationChoices are what a delegation in a domain may name: the groups
// and roles of the domain and below, built-in ones left out. The role that
// carries it is one of Roles too.
type DelegationChoices struct {
	Groups, Roles []CatalogChoice
}

// DelegationChoices lists them for the domain domainID.
func (s *Service) DelegationChoices(ctx context.Context, domainID string) (DelegationChoices, error) {
	var choices DelegationChoices
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE subtree(id) AS (
			SELECT id FROM domains WHERE id=$1
			UNION ALL
			SELECT child.id FROM domains child JOIN subtree parent ON child.parent_id=parent.id
		)
		SELECT 'role',role.name,domain.path FROM roles role JOIN domains domain ON domain.id=role.domain_id
		WHERE role.status='active' AND NOT role.builtin AND role.domain_id IN (SELECT id FROM subtree)
		UNION ALL
		SELECT 'group',grp.name,domain.path FROM groups grp JOIN domains domain ON domain.id=grp.domain_id
		WHERE grp.status='active' AND NOT grp.builtin AND grp.domain_id IN (SELECT id FROM subtree)
		ORDER BY 1,2`, domainID)
	if err != nil {
		return choices, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var choice CatalogChoice
		if err := rows.Scan(&kind, &choice.Name, &choice.Domain); err != nil {
			return choices, err
		}
		if kind == "group" {
			choices.Groups = append(choices.Groups, choice)
		} else {
			choices.Roles = append(choices.Roles, choice)
		}
	}
	return choices, rows.Err()
}
