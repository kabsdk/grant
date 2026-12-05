package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
)

// RootDomainID is the top of the domain tree. Its owners run all of Grant.
const RootDomainID = "00000000-0000-7000-8000-000000000000"

// A domain is a folder for users, groups, and roles. Its owners can do
// everything in it and in every domain below it.
type Domain struct {
	ID          string    `json:"uid"`
	ParentID    string    `json:"parent_uid,omitempty"`
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	DisplayName string    `json:"display_name"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	Revision    int64     `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Builtin marks the root and ldap domains, which can't be retired.
	Builtin bool `json:"builtin"`
}

type CreateDomain struct {
	Parent, Name, DisplayName, Description string
	// Owners are usernames. Without any, the owners above run the domain.
	Owners                      []string
	IdempotencyKey, RequestHash string
}

type DomainDetail struct {
	Domain      Domain           `json:"domain"`
	Owners      []DomainOwner    `json:"owners"`
	Subdomains  []Domain         `json:"subdomains"`
	Users       []DomainResource `json:"users"`
	Groups      []DomainResource `json:"groups"`
	Roles       []DomainResource `json:"roles"`
	Delegations []Delegation     `json:"delegations"`
}

type DomainResource struct {
	ID          string `json:"uid"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
}

type DomainOwner struct {
	UserID   string    `json:"user_uid"`
	Username string    `json:"username"`
	Since    time.Time `json:"since"`
	// Permanent marks the break-glass administrator's root ownership.
	Permanent bool `json:"permanent"`
}

var domainName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func validateDomainName(field, value string) error {
	if !domainName.MatchString(value) {
		return &AppError{Kind: KindValidation, Field: field, Message: field +
			" must be 1–63 lowercase letters, digits, dots, underscores, or hyphens, like kubernetes"}
	}
	return nil
}

// validateDomainPath checks a path such as infra/kubernetes. The root domain's
// path is empty.
func validateDomainPath(field, value string, allowRoot bool) error {
	if value == "" {
		if allowRoot {
			return nil
		}
		return &AppError{Kind: KindValidation, Field: field, Message: field + " is required"}
	}
	parts := strings.Split(value, "/")
	if len(parts) > 5 {
		return &AppError{Kind: KindValidation, Field: field, Message: field + " must not exceed five domain levels"}
	}
	for _, part := range parts {
		if err := validateDomainName(field, part); err != nil {
			return err
		}
	}
	return nil
}

func catalogPath(domainPath, name string) string {
	if domainPath == "" {
		return name
	}
	return domainPath + "/" + name
}

const domainColumns = `id::text,COALESCE(parent_id::text,''),name,path,display_name,description,status,revision,created_at,updated_at,builtin`

func domainTargets(d *Domain) []any {
	return []any{&d.ID, &d.ParentID, &d.Name, &d.Path, &d.DisplayName, &d.Description, &d.Status, &d.Revision, &d.CreatedAt, &d.UpdatedAt,
		&d.Builtin}
}

// resolveDomain finds an active domain by path for a command.
func resolveDomain(ctx context.Context, tx pgx.Tx, path string) (Domain, error) {
	if err := validateDomainPath("domain", path, true); err != nil {
		return Domain{}, err
	}
	var domain Domain
	err := tx.QueryRow(ctx, `SELECT `+domainColumns+` FROM domains WHERE path=$1 FOR SHARE`, path).Scan(domainTargets(&domain)...)
	if err != nil {
		return Domain{}, scanNotFound(err, "domain")
	}
	if domain.Status != "active" {
		return Domain{}, &AppError{Kind: KindConflict, Field: "domain", Message: "domain " + displayPath(path) + " is retired"}
	}
	return domain, nil
}

// resolvePlacement finds the active domain that something new is created
// in or moved to. The built-in ldap domain holds only g_ldap_reader.
func resolvePlacement(ctx context.Context, tx pgx.Tx, path string) (Domain, error) {
	domain, err := resolveDomain(ctx, tx, path)
	if err != nil {
		return Domain{}, err
	}
	if domain.Path == LDAPDomainPath {
		return Domain{}, &AppError{Kind: KindImmutable, Field: "domain",
			Message: "the ldap domain is built in and holds only " + LDAPReaderGroupName}
	}
	return domain, nil
}

func displayPath(path string) string {
	if path == "" {
		return "(root)"
	}
	return path
}

func (s *Service) CreateDomain(ctx context.Context, cmd CreateDomain) (Domain, error) {
	cmd.DisplayName, cmd.Description = clean(cmd.DisplayName), clean(cmd.Description)
	if err := validateDomainName("name", cmd.Name); err != nil {
		return Domain{}, err
	}
	if err := validateDomainPath("parent", cmd.Parent, true); err != nil {
		return Domain{}, err
	}
	if err := required("display_name", cmd.DisplayName); err != nil {
		return Domain{}, err
	}
	var out Domain
	err := s.transact(ctx, func(tx pgx.Tx) error {
		snapshot, replayed, err := s.claimCreate(ctx, tx, "domains", cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if replayed {
			if err := authorizeReplay(ctx, tx, ActionManageDomains, cmd.Parent); err != nil {
				return err
			}
			return json.Unmarshal(snapshot, &out)
		}
		parent, err := resolvePlacement(ctx, tx, cmd.Parent)
		if err != nil {
			return err
		}
		if err := authorize(ctx, tx, ActionManageDomains, Scope{DomainID: parent.ID}); err != nil {
			return err
		}
		path := catalogPath(parent.Path, cmd.Name)
		if err := validateDomainPath("path", path, false); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `INSERT INTO domains(parent_id,name,path,display_name,description)
			VALUES($1,$2,$3,$4,$5) RETURNING `+domainColumns,
			parent.ID, cmd.Name, path, cmd.DisplayName, cmd.Description).Scan(domainTargets(&out)...)
		if err != nil {
			return databaseError(err, "domain "+path)
		}
		if err := s.recordGeneric(ctx, tx, "domain.created", map[string]string{"domain_id": out.ID}); err != nil {
			return err
		}
		for _, username := range cmd.Owners {
			if err := s.addOwner(ctx, tx, out, username); err != nil {
				return err
			}
		}
		return s.finishCreate(ctx, tx, "domains", cmd.IdempotencyKey, cmd.RequestHash, out.ID, out)
	})
	return out, err
}

// DomainPatch changes how a domain is shown. Its name and place never change.
type DomainPatch struct {
	ID, DisplayName, Description string
	ExpectedRevision             int64
}

// PatchDomain changes a domain's display name and description. The domain's
// own owners may do it; the built-in domains stay as they are.
func (s *Service) PatchDomain(ctx context.Context, cmd DomainPatch) (Domain, error) {
	cmd.DisplayName, cmd.Description = clean(cmd.DisplayName), clean(cmd.Description)
	if err := required("display_name", cmd.DisplayName); err != nil {
		return Domain{}, err
	}
	var out Domain
	err := s.transact(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+domainColumns+` FROM domains WHERE id=$1 FOR UPDATE`, cmd.ID).Scan(domainTargets(&out)...)
		if err != nil {
			return databaseError(scanNotFound(err, "domain"), "domain")
		}
		if out.Builtin {
			return &AppError{Kind: KindImmutable, Message: "the " + displayPath(out.Path) + " domain is built in and can't be changed"}
		}
		// A retired domain has no owners left to ask, so this comes first.
		if out.Status != "active" {
			return &AppError{Kind: KindConflict, Message: "domain " + out.Path + " is retired; restore it first"}
		}
		if err := authorize(ctx, tx, ActionManageDomains, Scope{DomainID: out.ID}); err != nil {
			return err
		}
		if cmd.ExpectedRevision != 0 && out.Revision != cmd.ExpectedRevision {
			return precondition("domain")
		}
		if cmd.DisplayName == out.DisplayName && cmd.Description == out.Description {
			return nil
		}
		data := map[string]string{"domain_id": out.ID}
		noteChange(data, "display_name", out.DisplayName, cmd.DisplayName)
		noteChange(data, "description", out.Description, cmd.Description)
		err = tx.QueryRow(ctx, `UPDATE domains SET display_name=$2,description=$3,revision=revision+1,updated_at=transaction_timestamp()
			WHERE id=$1 RETURNING `+domainColumns, out.ID, cmd.DisplayName, cmd.Description).Scan(domainTargets(&out)...)
		if err != nil {
			return databaseError(err, "domain")
		}
		return s.recordGeneric(ctx, tx, "domain.updated", data)
	})
	return out, err
}

func (s *Service) ListDomains(ctx context.Context) ([]Domain, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+domainColumns+` FROM domains ORDER BY CASE WHEN path='' THEN 0 ELSE 1 END,path`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Domain, error) {
		var domain Domain
		return domain, row.Scan(domainTargets(&domain)...)
	})
}

func (s *Service) FindDomainByPath(ctx context.Context, path string) (Domain, error) {
	if err := validateDomainPath("path", path, true); err != nil {
		return Domain{}, err
	}
	var domain Domain
	err := s.pool.QueryRow(ctx, `SELECT `+domainColumns+` FROM domains WHERE path=$1`, path).Scan(domainTargets(&domain)...)
	return domain, scanNotFound(err, "domain")
}

func (s *Service) GetDomainDetail(ctx context.Context, path string) (DomainDetail, error) {
	domain, err := s.FindDomainByPath(ctx, path)
	if err != nil {
		return DomainDetail{}, err
	}
	return s.domainDetail(ctx, domain)
}

func (s *Service) GetDomainDetailByID(ctx context.Context, id string) (DomainDetail, error) {
	var domain Domain
	err := s.pool.QueryRow(ctx, `SELECT `+domainColumns+` FROM domains WHERE id=$1`, id).Scan(domainTargets(&domain)...)
	if err != nil {
		return DomainDetail{}, databaseError(scanNotFound(err, "domain"), "domain")
	}
	return s.domainDetail(ctx, domain)
}

func (s *Service) domainDetail(ctx context.Context, domain Domain) (DomainDetail, error) {
	detail := DomainDetail{Domain: domain}
	var err error
	if detail.Owners, err = listOwners(ctx, s.pool, domain.ID); err != nil {
		return detail, err
	}
	rows, err := s.pool.Query(ctx, `SELECT `+domainColumns+` FROM domains WHERE parent_id=$1 ORDER BY name`, domain.ID)
	if err != nil {
		return detail, err
	}
	if detail.Subdomains, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (Domain, error) {
		var child Domain
		return child, row.Scan(domainTargets(&child)...)
	}); err != nil {
		return detail, err
	}
	for _, list := range []struct {
		target *[]DomainResource
		query  string
	}{
		{&detail.Users, `SELECT id::text,username,display_name,status FROM users WHERE domain_id=$1 AND NOT is_break_glass ORDER BY username`},
		{&detail.Groups, `SELECT id::text,name,display_name,status FROM groups WHERE domain_id=$1 ORDER BY name`},
		{&detail.Roles, `SELECT id::text,name,display_name,status FROM roles WHERE domain_id=$1 ORDER BY name`},
	} {
		rows, err := s.pool.Query(ctx, list.query, domain.ID)
		if err != nil {
			return detail, err
		}
		values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DomainResource, error) {
			var value DomainResource
			return value, row.Scan(&value.ID, &value.Name, &value.DisplayName, &value.Status)
		})
		if err != nil {
			return detail, err
		}
		*list.target = values
	}
	detail.Delegations, err = listDelegations(ctx, s.pool, domain.ID)
	return detail, err
}

func listOwners(ctx context.Context, db queryer, domainID string) ([]DomainOwner, error) {
	rows, err := db.Query(ctx, `SELECT usr.id::text,usr.username,owner.created_at,
		usr.is_break_glass AND owner.domain_id=$2::uuid
		FROM domain_owners owner JOIN users usr ON usr.id=owner.user_id
		WHERE owner.domain_id=$1 AND owner.ended_at IS NULL ORDER BY usr.username`, domainID, RootDomainID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (DomainOwner, error) {
		var owner DomainOwner
		return owner, row.Scan(&owner.UserID, &owner.Username, &owner.Since, &owner.Permanent)
	})
}

// ListDomainOwners lists the owners of a domain.
func (s *Service) ListDomainOwners(ctx context.Context, path string) ([]DomainOwner, error) {
	domain, err := s.FindDomainByPath(ctx, path)
	if err != nil {
		return nil, err
	}
	return listOwners(ctx, s.pool, domain.ID)
}

// authorizeOwners allows changing a domain's owner list to the owners above
// it; the root domain's owners manage the root's own list.
func authorizeOwners(ctx context.Context, db queryer, domain Domain) error {
	scope := Scope{DomainID: domain.ParentID}
	if domain.ParentID == "" {
		scope.DomainID = RootDomainID
	}
	return authorize(ctx, db, ActionManageOwners, scope)
}

// AddDomainOwner makes a user an owner of a domain.
func (s *Service) AddDomainOwner(ctx context.Context, path, username string) (bool, error) {
	added := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		domain, err := resolveDomain(ctx, tx, path)
		if err != nil {
			return err
		}
		before, err := ownerCount(ctx, tx, domain.ID)
		if err != nil {
			return err
		}
		if err := s.addOwner(ctx, tx, domain, username); err != nil {
			return err
		}
		after, err := ownerCount(ctx, tx, domain.ID)
		added = after > before
		return err
	})
	return added, err
}

func ownerCount(ctx context.Context, tx pgx.Tx, domainID string) (int, error) {
	var count int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM domain_owners WHERE domain_id=$1 AND ended_at IS NULL`, domainID).Scan(&count)
	return count, err
}

func (s *Service) addOwner(ctx context.Context, tx pgx.Tx, domain Domain, username string) error {
	if err := authorizeOwners(ctx, tx, domain); err != nil {
		return err
	}
	if err := requireConfirmed(ctx, tx); err != nil {
		return err
	}
	if err := validateMachineName("username", username); err != nil {
		return err
	}
	var userID, status, kind string
	if err := tx.QueryRow(ctx, `SELECT id::text,status,kind FROM users WHERE username=$1 FOR SHARE`, username).Scan(&userID, &status, &kind); err != nil {
		return scanNotFound(err, "user")
	}
	if status != "active" {
		return &AppError{Kind: KindConflict, Field: "username", Message: "only active users can be owners"}
	}
	var already bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domain_owners
		WHERE domain_id=$1 AND user_id=$2 AND ended_at IS NULL)`, domain.ID, userID).Scan(&already); err != nil {
		return err
	}
	if already {
		return nil
	}
	if domain.ID == RootDomainID {
		if kind != UserKindPerson {
			return &AppError{Kind: KindConflict, Field: "username", Message: "only a person may be a root owner"}
		}
		var hasToken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM api_tokens WHERE user_id=$1
			AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>transaction_timestamp()))`, userID).Scan(&hasToken); err != nil {
			return err
		}
		if hasToken {
			return &AppError{Kind: KindConflict, Field: "username", Message: "revoke the user's active API tokens before making them a root owner"}
		}
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO domain_owners(domain_id,user_id) VALUES($1,$2)
		ON CONFLICT (domain_id,user_id) WHERE ended_at IS NULL DO NOTHING RETURNING id::text`, domain.ID, userID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return databaseError(err, "owner")
	}
	return s.recordGeneric(ctx, tx, "domain_owner.added", map[string]string{"domain_id": domain.ID, "user_id": userID})
}

// RemoveDomainOwner ends a user's ownership of a domain.
func (s *Service) RemoveDomainOwner(ctx context.Context, path, username string) (bool, error) {
	removed := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		domain, err := resolveDomain(ctx, tx, path)
		if err != nil {
			return err
		}
		if err := authorizeOwners(ctx, tx, domain); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		var userID string
		err = tx.QueryRow(ctx, `UPDATE domain_owners owner SET ended_at=transaction_timestamp()
			FROM users usr WHERE usr.id=owner.user_id AND usr.username=$2 AND owner.domain_id=$1 AND owner.ended_at IS NULL
			RETURNING usr.id::text`, domain.ID, username).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError(err, "owner")
		}
		removed = true
		return s.recordGeneric(ctx, tx, "domain_owner.removed", map[string]string{"domain_id": domain.ID, "user_id": userID})
	})
	return removed, err
}

// DomainContents lists what is still active or disabled directly inside a
// domain. A domain can only be retired once this is empty.
type DomainContents struct {
	Subdomains []DomainResource `json:"subdomains"`
	Users      []DomainResource `json:"users"`
	Groups     []DomainResource `json:"groups"`
	Roles      []DomainResource `json:"roles"`
}

func (c DomainContents) Empty() bool {
	return len(c.Subdomains)+len(c.Users)+len(c.Groups)+len(c.Roles) == 0
}

func domainContents(ctx context.Context, db queryer, domainID string) (DomainContents, error) {
	var contents DomainContents
	for _, list := range []struct {
		target *[]DomainResource
		query  string
	}{
		{&contents.Subdomains, `SELECT id::text,path,display_name,status FROM domains WHERE parent_id=$1 AND status<>'retired' ORDER BY name`},
		{&contents.Users, `SELECT id::text,username,display_name,status FROM users WHERE domain_id=$1 AND status<>'retired' AND NOT is_break_glass ORDER BY username`},
		{&contents.Groups, `SELECT id::text,name,display_name,status FROM groups WHERE domain_id=$1 AND status<>'retired' ORDER BY name`},
		{&contents.Roles, `SELECT id::text,name,display_name,status FROM roles WHERE domain_id=$1 AND status<>'retired' ORDER BY name`},
	} {
		rows, err := db.Query(ctx, list.query, domainID)
		if err != nil {
			return contents, err
		}
		values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DomainResource, error) {
			var value DomainResource
			return value, row.Scan(&value.ID, &value.Name, &value.DisplayName, &value.Status)
		})
		if err != nil {
			return contents, err
		}
		*list.target = values
	}
	return contents, nil
}

// GetDomainContents shows what must be moved or retired before a domain can be
// retired.
func (s *Service) GetDomainContents(ctx context.Context, path string) (DomainContents, error) {
	domain, err := s.FindDomainByPath(ctx, path)
	if err != nil {
		return DomainContents{}, err
	}
	return domainContents(ctx, s.pool, domain.ID)
}

type DomainStatus struct {
	Path   string
	Status string // "retired" or "active" (restore)
	// RetireContents also retires everything still inside, after the caller
	// has shown the list.
	RetireContents   bool
	ExpectedRevision int64
}

// SetDomainStatus retires an empty domain, or restores a retired one. What
// was inside a restored domain stays retired until it is restored too.
func (s *Service) SetDomainStatus(ctx context.Context, cmd DomainStatus) (Domain, error) {
	var out Domain
	err := s.transact(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+domainColumns+` FROM domains WHERE path=$1 FOR UPDATE`, cmd.Path).Scan(domainTargets(&out)...)
		if err != nil {
			return scanNotFound(err, "domain")
		}
		if out.ID == RootDomainID {
			return &AppError{Kind: KindImmutable, Message: "the root domain can't be retired"}
		}
		if out.Builtin {
			return &AppError{Kind: KindImmutable, Message: "the " + out.Path + " domain is built in and can't be retired"}
		}
		if err := authorize(ctx, tx, ActionManageDomains, Scope{DomainID: out.ParentID}); err != nil {
			return err
		}
		if cmd.ExpectedRevision != 0 && out.Revision != cmd.ExpectedRevision {
			return precondition("domain")
		}
		if cmd.Status != "retired" && cmd.Status != "active" {
			return &AppError{Kind: KindValidation, Field: "status", Message: "status must be retired or active"}
		}
		if cmd.Status == out.Status {
			return nil
		}
		if cmd.Status == "active" {
			var parentStatus string
			if err := tx.QueryRow(ctx, `SELECT status FROM domains WHERE id=$1`, out.ParentID).Scan(&parentStatus); err != nil {
				return err
			}
			if parentStatus != "active" {
				return &AppError{Kind: KindConflict, Message: "restore the domain above it first"}
			}
		} else {
			contents, err := domainContents(ctx, tx, out.ID)
			if err != nil {
				return err
			}
			if !contents.Empty() && !cmd.RetireContents {
				return &AppError{Kind: KindConflict, Message: "the domain still contains things; move or retire them first"}
			}
			if err := lockSubtree(ctx, tx, out.ID); err != nil {
				return err
			}
			if err := s.retireContents(ctx, tx, contents); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE domain_owners SET ended_at=transaction_timestamp() WHERE domain_id=$1 AND ended_at IS NULL`, out.ID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE delegations SET ended_at=transaction_timestamp() WHERE domain_id=$1 AND ended_at IS NULL`, out.ID); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `UPDATE domains SET status=$2,revision=revision+1,updated_at=transaction_timestamp()
			WHERE id=$1 RETURNING `+domainColumns, out.ID, cmd.Status).Scan(domainTargets(&out)...)
		if err != nil {
			return err
		}
		event := "domain.retired"
		if cmd.Status == "active" {
			event = "domain.restored"
		} else if err := s.disableServicesOfRetiredDomains(ctx, tx); err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, event, map[string]string{"domain_id": out.ID})
	})
	return out, err
}

// lockSubtree locks every user, group, and role in a domain and below, in
// that order. Deciding a request locks its subject and then its target, so
// both take locks in the same order and can't deadlock.
func lockSubtree(ctx context.Context, tx pgx.Tx, domainID string) error {
	rows, err := tx.Query(ctx, `WITH RECURSIVE subtree(id) AS (
		SELECT $1::uuid UNION ALL SELECT child.id FROM domains child JOIN subtree ON child.parent_id=subtree.id
	) SELECT id::text FROM users WHERE domain_id IN (SELECT id FROM subtree) ORDER BY id`, domainID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if err := accountstate.LockUsers(ctx, tx, ids...); err != nil {
		return err
	}
	for _, table := range []string{"users", "groups", "roles"} {
		if _, err := tx.Exec(ctx, `WITH RECURSIVE subtree(id) AS (
			SELECT $1::uuid UNION ALL SELECT child.id FROM domains child JOIN subtree ON child.parent_id=subtree.id
		) SELECT 1 FROM `+table+` WHERE domain_id IN (SELECT id FROM subtree) ORDER BY id FOR UPDATE`, domainID); err != nil {
			return err
		}
	}
	return nil
}

// retireContents retires subdomains (with their contents), users, groups, and
// roles in one transaction.
func (s *Service) retireContents(ctx context.Context, tx pgx.Tx, contents DomainContents) error {
	for _, child := range contents.Subdomains {
		nested, err := domainContents(ctx, tx, child.ID)
		if err != nil {
			return err
		}
		if err := s.retireContents(ctx, tx, nested); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE domain_owners SET ended_at=transaction_timestamp() WHERE domain_id=$1 AND ended_at IS NULL`, child.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE delegations SET ended_at=transaction_timestamp() WHERE domain_id=$1 AND ended_at IS NULL`, child.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE domains SET status='retired',revision=revision+1,updated_at=transaction_timestamp() WHERE id=$1`, child.ID); err != nil {
			return err
		}
		if err := s.recordGeneric(ctx, tx, "domain.retired", map[string]string{"domain_id": child.ID}); err != nil {
			return err
		}
	}
	for _, item := range []struct {
		kind  string
		items []DomainResource
	}{{"user", contents.Users}, {"group", contents.Groups}, {"role", contents.Roles}} {
		for _, resource := range item.items {
			if err := s.retire(ctx, tx, item.kind, resource.ID); err != nil {
				return fmt.Errorf("retire %s %s: %w", item.kind, resource.Name, err)
			}
		}
	}
	return nil
}
