package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"grant/internal/change"
	"grant/internal/services"

	"github.com/jackc/pgx/v5"
)

// Services are what people see in My account: something they use, such as
// Matrix, where to find it, and the roles they can request for it. A service
// lives in a domain, and its owners edit it. It offers only requestable roles
// from its own domain or the domains below it, the same reach its owners have.
// Requests made from My account use the normal request rules and approvers.

type CreateService struct {
	Name, Domain, DisplayName, Description, URL string
	IdempotencyKey, RequestHash                 string
}

// ServicePatch changes a service found by ID, or by name when ID is empty.
type ServicePatch struct {
	ID, Name         string
	DisplayName      *string
	Description      *string
	URL              *string
	Status           *string
	Domain           *string
	ExpectedRevision int64
}

// ServiceRoleCommand adds or removes an offered role. The service is found by
// ID, or by name when ID is empty.
type ServiceRoleCommand struct {
	ServiceID, ServiceName, RoleName string
}

// ServiceAudienceCommand adds a group to who may ask for a service's roles,
// or removes one. The service is found by ID, or by name when ID is empty.
type ServiceAudienceCommand struct {
	ServiceID, ServiceName, GroupName string
}

// ServiceRole is an offered role as the service's page shows it. InDomain is
// false when the role is outside the service's domain, for example after a
// move; My account does not show it then.
type ServiceRole struct {
	ID, Name, DisplayName, Status, Domain string
	Requestable, InDomain                 bool
}

// inServiceDomain is true when a role belongs to the service's domain or one
// below it. The query joins the domains as service_domain and role_domain.
const inServiceDomain = `(service_domain.path='' OR role_domain.path=service_domain.path
	OR starts_with(role_domain.path,service_domain.path||'/'))`

func inDomain(servicePath, rolePath string) bool {
	return servicePath == "" || rolePath == servicePath || strings.HasPrefix(rolePath, servicePath+"/")
}

type ServiceDetail struct {
	Service services.Service
	Roles   []ServiceRole
}

const serviceColumns = `service.id::text,service.name,(SELECT path FROM domains WHERE domains.id=service.domain_id),
	service.display_name,service.description,service.url,service.status,service.revision,service.created_at,service.updated_at,
	ARRAY(SELECT role.name FROM service_roles offered JOIN roles role ON role.id=offered.role_id
		WHERE offered.service_id=service.id ORDER BY role.name),
	ARRAY(SELECT grp.name FROM service_audience audience JOIN groups grp ON grp.id=audience.group_id
		WHERE audience.service_id=service.id ORDER BY grp.name)`

func serviceTargets(v *services.Service) []any {
	return []any{&v.ID, &v.Name, &v.Domain, &v.DisplayName, &v.Description, &v.URL, &v.Status, &v.Revision,
		&v.CreatedAt, &v.UpdatedAt, &v.Roles, &v.Audience}
}

func validateServiceURL(value string) error {
	parsed, err := url.Parse(value)
	if value != "" && (err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" ||
		strings.ContainsAny(value, " \t\r\n") || len(value) > 2048) {
		return &AppError{Kind: KindValidation, Field: "url", Message: "url must be an http:// or https:// address"}
	}
	return nil
}

func (s *Service) CreateService(ctx context.Context, cmd CreateService) (services.Service, error) {
	cmd.DisplayName, cmd.Description, cmd.URL = clean(cmd.DisplayName), clean(cmd.Description), clean(cmd.URL)
	if err := validateMachineName("name", cmd.Name); err != nil {
		return services.Service{}, err
	}
	if err := required("display_name", cmd.DisplayName); err != nil {
		return services.Service{}, err
	}
	if err := validateServiceURL(cmd.URL); err != nil {
		return services.Service{}, err
	}
	var out services.Service
	err := s.transact(ctx, func(tx pgx.Tx) error {
		snapshot, replayed, err := s.claimCreate(ctx, tx, "services", cmd.IdempotencyKey, cmd.RequestHash)
		if err != nil {
			return err
		}
		if replayed {
			if err := authorizeReplay(ctx, tx, ActionManageCatalog, cmd.Domain); err != nil {
				return err
			}
			return json.Unmarshal(snapshot, &out)
		}
		domain, err := resolvePlacement(ctx, tx, cmd.Domain)
		if err != nil {
			return err
		}
		if err := authorize(ctx, tx, ActionManageCatalog, Scope{DomainID: domain.ID}); err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `WITH service AS (INSERT INTO services (name,domain_id,display_name,description,url)
			VALUES ($1,$2,$3,$4,$5) RETURNING *) SELECT `+serviceColumns+` FROM service`,
			cmd.Name, domain.ID, cmd.DisplayName, cmd.Description, cmd.URL).Scan(serviceTargets(&out)...)
		if err != nil {
			return databaseError(err, "service "+cmd.Name)
		}
		if err := s.finishCreate(ctx, tx, "services", cmd.IdempotencyKey, cmd.RequestHash, out.ID, out); err != nil {
			return err
		}
		return s.recordGeneric(ctx, tx, "service.created", map[string]string{"service_id": out.ID})
	})
	return out, err
}

func (s *Service) PatchService(ctx context.Context, cmd ServicePatch) (services.Service, error) {
	where, key := "service.id=$1", cmd.ID
	if cmd.ID == "" {
		if err := validateMachineName("name", cmd.Name); err != nil {
			return services.Service{}, err
		}
		where, key = "service.name=$1", cmd.Name
	}
	var out services.Service
	err := s.transact(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+serviceColumns+` FROM services service WHERE `+where+` FOR UPDATE`, key).Scan(serviceTargets(&out)...)
		if err != nil {
			return databaseError(scanNotFound(err, "service"), "service")
		}
		if err := authorizeObject(ctx, tx, ActionManageCatalog, "service", out.ID); err != nil {
			return err
		}
		if out.Revision != cmd.ExpectedRevision {
			return precondition("service")
		}
		next := out
		applyStrings(&next.DisplayName, cmd.DisplayName, &next.Description, cmd.Description, &next.URL, cmd.URL,
			&next.Status, cmd.Status, &next.Domain, cmd.Domain)
		if next.DisplayName == out.DisplayName && next.Description == out.Description && next.URL == out.URL &&
			next.Status == out.Status && next.Domain == out.Domain {
			return nil
		}
		if err := required("display_name", next.DisplayName); err != nil {
			return err
		}
		if err := validateServiceURL(next.URL); err != nil {
			return err
		}
		if next.Status != "active" && next.Status != "disabled" {
			return &AppError{Kind: KindValidation, Field: "status", Message: "status must be active or disabled"}
		}
		domainID := ""
		if next.Domain != out.Domain {
			if domainID, err = moveTo(ctx, tx, ActionManageCatalog, next.Domain); err != nil {
				return err
			}
		} else if next.Status == "active" && out.Status != "active" {
			// A service in a retired domain stays disabled until the domain
			// is restored.
			if _, err := resolveDomain(ctx, tx, out.Domain); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `WITH service AS (UPDATE services SET display_name=$1,description=$2,url=$3,status=$4,
			domain_id=COALESCE(NULLIF($5,'')::uuid,domain_id),revision=revision+1,updated_at=transaction_timestamp()
			WHERE id=$6 RETURNING *) SELECT `+serviceColumns+` FROM service`,
			next.DisplayName, next.Description, next.URL, next.Status, domainID, out.ID).Scan(serviceTargets(&next)...)
		if err != nil {
			return databaseError(err, "service")
		}
		data := map[string]string{"service_id": out.ID}
		if next.Domain != out.Domain {
			data["moved_from"], data["moved_to"] = displayPath(out.Domain), displayPath(next.Domain)
		}
		noteChange(data, "display_name", out.DisplayName, next.DisplayName)
		noteChange(data, "description", out.Description, next.Description)
		noteChange(data, "url", out.URL, next.URL)
		event := "service.updated"
		switch {
		case out.Status == "active" && next.Status == "disabled":
			event = "service.disabled"
		case out.Status == "disabled" && next.Status == "active":
			event = "service.enabled"
		}
		out = next
		return s.recordGeneric(ctx, tx, event, data)
	})
	return out, err
}

func (s *Service) AddServiceRole(ctx context.Context, cmd ServiceRoleCommand) (RelationshipResult, error) {
	return s.changeServiceRole(ctx, cmd, true)
}

func (s *Service) RemoveServiceRole(ctx context.Context, cmd ServiceRoleCommand) (RelationshipResult, error) {
	return s.changeServiceRole(ctx, cmd, false)
}

// changeServiceRole offers a role in a service, or stops offering it. Offering
// needs authority over both; stopping only over the service. It locks the role
// before the service, like retiring a role and requesting one do, so none of
// them can deadlock another.
func (s *Service) changeServiceRole(ctx context.Context, cmd ServiceRoleCommand, add bool) (RelationshipResult, error) {
	if err := validateTypedName("role", cmd.RoleName, "role"); err != nil {
		return RelationshipResult{}, err
	}
	where, key := "id=$1", cmd.ServiceID
	if cmd.ServiceID == "" {
		if err := validateMachineName("service", cmd.ServiceName); err != nil {
			return RelationshipResult{}, err
		}
		where, key = "name=$1", cmd.ServiceName
	}
	var result RelationshipResult
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var serviceID, servicePath, roleID, rolePath, roleStatus string
		var requestable, builtin bool
		if err := tx.QueryRow(ctx, `SELECT id::text,(SELECT path FROM domains WHERE domains.id=roles.domain_id),status,requestable,builtin
			FROM roles WHERE name=$1 FOR SHARE`, cmd.RoleName).Scan(&roleID, &rolePath, &roleStatus, &requestable, &builtin); err != nil {
			return scanNotFound(err, "role "+cmd.RoleName)
		}
		if err := tx.QueryRow(ctx, `SELECT id::text,(SELECT path FROM domains WHERE domains.id=services.domain_id)
			FROM services WHERE `+where+` FOR UPDATE`, key).Scan(&serviceID, &servicePath); err != nil {
			return databaseError(scanNotFound(err, "service"), "service")
		}
		if err := authorizeObject(ctx, tx, ActionManageCatalog, "service", serviceID); err != nil {
			return err
		}
		var query string
		if add {
			if err := authorizeObject(ctx, tx, ActionManageCatalog, "role", roleID); err != nil {
				return err
			}
			if roleStatus != "active" {
				return &AppError{Kind: KindConflict, Field: "role", Message: cmd.RoleName + " is " + roleStatus}
			}
			if builtin || !requestable {
				return &AppError{Kind: KindConflict, Field: "role", Message: cmd.RoleName + " can't be requested; make it requestable first"}
			}
			if !inDomain(servicePath, rolePath) {
				return &AppError{Kind: KindConflict, Field: "role", Message: cmd.RoleName + " is in " + displayPath(rolePath) +
					"; a service in " + displayPath(servicePath) + " only offers roles from there or below"}
			}
			query = `INSERT INTO service_roles(service_id,role_id) VALUES($1,$2) ON CONFLICT DO NOTHING`
		} else {
			query = `DELETE FROM service_roles WHERE service_id=$1 AND role_id=$2`
		}
		tag, err := tx.Exec(ctx, query, serviceID, roleID)
		if err != nil {
			return databaseError(err, "service role")
		}
		result = RelationshipResult{Status: Added}
		event := "service.role_added"
		if !add {
			result.Status, event = Removed, "service.role_removed"
		}
		if tag.RowsAffected() == 0 {
			result.Status = AlreadyPresent
			if !add {
				result.Status = AlreadyAbsent
			}
			return nil
		}
		return s.serviceRoleChanged(ctx, tx, event, serviceID, roleID)
	})
	return result, err
}

func (s *Service) AddServiceAudience(ctx context.Context, cmd ServiceAudienceCommand) (RelationshipResult, error) {
	return s.changeServiceAudience(ctx, cmd, true)
}

func (s *Service) RemoveServiceAudience(ctx context.Context, cmd ServiceAudienceCommand) (RelationshipResult, error) {
	return s.changeServiceAudience(ctx, cmd, false)
}

// maxServiceAudience bounds who-can-ask lists; a longer one belongs in a
// group that includes the others.
const maxServiceAudience = 20

// ServiceAudienceRows are the groups whose members may ask for a service's
// roles, retired ones included, with how many people have each.
func (s *Service) ServiceAudienceRows(ctx context.Context, serviceID string) ([]CatalogRow, error) {
	rows, err := s.pool.Query(ctx, effectiveNow+`
		SELECT grp.id::text,grp.name,grp.display_name,COALESCE(d.path,''),grp.status,grp.builtin OR grp.protected,grp.requestable,
			grp.name='g_iam_user',grp.approvals_required,(SELECT count(*) FROM effective_groups e WHERE e.group_id=grp.id)
		FROM service_audience audience JOIN groups grp ON grp.id=audience.group_id LEFT JOIN domains d ON d.id=grp.domain_id
		WHERE audience.service_id=$1 ORDER BY grp.name`, serviceID)
	if err != nil {
		return nil, databaseError(err, "service")
	}
	return scanCatalogRows(rows)
}

// changeServiceAudience lets the members of a group ask for a service's
// roles, or stops it. Only the service's editors change it: naming a group
// here gives its members nothing, so it needs no authority over the group.
// Only an active group can be added; one retired later stays and lets
// nobody in. The history keeps the whole list after the change.
func (s *Service) changeServiceAudience(ctx context.Context, cmd ServiceAudienceCommand, add bool) (RelationshipResult, error) {
	if err := validateTypedName("group", cmd.GroupName, "group"); err != nil {
		return RelationshipResult{}, err
	}
	where, key := "id=$1", cmd.ServiceID
	if cmd.ServiceID == "" {
		if err := validateMachineName("service", cmd.ServiceName); err != nil {
			return RelationshipResult{}, err
		}
		where, key = "name=$1", cmd.ServiceName
	}
	var result RelationshipResult
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var groupID, groupStatus string
		if err := tx.QueryRow(ctx, `SELECT id::text,status FROM groups WHERE name=$1 FOR SHARE`, cmd.GroupName).Scan(&groupID, &groupStatus); err != nil {
			return scanNotFound(err, "group "+cmd.GroupName)
		}
		var serviceID string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM services WHERE `+where+` FOR UPDATE`, key).Scan(&serviceID); err != nil {
			return databaseError(scanNotFound(err, "service"), "service")
		}
		if err := authorizeObject(ctx, tx, ActionManageCatalog, "service", serviceID); err != nil {
			return err
		}
		var query string
		if add {
			if groupStatus != "active" {
				return &AppError{Kind: KindConflict, Field: "group", Message: cmd.GroupName + " is " + groupStatus}
			}
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM service_audience WHERE service_id=$1 AND group_id<>$2`, serviceID, groupID).Scan(&count); err != nil {
				return databaseError(err, "service")
			}
			if count >= maxServiceAudience {
				return &AppError{Kind: KindConflict, Field: "group", Message: "a service lets at most 20 groups ask; make a group that includes them"}
			}
			query = `INSERT INTO service_audience(service_id,group_id) VALUES($1,$2) ON CONFLICT DO NOTHING`
		} else {
			query = `DELETE FROM service_audience WHERE service_id=$1 AND group_id=$2`
		}
		tag, err := tx.Exec(ctx, query, serviceID, groupID)
		if err != nil {
			return databaseError(err, "service")
		}
		result = RelationshipResult{Status: Added}
		event := "service.audience_added"
		if !add {
			result.Status, event = Removed, "service.audience_removed"
		}
		if tag.RowsAffected() == 0 {
			result.Status = AlreadyPresent
			if !add {
				result.Status = AlreadyAbsent
			}
			return nil
		}
		var audience []string
		if err := tx.QueryRow(ctx, `UPDATE services SET revision=revision+1,updated_at=transaction_timestamp() WHERE id=$1
			RETURNING ARRAY(SELECT grp.name FROM service_audience audience JOIN groups grp ON grp.id=audience.group_id
				WHERE audience.service_id=$1 ORDER BY grp.name)`, serviceID).Scan(&audience); err != nil {
			return databaseError(err, "service")
		}
		return s.recordGeneric(ctx, tx, event, map[string]string{"service_id": serviceID, "group_id": groupID,
			"audience": strings.Join(audience, ",")})
	})
	return result, err
}

// serviceRoleChanged records an offered role coming or going. The service's
// revision moves too, because its API representation lists its roles.
func (s *Service) serviceRoleChanged(ctx context.Context, tx pgx.Tx, event, serviceID, roleID string) error {
	if _, err := tx.Exec(ctx, `UPDATE services SET revision=revision+1,updated_at=transaction_timestamp() WHERE id=$1`, serviceID); err != nil {
		return databaseError(err, "service")
	}
	return s.recordGeneric(ctx, tx, event, map[string]string{"service_id": serviceID, "role_id": roleID})
}

// stopOfferingRole removes a retiring role from every service.
func (s *Service) stopOfferingRole(ctx context.Context, tx pgx.Tx, roleID string) error {
	rows, err := tx.Query(ctx, `DELETE FROM service_roles WHERE role_id=$1 RETURNING service_id::text`, roleID)
	if err != nil {
		return databaseError(err, "service role")
	}
	serviceIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, serviceID := range serviceIDs {
		if err := s.serviceRoleChanged(ctx, tx, "service.role_removed", serviceID, roleID); err != nil {
			return err
		}
	}
	return nil
}

// disableServicesOfRetiredDomains hides the services of domains that were
// just retired. Restoring a domain leaves them disabled.
func (s *Service) disableServicesOfRetiredDomains(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `UPDATE services SET status='disabled',revision=revision+1,updated_at=transaction_timestamp()
		WHERE status='active' AND domain_id IN (SELECT id FROM domains WHERE status='retired') RETURNING id::text`)
	if err != nil {
		return databaseError(err, "service")
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.recordGeneric(ctx, tx, "service.disabled", map[string]string{"service_id": id}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ListServices(ctx context.Context) ([]services.Service, error) {
	return collect(ctx, s.pool, `SELECT `+serviceColumns+` FROM services service ORDER BY service.name`, serviceTargets)
}

func (s *Service) ListServicesPage(ctx context.Context, page Page) (PageResult[services.Service], error) {
	return collectPage(ctx, s.pool, `SELECT `+serviceColumns+` FROM services service WHERE service.name>$1 ORDER BY service.name LIMIT $2`, serviceTargets, page)
}

func (s *Service) GetService(ctx context.Context, id string) (services.Service, error) {
	var v services.Service
	if !historyCursor.MatchString(id) {
		return v, &AppError{Kind: KindNotFound, Message: "service was not found"}
	}
	err := s.pool.QueryRow(ctx, `SELECT `+serviceColumns+` FROM services service WHERE service.id=$1`, id).Scan(serviceTargets(&v)...)
	return v, databaseError(scanNotFound(err, "service"), "service")
}

func (s *Service) FindServiceByName(ctx context.Context, name string) (services.Service, error) {
	var v services.Service
	if err := validateMachineName("service", name); err != nil {
		return v, err
	}
	err := s.pool.QueryRow(ctx, `SELECT `+serviceColumns+` FROM services service WHERE service.name=$1`, name).Scan(serviceTargets(&v)...)
	return v, databaseError(scanNotFound(err, "service"), "service")
}

func (s *Service) GetServiceDetail(ctx context.Context, id string) (ServiceDetail, error) {
	service, err := s.GetService(ctx, id)
	if err != nil {
		return ServiceDetail{}, err
	}
	roles, err := collect(ctx, s.pool, `SELECT role.id::text,role.name,role.display_name,role.status,role_domain.path,
		role.requestable,`+inServiceDomain+`
		FROM service_roles offered JOIN roles role ON role.id=offered.role_id JOIN domains role_domain ON role_domain.id=role.domain_id
		JOIN services service ON service.id=offered.service_id JOIN domains service_domain ON service_domain.id=service.domain_id
		WHERE offered.service_id=$1 ORDER BY role.display_name,role.name`, scanServiceRole, service.ID)
	return ServiceDetail{Service: service, Roles: roles}, err
}

func scanServiceRole(v *ServiceRole) []any {
	return []any{&v.ID, &v.Name, &v.DisplayName, &v.Status, &v.Domain, &v.Requestable, &v.InDomain}
}

// ServiceRoleChoices lists the roles a service could offer next: active,
// requestable, from its domain or below, and not offered yet.
func (s *Service) ServiceRoleChoices(ctx context.Context, serviceID string) ([]ServiceRole, error) {
	if !historyCursor.MatchString(serviceID) {
		return nil, &AppError{Kind: KindNotFound, Message: "service was not found"}
	}
	return collect(ctx, s.pool, `SELECT role.id::text,role.name,role.display_name,role.status,role_domain.path,role.requestable,true
		FROM services service JOIN domains service_domain ON service_domain.id=service.domain_id
		JOIN roles role ON role.status='active' AND role.requestable AND NOT role.builtin
		JOIN domains role_domain ON role_domain.id=role.domain_id
		WHERE service.id=$1 AND `+inServiceDomain+`
		  AND NOT EXISTS(SELECT 1 FROM service_roles offered WHERE offered.service_id=service.id AND offered.role_id=role.id)
		ORDER BY role.display_name,role.name`, scanServiceRole, serviceID)
}

// PersonService is an active service as one person sees it in My account.
// CanAsk is false when the service lets only members of some groups ask and
// the person is in none of them; its roles are then only those they hold,
// with nothing to ask for.
type PersonService struct {
	ID, Name, DisplayName, Description, URL string
	CanAsk                                  bool
	Roles                                   []PersonServiceRole
}

// PersonServiceRole is an offered role and where the person stands with it:
// held, keeping (held, with a request to keep it longer), pending or
// available. Request is the waiting request when keeping or pending.
type PersonServiceRole struct {
	ID, Name, DisplayName, Description, State string
	Request                                   string
	// EndsOn is the last day of the person's own assignment, if it has one;
	// they may then ask to keep it longer.
	EndsOn    *time.Time
	TimeLimit string
	// Durations are what the person may ask for, shortest first; Duration is
	// the one to offer first. See DurationChoices.
	Durations []string
	Duration  string
	// Through is what the person holds directly that gives everything the
	// role gives, when they have it that way rather than by holding it.
	Through *PersonHolding
}

// roleGroups is the active groups a role gives, as a column of a query that
// has the role as role.
const roleGroups = `ARRAY(SELECT grant_.granted_group_id::text FROM role_group_grants grant_
	JOIN groups granted ON granted.id=grant_.granted_group_id AND granted.status='active'
	WHERE grant_.source_role_id=role.id AND grant_.ended_at IS NULL)`

// roleDelegates is true when a role carries a delegation, as a column of a
// query that has the role as role. Only holding the role gives a delegation,
// so having its groups another way is not the same as having the role.
const roleDelegates = `EXISTS(SELECT 1 FROM delegations delegation WHERE delegation.role_id=role.id AND delegation.ended_at IS NULL)`

// effectiveGroups is every active group the person has, directly, through a
// role, or through an include.
func (s *Service) effectiveGroups(ctx context.Context, userID string) (map[string]bool, error) {
	return effectiveGroupsIn(ctx, s.pool, userID)
}

// effectiveGroupsIn is effectiveGroups in db, a pool or a transaction.
func effectiveGroupsIn(ctx context.Context, db queryer, userID string) (map[string]bool, error) {
	_, groups, err := userAccess(ctx, db, userID, "", "", 2147483647)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(groups))
	for _, group := range groups {
		out[group.ID] = true
	}
	return out, nil
}

// covers reports whether the person already has everything a role gives,
// however they got it: every group, and no delegation, since only holding the
// role gives that. A role that gives no group is never covered.
func covers(effective map[string]bool, roleGroups []string, delegates bool) bool {
	if delegates {
		return false
	}
	for _, id := range roleGroups {
		if !effective[id] {
			return false
		}
	}
	return len(roleGroups) > 0
}

// PersonServices lists the active services and the requestable roles they
// offer, for one person. A role counts as held when they hold it or already
// have everything it gives, Through what they hold directly; a role with a
// delegation only by holding it.
// A service they may not ask from keeps only the roles they hold.
func (s *Service) PersonServices(ctx context.Context, userID string) ([]PersonService, error) {
	effective, sources, err := s.holdingSources(ctx, userID)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT service.id::text,service.name,service.display_name,service.description,service.url,
		COALESCE(role.id::text,''),COALESCE(role.name,''),COALESCE(role.display_name,''),COALESCE(role.description,''),
		assignment.id IS NOT NULL,assignment.ends_on,COALESCE(role.time_limit,''),`+roleGroups+`,COALESCE(`+roleDelegates+`,false),
		COALESCE(pending.id::text,''),
		ARRAY(SELECT audience.group_id::text FROM service_audience audience WHERE audience.service_id=service.id)
		FROM services service
		JOIN domains service_domain ON service_domain.id=service.domain_id AND service_domain.status='active'
		LEFT JOIN (service_roles offered JOIN roles role ON role.id=offered.role_id
			AND role.status='active' AND role.requestable AND NOT role.builtin
			JOIN domains role_domain ON role_domain.id=role.domain_id)
			ON offered.service_id=service.id AND `+inServiceDomain+`
		LEFT JOIN access_requests pending ON pending.subject_user_id=$1 AND pending.target_role_id=role.id AND pending.status='pending'
		LEFT JOIN user_role_assignments assignment ON assignment.user_id=$1 AND assignment.role_id=role.id AND assignment.ended_at IS NULL
		WHERE service.status='active'
		ORDER BY service.display_name,service.name,role.display_name,role.name`, userID)
	if err != nil {
		return nil, databaseError(err, "services")
	}
	defer rows.Close()
	var out []PersonService
	for rows.Next() {
		var service PersonService
		var role PersonServiceRole
		var held, delegates bool
		var gives, audience []string
		if err := rows.Scan(&service.ID, &service.Name, &service.DisplayName, &service.Description, &service.URL,
			&role.ID, &role.Name, &role.DisplayName, &role.Description, &held, &role.EndsOn, &role.TimeLimit, &gives, &delegates, &role.Request,
			&audience); err != nil {
			return nil, err
		}
		pending := role.Request != ""
		if len(out) == 0 || out[len(out)-1].ID != service.ID {
			service.CanAsk = mayAsk(effective, audience)
			out = append(out, service)
		}
		if role.ID == "" {
			continue
		}
		switch {
		case held && pending && role.EndsOn != nil:
			role.State = "keeping"
		case held:
			role.State = "held"
		case covers(effective, gives, delegates):
			role.State = "held"
			if source, ok := sources[gives[0]]; ok {
				role.Through = &source
			}
		case pending:
			role.State = "pending"
		default:
			role.State = "available"
		}
		last := &out[len(out)-1]
		if !last.CanAsk && role.State != "held" && role.State != "keeping" {
			continue
		}
		if last.CanAsk && (role.State == "available" || role.State == "held" && role.EndsOn != nil) {
			role.Durations, role.Duration = DurationChoices(role.TimeLimit, role.EndsOn)
		}
		last.Roles = append(last.Roles, role)
	}
	return out, rows.Err()
}

// mayAsk is true when a service lets everyone ask (no audience) or the person
// has one of its groups.
func mayAsk(effective map[string]bool, audience []string) bool {
	if len(audience) == 0 {
		return true
	}
	for _, id := range audience {
		if effective[id] {
			return true
		}
	}
	return false
}

// RequestServiceRole asks for a role an active service offers, for the person
// themselves, for duration from approval; see CreateAccessRequest. When they
// hold the role until a last day, it asks to keep it longer. The usual
// approvers decide.
func (s *Service) RequestServiceRole(ctx context.Context, userID, serviceID, roleID, duration, reason string) (AccessRequest, error) {
	if !historyCursor.MatchString(serviceID) || !historyCursor.MatchString(roleID) {
		return AccessRequest{}, &AppError{Kind: KindNotFound, Message: "the service does not offer this role"}
	}
	var roleName string
	var gives, audience []string
	var delegates, ending bool
	err := s.pool.QueryRow(ctx, `SELECT role.name,`+roleGroups+`,`+roleDelegates+`,
		EXISTS(SELECT 1 FROM user_role_assignments assignment WHERE assignment.user_id=$3 AND assignment.role_id=role.id
			AND assignment.ended_at IS NULL AND assignment.ends_on IS NOT NULL),
		ARRAY(SELECT audience.group_id::text FROM service_audience audience WHERE audience.service_id=service.id)
		FROM roles role,services service WHERE role.id=$1 AND service.id=$2`, roleID, serviceID, userID).Scan(&roleName, &gives, &delegates, &ending, &audience)
	if errors.Is(err, pgx.ErrNoRows) {
		return AccessRequest{}, &AppError{Kind: KindNotFound, Message: "the service does not offer this role"}
	}
	if err != nil {
		return AccessRequest{}, databaseError(err, "service")
	}
	effective, err := s.effectiveGroups(ctx, userID)
	if err != nil {
		return AccessRequest{}, err
	}
	// Someone the service doesn't let ask is told what anyone is told about
	// a role it doesn't offer.
	if !mayAsk(effective, audience) {
		return AccessRequest{}, &AppError{Kind: KindNotFound, Message: "the service does not offer this role"}
	}
	if !ending && covers(effective, gives, delegates) {
		return AccessRequest{}, &AppError{Kind: KindConflict, Field: "target", Message: "you already have everything " + roleName + " gives"}
	}
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return AccessRequest{}, err
	}
	hash := sha256.Sum256([]byte(serviceID + ":" + roleID + ":" + duration + ":" + reason))
	out, _, err := s.CreateAccessRequest(change.WithActor(ctx, userID), CreateAccessRequest{RequesterUserID: userID, TargetType: "role", TargetName: roleName,
		Reason: reason, Duration: duration, OfferedBy: serviceID,
		IdempotencyKey: "account:" + hex.EncodeToString(key), RequestHash: hex.EncodeToString(hash[:])})
	return out, err
}

// WithdrawServiceRequest withdraws a pending request the person made for
// themselves. It never cancels anyone else's request.
func (s *Service) WithdrawServiceRequest(ctx context.Context, userID, requestID string) error {
	if !historyCursor.MatchString(requestID) {
		return &AppError{Kind: KindNotFound, Message: "access request was not found"}
	}
	request, err := s.FindAccessRequest(ctx, requestID)
	if err != nil {
		return err
	}
	if request.requesterID != userID || request.subjectID != userID {
		return &AppError{Kind: KindNotFound, Message: "access request was not found"}
	}
	_, err = s.CancelAccessRequest(change.WithActor(ctx, userID), requestID)
	return err
}
