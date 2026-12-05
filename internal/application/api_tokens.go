package application

import (
	"context"
	"errors"
	"time"

	"grant/internal/change"

	"github.com/jackc/pgx/v5"
)

const maximumTokenCommentLength = 500

// APIToken is safe inventory. It never contains the bearer secret.
type APIToken struct {
	ID, Name, Comment, Hint string
	IssuedBy, RevokedBy     string
	CreatedAt               time.Time
	ExpiresAt, LastUsedAt   *time.Time
	RevokedAt               *time.Time
	Status                  string
}

type APITokenInventory struct {
	UserID, Username string
	UserKind         string
	Administrator    bool
	Active           bool
	Tokens           []APIToken
}

type CreateAPIToken struct {
	UserID, Name, Comment string
	// Lifetime is nil for a non-expiring token. IAM administrators must use a
	// positive lifetime no longer than AdministratorTokenLifetime.
	Lifetime *time.Duration
}

type tokenOwner struct {
	id, username, kind, domainID string
	active, breakGlass           bool
}

func loadTokenOwner(ctx context.Context, db queryer, userID string, lock bool) (tokenOwner, error) {
	query := `SELECT id::text,username,kind,COALESCE(domain_id::text,''),status='active',is_break_glass
		FROM users WHERE id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	var owner tokenOwner
	if err := db.QueryRow(ctx, query, userID).Scan(&owner.id, &owner.username, &owner.kind, &owner.domainID, &owner.active, &owner.breakGlass); err != nil {
		return owner, databaseError(scanNotFound(err, "user"), "user")
	}
	return owner, nil
}

func iamAdministrator(ctx context.Context, db queryer, userID string) (bool, error) {
	var administrator bool
	err := db.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM domain_owners owner JOIN users account ON account.id=owner.user_id
		WHERE owner.user_id=$1 AND owner.domain_id=$2 AND owner.ended_at IS NULL
		  AND account.status='active' AND account.kind='person')`, userID, RootDomainID).Scan(&administrator)
	return administrator, err
}

func ownsDomainAbove(ctx context.Context, db queryer, userID, domainID string) (bool, error) {
	var owner bool
	err := db.QueryRow(ctx, `WITH RECURSIVE chain(id,parent_id) AS (
		SELECT id,parent_id FROM domains WHERE id=$2 AND status='active'
		UNION ALL
		SELECT parent.id,parent.parent_id FROM domains parent JOIN chain child ON parent.id=child.parent_id
	)
	SELECT EXISTS(SELECT 1 FROM domain_owners ownership JOIN users account ON account.id=ownership.user_id
		WHERE ownership.user_id=$1 AND ownership.ended_at IS NULL AND account.status='active'
		  AND ownership.domain_id IN (SELECT id FROM chain))`, userID, domainID).Scan(&owner)
	return owner, err
}

// authorizeTokenManagement implements the complete token-management matrix.
func authorizeTokenManagement(ctx context.Context, db queryer, owner tokenOwner) error {
	actor := change.Actor(ctx)
	if actor == "" {
		if source := change.Source(ctx); (source == "cli" || source == "system") && owner.breakGlass {
			return nil
		}
		return &AppError{Kind: KindUnauthorized, Message: "valid authentication credentials are required"}
	}
	if actor == owner.id && owner.kind == UserKindPerson {
		return nil
	}
	administrator, err := iamAdministrator(ctx, db, actor)
	if err != nil {
		return err
	}
	if administrator {
		return nil
	}
	if owner.kind == UserKindService && owner.domainID != "" {
		allowed, err := ownsDomainAbove(ctx, db, actor, owner.domainID)
		if err != nil {
			return err
		}
		if allowed {
			return nil
		}
	}
	return &AppError{Kind: KindForbidden, Message: "you may not manage this user's API tokens"}
}

func validateTokenComment(comment string) error {
	if len([]rune(comment)) > maximumTokenCommentLength {
		return &AppError{Kind: KindValidation, Field: "comment", Message: "comment must contain at most 500 characters"}
	}
	return nil
}

func (s *Service) ListAPITokens(ctx context.Context, userID string) (APITokenInventory, error) {
	var inventory APITokenInventory
	err := s.transact(ctx, func(tx pgx.Tx) error {
		owner, err := loadTokenOwner(ctx, tx, userID, false)
		if err != nil {
			return err
		}
		if err := authorizeTokenManagement(ctx, tx, owner); err != nil {
			return err
		}
		inventory.UserID, inventory.Username = owner.id, owner.username
		inventory.UserKind, inventory.Active = owner.kind, owner.active
		if inventory.Administrator, err = iamAdministrator(ctx, tx, owner.id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT token.id::text,token.name,token.comment,token.token_hint,
			COALESCE(issuer.username,''),COALESCE(revoker.username,''),token.created_at,
			token.expires_at,token.last_used_at,token.revoked_at,
			CASE WHEN token.revoked_at IS NOT NULL THEN 'revoked'
			     WHEN token.expires_at IS NOT NULL AND token.expires_at<=transaction_timestamp() THEN 'expired'
			     ELSE 'active' END
			FROM api_tokens token
			LEFT JOIN users issuer ON issuer.id=token.issued_by_user_id
			LEFT JOIN users revoker ON revoker.id=token.revoked_by_user_id
			WHERE token.user_id=$1 ORDER BY token.created_at DESC,token.id DESC`, owner.id)
		if err != nil {
			return err
		}
		inventory.Tokens, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (APIToken, error) {
			var token APIToken
			return token, row.Scan(&token.ID, &token.Name, &token.Comment, &token.Hint, &token.IssuedBy, &token.RevokedBy,
				&token.CreatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt, &token.Status)
		})
		return err
	})
	if inventory.Tokens == nil {
		inventory.Tokens = []APIToken{}
	}
	return inventory, err
}

// CreateAPIToken returns the bearer secret once and stores only its digest.
func (s *Service) CreateAPIToken(ctx context.Context, cmd CreateAPIToken) (IssuedToken, error) {
	cmd.Name, cmd.Comment = clean(cmd.Name), clean(cmd.Comment)
	if err := validateMachineName("name", cmd.Name); err != nil {
		return IssuedToken{}, err
	}
	if err := validateTokenComment(cmd.Comment); err != nil {
		return IssuedToken{}, err
	}
	if cmd.Lifetime != nil && *cmd.Lifetime < time.Minute {
		return IssuedToken{}, &AppError{Kind: KindValidation, Field: "lifetime", Message: "token lifetime must be at least one minute"}
	}
	secret, err := GenerateAPIToken()
	if err != nil {
		return IssuedToken{}, err
	}
	out := IssuedToken{Name: cmd.Name, Comment: cmd.Comment, Token: secret, Hint: tokenHint(secret)}
	err = s.transact(ctx, func(tx pgx.Tx) error {
		owner, err := loadTokenOwner(ctx, tx, cmd.UserID, true)
		if err != nil {
			return err
		}
		if err := authorizeTokenManagement(ctx, tx, owner); err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		if !owner.active {
			return &AppError{Kind: KindConflict, Message: "only an active user can receive an API token"}
		}
		administrator, err := iamAdministrator(ctx, tx, owner.id)
		if err != nil {
			return err
		}
		if administrator {
			if cmd.Lifetime == nil || *cmd.Lifetime > AdministratorTokenLifetime {
				return &AppError{Kind: KindValidation, Field: "lifetime", Message: "a root owner's token must expire within 24 hours"}
			}
			var currentHint string
			err := tx.QueryRow(ctx, `SELECT token_hint FROM api_tokens WHERE user_id=$1 AND revoked_at IS NULL
				AND expires_at>transaction_timestamp() LIMIT 1`, owner.id).Scan(&currentHint)
			if err == nil {
				return &AppError{Kind: KindConflict, Message: "this root owner already has an active API token (" + currentHint + "); revoke it first"}
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE api_tokens SET revoked_at=transaction_timestamp(),
			revoked_by_user_id=NULLIF($3,'')::uuid
			WHERE user_id=$1 AND name=$2 AND revoked_at IS NULL
			  AND expires_at IS NOT NULL AND expires_at<=transaction_timestamp()`, owner.id, cmd.Name, change.Actor(ctx)); err != nil {
			return err
		}
		var seconds any
		if cmd.Lifetime != nil {
			seconds = int64(*cmd.Lifetime / time.Second)
		}
		err = tx.QueryRow(ctx, `INSERT INTO api_tokens(user_id,name,comment,token_hash,token_hint,expires_at,issued_by_user_id)
			VALUES($1,$2,$3,$4,$5,CASE WHEN $6::bigint IS NULL THEN NULL
			ELSE transaction_timestamp()+$6::bigint*interval '1 second' END,NULLIF($7,'')::uuid)
			RETURNING id::text,created_at,expires_at`, owner.id, cmd.Name, cmd.Comment, tokenDigest(secret), out.Hint, seconds, change.Actor(ctx)).
			Scan(&out.ID, &out.CreatedAt, &out.ExpiresAt)
		if err != nil {
			return databaseError(err, "API token")
		}
		return s.recordGeneric(ctx, tx, "api_token.issued", map[string]string{
			"token_id": out.ID, "user_id": owner.id, "token_name": out.Name,
		})
	})
	if err != nil {
		return IssuedToken{}, err
	}
	return out, nil
}

func (s *Service) UpdateAPITokenComment(ctx context.Context, userID, tokenID, comment string) error {
	comment = clean(comment)
	if err := validateTokenComment(comment); err != nil {
		return err
	}
	return s.transact(ctx, func(tx pgx.Tx) error {
		owner, err := loadTokenOwner(ctx, tx, userID, false)
		if err != nil {
			return err
		}
		if err := authorizeTokenManagement(ctx, tx, owner); err != nil {
			return err
		}
		var tokenName string
		err = tx.QueryRow(ctx, `UPDATE api_tokens SET comment=$1 WHERE id=$2 AND user_id=$3 RETURNING name`,
			comment, tokenID, owner.id).Scan(&tokenName)
		if errors.Is(err, pgx.ErrNoRows) {
			return &AppError{Kind: KindNotFound, Message: "API token was not found"}
		}
		if err != nil {
			return databaseError(err, "API token")
		}
		return s.recordGeneric(ctx, tx, "api_token.comment_changed", map[string]string{
			"token_id": tokenID, "user_id": owner.id, "token_name": tokenName,
		})
	})
}

func (s *Service) RevokeAPIToken(ctx context.Context, userID, tokenID string) (bool, error) {
	revoked := false
	err := s.transact(ctx, func(tx pgx.Tx) error {
		owner, err := loadTokenOwner(ctx, tx, userID, false)
		if err != nil {
			return err
		}
		if err := authorizeTokenManagement(ctx, tx, owner); err != nil {
			return err
		}
		var tokenName string
		err = tx.QueryRow(ctx, `UPDATE api_tokens SET revoked_at=transaction_timestamp(),
			revoked_by_user_id=NULLIF($3,'')::uuid
			WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL RETURNING name`, tokenID, owner.id, change.Actor(ctx)).Scan(&tokenName)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return databaseError(err, "API token")
		}
		revoked = true
		return s.recordGeneric(ctx, tx, "api_token.revoked", map[string]string{
			"token_id": tokenID, "user_id": owner.id, "token_name": tokenName,
		})
	})
	return revoked, err
}

func (s *Service) revokeAllAPITokens(ctx context.Context, tx pgx.Tx, userID, reason string) error {
	rows, err := tx.Query(ctx, `UPDATE api_tokens SET revoked_at=transaction_timestamp(),
		revoked_by_user_id=NULLIF($2,'')::uuid WHERE user_id=$1 AND revoked_at IS NULL RETURNING id::text,name`,
		userID, change.Actor(ctx))
	if err != nil {
		return err
	}
	type revokedToken struct{ id, name string }
	tokens, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (revokedToken, error) {
		var token revokedToken
		return token, row.Scan(&token.id, &token.name)
	})
	if err != nil {
		return err
	}
	for _, token := range tokens {
		if err := s.recordGeneric(ctx, tx, "api_token.revoked", map[string]string{
			"token_id": token.id, "user_id": userID, "token_name": token.name, "reason": reason,
		}); err != nil {
			return err
		}
	}
	return nil
}
