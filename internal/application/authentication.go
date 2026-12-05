package application

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	BreakGlassUsername = "administrator"
	// SignInTimingUsername names the directory entry that LDAP sign-in binds
	// as when the typed username has no entry of its own (see
	// ldapreconcile.SignInTimingDN). It is never a Grant user: an account by
	// that name would receive every sign-in attempt for an unknown username.
	SignInTimingUsername = "grant-sign-in-timing"
	// Every user has r_iam_user automatically, and it gives g_iam_user:
	// everyone's primary Linux group and the login gate.
	IAMUserRoleName  = "r_iam_user"
	IAMUserGroupName = "g_iam_user"
	// Members of g_ldap_reader may read users and groups in the directory,
	// never passwords. It is the only thing in the built-in ldap domain.
	LDAPReaderGroupName = "g_ldap_reader"
	LDAPDomainPath      = "ldap"
	tokenPrefix         = "grant_"
)

type Principal struct {
	UserID   string
	Username string
	// CredentialID is the API token or browser session that authenticated
	// the principal. It is recorded with audited changes.
	CredentialID string
	// For a Management session: how its person signed in (SignInLDAP,
	// SignInOIDC, or BreakGlassUsername for administrator), and until when
	// they may do sensitive things without confirming it's them; zero when
	// they must confirm first.
	SignedInWith   string
	ConfirmedUntil time.Time
}

type BootstrapResult struct {
	Username string
	Created  bool
}

type IssuedToken struct {
	ID        string
	Name      string
	Comment   string
	Token     string
	Hint      string
	CreatedAt time.Time
	ExpiresAt *time.Time
}

// GenerateAPIToken returns 256 bits from crypto/rand encoded without padding.
// Only its SHA-256 digest is persisted.
func GenerateAPIToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate API token: %w", err)
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func validateAPIToken(token string) error {
	if !strings.HasPrefix(token, tokenPrefix) {
		return errors.New("API token must use the grant_ prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, tokenPrefix))
	if err != nil || len(raw) != 32 {
		return errors.New("API token must contain exactly 256 bits of URL-safe random data")
	}
	return nil
}

func tokenDigest(token string) []byte {
	digest := sha256.Sum256([]byte(token))
	return digest[:]
}

func tokenHint(token string) string {
	if len(token) <= 12 {
		return token
	}
	return token[:8] + "..." + token[len(token)-4:]
}

// BootstrapBreakGlass creates the one local recovery identity and makes it a
// permanent owner of the root domain. Running it again changes nothing. It
// makes no API token: `grant admin create-token` does that, deliberately.
func (s *Service) BootstrapBreakGlass(ctx context.Context) (BootstrapResult, error) {
	result := BootstrapResult{Username: BreakGlassUsername}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var userID string
		tag, err := tx.Exec(ctx, `INSERT INTO users(username,display_name,email,is_break_glass)
			VALUES($1,'Break-glass administrator','',true)
			ON CONFLICT (lower(username)) DO NOTHING`, BreakGlassUsername)
		if err != nil {
			return databaseError(err, "break-glass user")
		}
		result.Created = result.Created || tag.RowsAffected() == 1
		var userStatus string
		var isBreakGlass bool
		if err := tx.QueryRow(ctx, `SELECT id::text,status,is_break_glass FROM users WHERE username=$1 FOR UPDATE`, BreakGlassUsername).Scan(&userID, &userStatus, &isBreakGlass); err != nil {
			return err
		}
		if !isBreakGlass {
			return &AppError{Kind: KindConflict, Message: "username 'administrator' already belongs to a non-break-glass user"}
		}
		if userStatus != "active" {
			return &AppError{Kind: KindConflict, Message: "the break-glass user exists but is not active"}
		}

		var ownsRoot bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM domain_owners
			WHERE domain_id=$1 AND user_id=$2 AND ended_at IS NULL)`, RootDomainID, userID).Scan(&ownsRoot); err != nil {
			return err
		}
		if !ownsRoot {
			if _, err := tx.Exec(ctx, `INSERT INTO domain_owners(domain_id,user_id) VALUES($1,$2)`, RootDomainID, userID); err != nil {
				return databaseError(err, "root ownership")
			}
			result.Created = true
			if err := s.recordGeneric(ctx, tx, "domain_owner.added", map[string]string{"domain_id": RootDomainID, "user_id": userID}); err != nil {
				return err
			}
		}
		if !result.Created {
			return nil
		}
		return s.recordGeneric(ctx, tx, "bootstrap.confirmed", map[string]string{"user_id": userID})
	})
	return result, err
}

func (s *Service) AuthenticateAPIToken(ctx context.Context, token string) (Principal, error) {
	if validateAPIToken(token) != nil {
		return Principal{}, &AppError{Kind: KindUnauthorized, Message: "valid authentication credentials are required"}
	}
	var principal Principal
	err := s.pool.QueryRow(ctx, `UPDATE api_tokens token
		SET last_used_at=transaction_timestamp()
		FROM users u
		WHERE token.token_hash=$1
		  AND token.user_id=u.id
		  AND token.revoked_at IS NULL
		  AND (token.expires_at IS NULL OR token.expires_at>transaction_timestamp())
		  AND u.status='active'
		RETURNING u.id::text,u.username,token.id::text`, tokenDigest(token)).Scan(&principal.UserID, &principal.Username, &principal.CredentialID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, &AppError{Kind: KindUnauthorized, Message: "valid authentication credentials are required"}
	}
	if err != nil {
		return Principal{}, err
	}
	return principal, nil
}

// IssueAPIToken is the username-based application command used by trusted
// adapters and tests. It is intentionally not exposed by the REST API.
func (s *Service) IssueAPIToken(ctx context.Context, username, name string, lifetime time.Duration) (IssuedToken, error) {
	if err := validateMachineName("username", username); err != nil {
		return IssuedToken{}, err
	}
	user, err := s.FindUserByUsername(ctx, username)
	if err != nil {
		return IssuedToken{}, err
	}
	return s.CreateAPIToken(ctx, CreateAPIToken{UserID: user.ID, Name: name, Lifetime: &lifetime})
}
