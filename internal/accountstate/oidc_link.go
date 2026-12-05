package accountstate

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Administers reports whether a person owns a domain or holds a role that
// carries a delegation. Such people are managed by root owners only, and
// single sign-on doesn't link to them by username alone.
func Administers(ctx context.Context, db Queryer, userID string) (bool, error) {
	rows, err := db.Query(ctx, `SELECT EXISTS(
			SELECT 1 FROM domain_owners owner JOIN domains domain ON domain.id=owner.domain_id AND domain.status='active'
			WHERE owner.user_id=$1 AND owner.ended_at IS NULL)
		OR EXISTS(
			SELECT 1 FROM role_holders holder JOIN roles role ON role.id=holder.role_id AND role.status='active'
			JOIN delegations delegation ON delegation.role_id=role.id AND delegation.ended_at IS NULL
			WHERE holder.user_id=$1)`, userID)
	if err != nil {
		return false, err
	}
	return pgx.CollectExactlyOneRow(rows, pgx.RowTo[bool])
}

// A person's first single sign-on links the provider's account to the Grant
// user with the username the provider names. A provider may let people
// change that name, so for people who administer something it isn't
// enough: a root owner allows the link first (OIDCLinkAllowance), and it
// must happen within that time.
const OIDCLinkAllowance = time.Hour

// MayLinkOIDC reports whether a first single sign-on may link to the person
// by username, and uses up a root owner's allowance if that is what lets it.
func MayLinkOIDC(ctx context.Context, tx pgx.Tx, userID string) (bool, error) {
	administers, err := Administers(ctx, tx, userID)
	if err != nil || !administers {
		return !administers, err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET oidc_link_allowed_until=NULL WHERE id=$1 AND oidc_link_allowed_until>clock_timestamp()`, userID)
	return tag.RowsAffected() == 1, err
}
