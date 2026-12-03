package accountstate

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var ErrInvalidAuthority = errors.New("account authority is invalid or expired")

// emailedAndBlocked is true, in the queries below, for a link that went to
// the mailbox of a person for whom a group turns self-service password reset
// off. Such a link, and the limited session opening it gives, stop working,
// even if the person was added to the group after the link was sent. A link
// an administrator handed over (delivery handed) still works: it is how
// those people get back in. The query names the user u and the workflow.
const emailedAndBlocked = `(workflow.delivery='email' AND EXISTS(SELECT 1 FROM grant_password_reset_blockers(u.id)))`

// SessionUser checks an exact credential family and returns an immutable
// identity, never a management principal. Callers recheck under their command's
// locks before mutating. These are internal checks; phase 2 issues no sessions.
func SessionUser(ctx context.Context, db DB, digest []byte, family string) (string, error) {
	var userID string
	err := db.QueryRow(ctx, `SELECT session.user_id::text
		FROM account_sessions session
		JOIN users u ON u.id=session.user_id
		JOIN account_security_state security ON security.user_id=u.id
		CROSS JOIN account_sign_in_state configuration
		LEFT JOIN account_workflows workflow ON workflow.id=session.workflow_id AND workflow.user_id=u.id
		WHERE session.token_hash=$1 AND session.family=$2 AND $2 IN ('account','reset','enrollment')
		AND u.status='active' AND u.kind='person' AND NOT u.is_break_glass
		AND session.revoked_at IS NULL AND session.idle_expires_at>clock_timestamp()
		AND session.absolute_expires_at>clock_timestamp()
		AND session.credential_version=security.credential_version
		AND session.lifecycle_version=security.lifecycle_version
		AND (($2='account' AND session.sign_in_revision=configuration.revision
		    AND (session.authentication_method='ldap' OR (session.authentication_method='oidc'
		        AND session.authentication_version=security.authentication_version)))
		 OR ($2 IN ('reset','enrollment') AND session.email_version=security.email_version
		    AND session.recovery_version=security.recovery_version
		    AND workflow.state IN ('pending','ready') AND workflow.expires_at>clock_timestamp()
		    AND workflow.email_version=security.email_version AND workflow.credential_version=security.credential_version
		    AND workflow.recovery_version=security.recovery_version AND workflow.lifecycle_version=security.lifecycle_version
		    AND session.absolute_expires_at<=workflow.expires_at
		    AND (($2='reset' AND workflow.purpose='recovery' AND security.verified_email_version=security.email_version)
		        OR ($2='enrollment' AND workflow.purpose='enrollment'))
		    AND NOT `+emailedAndBlocked+`))`, digest, family).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrInvalidAuthority
	}
	return userID, err
}

// TokenUser validates version-bound mailbox proofs without consuming
// them. The consuming command must check its exact workflow/operation and use
// the agreed row locks; a GET or this read alone never consumes authority.
func TokenUser(ctx context.Context, db DB, digest []byte, purpose string) (string, error) {
	var userID string
	err := db.QueryRow(ctx, `SELECT token.user_id::text
		FROM account_tokens token JOIN users u ON u.id=token.user_id
		JOIN account_security_state security ON security.user_id=u.id
		JOIN account_workflows workflow ON workflow.id=token.workflow_id AND workflow.user_id=u.id
		WHERE token.token_hash=$1 AND token.purpose=$2
		AND u.status='active' AND u.kind='person' AND NOT u.is_break_glass
		AND token.consumed_at IS NULL AND token.revoked_at IS NULL AND token.expires_at>clock_timestamp()
		AND token.email_version=security.email_version AND token.credential_version=security.credential_version
		AND token.recovery_version=security.recovery_version AND token.lifecycle_version=security.lifecycle_version
		AND workflow.state IN ('pending','ready')
		AND workflow.expires_at>clock_timestamp() AND token.expires_at<=workflow.expires_at
		AND workflow.email_version=security.email_version AND workflow.credential_version=security.credential_version
		AND workflow.recovery_version=security.recovery_version AND workflow.lifecycle_version=security.lifecycle_version
		AND (($2='current_verification' AND workflow.purpose='current_verification')
		  OR ($2 IN ('new_mailbox','cancellation') AND workflow.purpose='email_change')
		  OR ($2='recovery' AND workflow.purpose='recovery' AND security.verified_email_version=security.email_version)
		  OR ($2='enrollment' AND workflow.purpose='enrollment'))
		AND NOT (workflow.purpose IN ('recovery','enrollment') AND `+emailedAndBlocked+`)`, digest, purpose).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrInvalidAuthority
	}
	return userID, err
}
