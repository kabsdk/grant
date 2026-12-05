package application

import (
	"context"
	"strings"

	"grant/internal/accountstate"

	"github.com/jackc/pgx/v5"
)

// PruneSignInHistory deletes sign-in events older than days
// (history.sign_in_days), a thousand per transaction, and returns how many
// went. Other history is kept for good; the database refuses to delete it
// (migration 000064). A person's last sign-in is kept apart, in
// last_sign_ins.
func (s *Service) PruneSignInHistory(ctx context.Context, days int) (int, error) {
	total := 0
	for {
		var deleted int64
		err := s.transact(ctx, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id FROM audit_events WHERE grant_sign_in_event(event_type)
				AND occurred_at<clock_timestamp()-make_interval(days=>$1) ORDER BY occurred_at LIMIT 1000 FOR UPDATE`, days)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[[16]byte])
			if err != nil || len(ids) == 0 {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM audit_event_entities WHERE audit_event_id=ANY($1)`, ids); err != nil {
				return err
			}
			tag, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE id=ANY($1)`, ids)
			deleted = tag.RowsAffected()
			return err
		})
		total += int(deleted)
		if err != nil || deleted < 1000 {
			return total, err
		}
	}
}

// Pseudonymised names. The username is unique, so it carries part of the
// person's ID; the address is under .invalid, which never receives mail.
const (
	pseudonymPrefix      = "retired_"
	pseudonymDisplayName = "Retired person"
	pseudonymEmailDomain = "@retired.invalid"
)

// PseudonymiseRetiredPerson replaces a retired person's names and address,
// in their user, their history and their account's records, with a
// pseudonym, and returns it. Their history stays, under the pseudonym; the
// username becomes free for someone else. They can't be restored after.
// It is for the command line, which root owners alone reach.
func (s *Service) PseudonymiseRetiredPerson(ctx context.Context, username string) (string, error) {
	if err := validateMachineName("username", username); err != nil {
		return "", err
	}
	var pseudonym string
	err := s.transact(ctx, func(tx pgx.Tx) error {
		var userID, kind, status string
		if err := tx.QueryRow(ctx, `SELECT id::text,kind,status FROM users WHERE username=$1`, username).Scan(&userID, &kind, &status); err != nil {
			return scanNotFound(err, "user")
		}
		if err := accountstate.LockUsers(ctx, tx, userID); err != nil {
			return err
		}
		if kind != UserKindPerson || status != "retired" {
			return &AppError{Kind: KindConflict, Message: "only a retired person is pseudonymised; retire " + username + " first"}
		}
		pseudonym = pseudonymPrefix + strings.ReplaceAll(userID, "-", "")[16:]
		email := pseudonym + pseudonymEmailDomain
		if _, err := tx.Exec(ctx, `UPDATE users SET username=$2,display_name=$3,surname=$4,email=$5,home_directory='/nonexistent',
			oidc_issuer=NULL,oidc_subject=NULL,oidc_link_allowed_until=NULL,pseudonymised_at=clock_timestamp(),revision=revision+1,
			updated_at=transaction_timestamp() WHERE id=$1`, userID, pseudonym, pseudonymDisplayName, pseudonymDisplayName, email); err != nil {
			return databaseError(err, "user")
		}
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE audit_event_entities SET canonical_name=$2,display_name=$3 WHERE entity_type='user' AND entity_id=$1`, []any{userID, pseudonym, pseudonymDisplayName}},
			{`UPDATE account_workflows SET previous_email=NULL WHERE user_id=$1 AND previous_email IS NOT NULL`, []any{userID}},
			{`UPDATE account_workflows SET proposed_email=$2 WHERE user_id=$1 AND proposed_email IS NOT NULL`, []any{userID, email}},
			{`UPDATE account_security_state SET verified_email=NULL WHERE user_id=$1`, []any{userID}},
			{`UPDATE account_mail_outbox SET state='cancelled',payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none',last_error=''
				WHERE user_id=$1 AND payload IS NOT NULL`, []any{userID}},
			{`DELETE FROM account_oidc_links WHERE user_id=$1`, []any{userID}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return s.recordGeneric(ctx, tx, "user.pseudonymised", map[string]string{"user_id": userID})
	})
	return pseudonym, err
}
