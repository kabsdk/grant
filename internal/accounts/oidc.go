package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
)

// OIDCIdentity is who the provider says signed in.
type OIDCIdentity struct{ Issuer, Subject, Username string }

// OIDCProvider signs people in to selfservice with single sign-on.
type OIDCProvider interface {
	// AuthorizationURL fails while the provider hasn't been reached.
	AuthorizationURL(state, nonce, codeChallenge string) (string, error)
	ExchangeAndVerify(ctx context.Context, code, verifier, nonce string, startedAt time.Time) (OIDCIdentity, error)
}

// ConfigureOIDC makes single sign-on selfservice's way in. People are the
// same as in management: the provider's issuer and subject, linked on their
// first sign-in by the username the provider reports.
func (s *Service) ConfigureOIDC(provider OIDCProvider) { s.oidc = provider }

// SignsInWithOIDC reports whether the sign-in page offers single sign-on.
func (s *Service) SignsInWithOIDC() bool { return s.oidc != nil }

// OIDCStart sends the browser to the provider. Correlation goes in a cookie
// the browser returns with the callback, which ties the callback to the
// browser and sign-in form that started it.
type OIDCStart struct {
	URL         string
	Correlation p.Secret
	ExpiresAt   p.Time
}

// BeginOIDC starts single sign-on from a sign-in form.
func (s *Service) BeginOIDC(ctx context.Context, token p.Secret, browser p.BrowserContext) (*OIDCStart, error) {
	if s.oidc == nil {
		return nil, denied("mode_disabled")
	}
	if _, err := s.Context(ctx, token, []p.Family{p.PreauthenticationFamily}); err != nil {
		return nil, err
	}
	if err := s.browser(token, p.PreauthenticationFamily, browser); err != nil {
		return nil, err
	}
	if err := s.admit(ctx, "oidc", browser.ClientIP); err != nil {
		return nil, err
	}
	var material [4]p.Secret
	for i := range material {
		value, err := secret()
		if err != nil {
			return nil, err
		}
		material[i] = value
	}
	state, nonce, verifier, correlation := material[0], material[1], material[2], material[3]
	challenge := sha256.Sum256([]byte(verifier))
	url, err := s.oidc.AuthorizationURL(string(state), string(nonce), base64.RawURLEncoding.EncodeToString(challenge[:]))
	if err != nil {
		log.Printf("selfservice: single sign-on unavailable: %v", err)
		return nil, denied("temporarily_unavailable")
	}
	var expires time.Time
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var form string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM account_sessions WHERE token_hash=$1 AND family='preauthentication'
		 AND revoked_at IS NULL AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp() AND sign_in_revision=$2 FOR UPDATE`,
			digest(string(token)), s.revision).Scan(&form); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return denied("authentication_required")
			}
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM account_oidc_attempts WHERE id IN (SELECT id FROM account_oidc_attempts WHERE expires_at<clock_timestamp() LIMIT 100)`); err != nil {
			return err
		}
		// One attempt per sign-in form: a new one makes the previous
		// callback useless.
		if _, err := tx.Exec(ctx, `UPDATE account_oidc_attempts SET revoked_at=clock_timestamp(),consumed_at=clock_timestamp(),nonce=NULL,pkce_verifier=NULL
		 WHERE initiating_session_id=$1 AND consumed_at IS NULL`, form); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO account_oidc_attempts(state_hash,purpose,sign_in_revision,oidc_attempt_version,expires_at,
		 correlation_hash,initiating_session_id,nonce,pkce_verifier)
		 SELECT $1,'sign_in',state.revision,state.oidc_attempt_version,LEAST(form.absolute_expires_at,clock_timestamp()+make_interval(secs=>$7)),$2,form.id,$3,$4
		 FROM account_sign_in_state state CROSS JOIN account_sessions form WHERE form.id=$5 AND state.revision=$6 RETURNING expires_at`,
			digest(string(state)), digest(string(correlation)), string(nonce), string(verifier), form, s.revision,
			accountstate.StepLifetime.Seconds()).Scan(&expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("authentication_required")
		}
		return err
	})
	if err != nil {
		var safe *Error
		if errors.As(err, &safe) {
			return nil, err
		}
		return nil, denied("temporarily_unavailable")
	}
	return &OIDCStart{URL: url, Correlation: correlation, ExpiresAt: stamp(expires)}, nil
}

// CompleteOIDC finishes single sign-on when the provider sends the browser
// back. Each attempt completes once, and only in the browser that began it.
func (s *Service) CompleteOIDC(ctx context.Context, correlation p.Secret, state, code string, ip *p.ClientIP) (*p.AccountCredential, error) {
	if s.oidc == nil {
		return nil, denied("mode_disabled")
	}
	if !p.ValidSecret(string(correlation)) || !p.ValidSecret(state) || code == "" || len(code) > 2048 {
		return nil, denied("invalid_request")
	}
	if err := s.admit(ctx, "oidc", ip); err != nil {
		return nil, err
	}
	var form, nonce, verifier string
	var startedAt time.Time
	var revision, version int64
	err := s.pool.QueryRow(ctx, `UPDATE account_oidc_attempts attempt SET consumed_at=clock_timestamp(),nonce=NULL,pkce_verifier=NULL
	 FROM (SELECT id,nonce,pkce_verifier FROM account_oidc_attempts WHERE state_hash=$1 AND correlation_hash=$2 AND purpose='sign_in'
	  AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE) old
	 WHERE attempt.id=old.id
	 RETURNING attempt.initiating_session_id::text,old.nonce,old.pkce_verifier,attempt.created_at,attempt.sign_in_revision,attempt.oidc_attempt_version`,
		digest(state), digest(string(correlation))).Scan(&form, &nonce, &verifier, &startedAt, &revision, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, denied("authentication_required")
	}
	if err != nil {
		return nil, denied("temporarily_unavailable")
	}
	identity, err := s.oidc.ExchangeAndVerify(ctx, code, verifier, nonce, startedAt)
	if err != nil || identity.Issuer == "" || identity.Subject == "" || strings.TrimSpace(identity.Username) == "" {
		log.Printf("selfservice: single sign-on was not accepted: %v", err)
		return nil, denied("authentication_failed")
	}
	username := strings.TrimSpace(identity.Username)
	issued, err := secret()
	if err != nil {
		return nil, err
	}
	var expires time.Time
	var userID string
	mismatch, unlinkable := false, false
	err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var current bool
		if err := tx.QueryRow(ctx, `SELECT revision=$1 AND oidc_attempt_version=$2 AND revision=$3 FROM account_sign_in_state`,
			revision, version, s.revision).Scan(&current); err != nil {
			return err
		}
		if !current {
			return denied("authentication_required")
		}
		var status, kind, storedIssuer, storedSubject string
		var protected bool
		lookup := `SELECT id::text,status,kind,is_break_glass,COALESCE(oidc_issuer,''),COALESCE(oidc_subject,'') FROM users `
		err := tx.QueryRow(ctx, lookup+`WHERE oidc_issuer=$1 AND oidc_subject=$2 FOR UPDATE`, identity.Issuer, identity.Subject).
			Scan(&userID, &status, &kind, &protected, &storedIssuer, &storedSubject)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, lookup+`WHERE username=$1 FOR UPDATE`, username).
				Scan(&userID, &status, &kind, &protected, &storedIssuer, &storedSubject)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return denied("authentication_failed")
		}
		if err != nil {
			return err
		}
		if status != "active" || kind != "person" || protected || username == "administrator" {
			return denied("authentication_failed")
		}
		// The provider names the person only after the code exchange, so
		// check their sign-in cutoff now, under the user lock.
		if err := tx.QueryRow(ctx, `SELECT $2::timestamptz>oidc_sign_in_after FROM account_security_state WHERE user_id=$1`, userID, startedAt).Scan(&current); err != nil {
			return err
		}
		if !current {
			return denied("authentication_failed")
		}
		switch {
		case storedIssuer == "":
			if allowed, err := accountstate.MayLinkOIDC(ctx, tx, userID); err != nil {
				return err
			} else if !allowed {
				unlinkable = true
				return denied("authentication_failed")
			}
			if _, err := tx.Exec(ctx, `UPDATE users SET oidc_issuer=$1,oidc_subject=$2,updated_at=transaction_timestamp() WHERE id=$3`,
				identity.Issuer, identity.Subject, userID); err != nil {
				return err
			}
			if err := s.event(ctx, tx, "oidc_identity.linked", userID, "", nil); err != nil {
				return err
			}
			if _, err := s.QueueOIDCLinkedNotice(ctx, tx, userID); err != nil {
				return err
			}
		case storedIssuer != identity.Issuer || storedSubject != identity.Subject:
			// The username belongs to someone linked to another identity.
			mismatch = true
			return denied("authentication_failed")
		}
		security, err := accountstate.Read(ctx, tx, userID, true)
		if err != nil {
			return err
		}
		// The sign-in form's session ends here; its token never becomes a
		// signed-in session.
		tag, err := tx.Exec(ctx, `UPDATE account_sessions SET revoked_at=clock_timestamp() WHERE id=$1 AND family='preauthentication'
		 AND revoked_at IS NULL AND idle_expires_at>clock_timestamp() AND absolute_expires_at>clock_timestamp() AND sign_in_revision=$2`, form, s.revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return denied("authentication_required")
		}
		var sessionID string
		err = tx.QueryRow(ctx, `INSERT INTO account_sessions(token_hash,family,user_id,authentication_method,credential_version,authentication_version,
		 lifecycle_version,sign_in_revision,idle_expires_at,absolute_expires_at)
		 VALUES($1,'account',$2,'oidc',$3,$4,$5,$6,clock_timestamp()+make_interval(secs=>$7),clock_timestamp()+make_interval(secs=>$8))
		 RETURNING id::text,idle_expires_at`, digest(string(issued)), userID, security.CredentialVersion, security.AuthenticationVersion,
			security.LifecycleVersion, s.revision, accountstate.SessionIdle.Seconds(), accountstate.SessionAbsolute.Seconds()).Scan(&sessionID, &expires)
		if err != nil {
			return err
		}
		return s.event(ctx, tx, "account_session.created", userID, "", map[string]string{"session_id": sessionID, "method": "oidc"})
	})
	if unlinkable {
		log.Printf("selfservice: single sign-on didn't link to user %s, who administers something; a root owner allows that with grant credentials allow-oidc-link", userID)
		return nil, denied("authentication_failed")
	}
	if mismatch {
		// Record the refusal after the transaction that noticed it rolled back.
		subject := sha256.Sum256([]byte(identity.Subject))
		_ = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
			return s.event(ctx, tx, "oidc_identity.mismatch", userID, "", map[string]string{"subject_hash": fmt.Sprintf("%x", subject)})
		})
		return nil, denied("authentication_failed")
	}
	if err != nil {
		var safe *Error
		if errors.As(err, &safe) {
			return nil, err
		}
		return nil, denied("temporarily_unavailable")
	}
	return &p.AccountCredential{Family: "account", Token: issued, CSRFToken: csrf(issued, p.AccountFamily), ExpiresAt: stamp(expires)}, nil
}
