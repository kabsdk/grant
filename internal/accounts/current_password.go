package accounts

import (
	"context"
	"errors"
	"log"

	"github.com/jackc/pgx/v5"
	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
)

// checkCurrentPassword confirms the signed-in person's LDAP password for a
// sensitive change made in the same request. It returns the security state it
// saw; the caller's transaction must find the same state, so a concurrent
// password, email or lifecycle change cannot slip in between. The caller has
// already checked the request's origin and CSRF value.
func (s *Service) checkCurrentPassword(ctx context.Context, token p.Secret, password p.Password, ip *p.ClientIP) (accountstate.State, error) {
	if s.verifier == nil {
		return accountstate.State{}, denied("mode_disabled")
	}
	// The session comes before the budget: anyone can invent a cookie and
	// its matching CSRF value, and must not be able to use up the attempts
	// that signed-in people need. Every signed-in attempt is still counted
	// before the directory sees the password.
	if _, err := s.Context(ctx, token, []p.Family{p.AccountFamily}); err != nil {
		return accountstate.State{}, err
	}
	if err := s.admit(ctx, "fresh", ip); err != nil {
		return accountstate.State{}, err
	}
	uid, err := accountstate.SessionUser(ctx, s.pool, digest(string(token)), "account")
	if err != nil {
		return accountstate.State{}, denied("authentication_required")
	}
	// Hold the password lock while the directory checks the password, so a
	// password write cannot run in between.
	lease, err := accountstate.AcquirePassword(ctx, s.pool, uid)
	if err != nil {
		return accountstate.State{}, denied("temporarily_unavailable")
	}
	defer lease.Close()
	var before accountstate.State
	var username string
	var locked bool
	err = lease.Transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		a, err := s.own(ctx, tx, token)
		if err != nil {
			return err
		}
		before, err = accountstate.Read(ctx, tx, a.userID, false)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT username FROM users WHERE id=$1`, uid).Scan(&username); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM login_throttles WHERE identifier_hash=$1 AND locked_until>clock_timestamp())
		 OR EXISTS(SELECT 1 FROM person_password_operations WHERE user_id=$2 AND state='claimed')`, throttleKey(username), uid).Scan(&locked)
	})
	if err != nil {
		return before, safeError(err)
	}
	if locked {
		return before, denied("authentication_failed")
	}
	verifyCtx, cancel := context.WithTimeout(ctx, accountstate.DirectoryCheckBudget)
	verifyErr := s.verifier.VerifyPassword(verifyCtx, username, string(password))
	if verifyErr == nil {
		verifyErr = verifyCtx.Err()
	}
	unreachable := errors.Is(verifyErr, accountstate.ErrDirectoryUnavailable) || verifyCtx.Err() != nil
	cancel()
	if unreachable {
		log.Printf("selfservice: password check unavailable: %v", verifyErr)
		return before, denied("temporarily_unavailable")
	}
	if verifyErr != nil {
		lease.Close()
		if err = s.failedLogin(ctx, throttleKey(username), "password_check", ip); err != nil {
			return before, err
		}
		return before, denied("authentication_failed")
	}
	return before, nil
}

// safeError keeps a command's own outcome and turns anything else into a
// temporary failure for the browser. The cause is logged here because the
// browser never sees it. Database and directory errors carry no secrets.
func safeError(err error) error {
	var safe *Error
	if err == nil || errors.As(err, &safe) {
		return err
	}
	log.Printf("selfservice: unexpected error: %v", err)
	return denied("temporarily_unavailable")
}

func sameSecurity(a, b accountstate.State) bool {
	return a.EmailVersion == b.EmailVersion && a.CredentialVersion == b.CredentialVersion && a.RecoveryVersion == b.RecoveryVersion && a.AuthenticationVersion == b.AuthenticationVersion && a.LifecycleVersion == b.LifecycleVersion && a.SignInRevision == b.SignInRevision
}
