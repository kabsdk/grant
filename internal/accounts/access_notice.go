package accounts

import (
	"context"
	"errors"
	"log"

	"github.com/jackc/pgx/v5"
	"grant/internal/accountmail"
	"grant/internal/accountstate"
)

// QueueAccessEndingNotice queues management's reminder that access ends, to
// the person's confirmed address, and returns its workflow; "" when they have
// no confirmed address, since an unconfirmed one may not be theirs. The mail
// worker reads what ends from the reminder when it sends.
func (s *Service) QueueAccessEndingNotice(ctx context.Context, tx pgx.Tx, uid string) (string, error) {
	return s.queueConfirmedNotice(ctx, tx, uid, accountmail.NoticeAccessEnding)
}

// QueueRequestNotice queues management's request email, of kind waiting or
// decided, like QueueAccessEndingNotice. A full mail queue sends nothing
// rather than refuse the request or decision it belongs to.
func (s *Service) QueueRequestNotice(ctx context.Context, tx pgx.Tx, uid, kind string) (string, error) {
	purpose := map[string]string{"waiting": accountmail.NoticeRequestWaiting, "decided": accountmail.NoticeRequestDecided}[kind]
	if purpose == "" {
		return "", denied("invalid_request")
	}
	return s.queueUnlessFull(ctx, tx, uid, purpose)
}

// QueueOIDCLinkedNotice tells the person's confirmed address that single
// sign-on was just linked to their account, like QueueRequestNotice: a
// full mail queue doesn't stop the sign-in.
func (s *Service) QueueOIDCLinkedNotice(ctx context.Context, tx pgx.Tx, uid string) (string, error) {
	return s.queueUnlessFull(ctx, tx, uid, accountmail.NoticeOIDCLinked)
}

// queueUnlessFull queues a notice to the confirmed address, or logs that a
// full queue kept it from being sent.
func (s *Service) queueUnlessFull(ctx context.Context, tx pgx.Tx, uid, purpose string) (string, error) {
	inner, err := tx.Begin(ctx)
	if err != nil {
		return "", err
	}
	workflow, err := s.queueConfirmedNotice(ctx, inner, uid, purpose)
	if errors.Is(err, accountmail.ErrQueueFull) {
		log.Printf("account mail: the queue is full, so a %s email to user %s was not sent", purpose, uid)
		return "", inner.Rollback(ctx)
	}
	if err != nil {
		inner.Rollback(ctx)
		return "", err
	}
	return workflow, inner.Commit(ctx)
}

// QueueEmailChangedNotice tells previous, the confirmed address an
// administrator (madeBy, a user ID; "" for the command line) just replaced,
// that it changed. It has no link: nothing to approve or cancel, so a person
// whose mailbox is lost can still get a new one. It reports whether a notice
// was queued. A full mail queue refuses the change, as for a reset link:
// the address must not change without its owner hearing of it.
func (s *Service) QueueEmailChangedNotice(ctx context.Context, tx pgx.Tx, uid, previous, madeBy string) (bool, error) {
	if s.mail == nil || !accountmail.ValidAddress(previous) {
		return false, nil
	}
	state, err := accountstate.Read(ctx, tx, uid, false)
	if err != nil {
		return false, err
	}
	_, err = s.queueNotice(ctx, tx, uid, state, previous, accountmail.NoticeEmailChanged, madeBy)
	if errors.Is(err, accountmail.ErrQueueFull) {
		return false, denied("temporarily_unavailable")
	}
	return err == nil, err
}

func (s *Service) queueConfirmedNotice(ctx context.Context, tx pgx.Tx, uid, purpose string) (string, error) {
	if s.mail == nil {
		return "", nil
	}
	var email string
	var confirmed bool
	err := tx.QueryRow(ctx, `SELECT u.email,COALESCE(s.verified_email_version=s.email_version,false)
		FROM users u JOIN account_security_state s ON s.user_id=u.id WHERE u.id=$1 AND u.status='active' AND u.kind='person'`, uid).Scan(&email, &confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil || !confirmed || !accountmail.ValidAddress(email) {
		return "", err
	}
	state, err := accountstate.Read(ctx, tx, uid, false)
	if err != nil {
		return "", err
	}
	return s.queueNotice(ctx, tx, uid, state, email, purpose, "")
}
