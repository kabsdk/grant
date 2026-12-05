package accountmail

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	p "grant/internal/accountprotocol"
	"grant/internal/accountstate"
	grantpostgres "grant/internal/postgres"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const QueueLimit = 1000
const LeaseDuration = 30 * time.Second

// reservedRoom is the part of the queue that request emails and access
// reminders can't use, so that reset, welcome and security mail still fit
// when a burst of requests has filled the rest.
const reservedRoom = 200

// routine reports whether a purpose is mail that comes from ordinary
// access work rather than from a person's own account.
func routine(purpose string) bool {
	return purpose == NoticeAccessEnding || purpose == NoticeRequestWaiting || purpose == NoticeRequestDecided
}

// retryDelay is how long the next attempt waits: 2, 4, 8, 16 and 32
// minutes, then an hour, counted in SQL from the attempts made so far.
const retryDelay = `make_interval(secs=>LEAST(3600,60*(1<<LEAST(attempts,6))))`

var failedTotal atomic.Int64

// FailedTotal is how many emails this process has given up on since it
// started.
func FailedTotal() int64 { return failedTotal.Load() }

type Store struct {
	pool   *pgxpool.Pool
	origin string
}

func NewStore(pool *pgxpool.Pool, origin string) (*Store, error) {
	_, err := p.OriginURL(origin)
	if pool == nil || err != nil {
		return nil, ErrConfiguration
	}
	return &Store{pool: pool, origin: origin}, nil
}

type Binding struct {
	ID, UserID, WorkflowID, TokenID string
	Purpose                         string
	ExpiresAt                       time.Time
}
type payload struct {
	Recipient string   `json:"recipient"`
	Token     p.Secret `json:"token"`
}

func purpose(b Binding) string {
	if b.Purpose == "" {
		return "current_verification"
	}
	return b.Purpose
}

// completionNotice reports whether a purpose tells the person about a change
// that has already happened. Such mail carries no link or token, and goes to
// the address its completed workflow recorded.
func completionNotice(purpose string) bool {
	switch purpose {
	case "email_change_completed_old", "email_change_completed_new", "recovery_completed", "password_changed":
		return true
	}
	return false
}

// Enqueue runs in the transaction creating the proof digest and workflow. Its
// global lock bounds committed queue work across all issuing replicas.
func (s *Store) Enqueue(ctx context.Context, tx pgx.Tx, b Binding, recipient string, token p.Secret) error {
	kind := purpose(b)
	completion := completionNotice(kind) || notice(kind) // no token either
	if kind != "current_verification" && kind != "new_mailbox" && kind != "email_change_notice" && kind != "enrollment" && kind != "recovery" && !completion {
		return ErrPayload
	}
	if !completion && !p.ValidSecret(string(token)) || completion && (token != "" || b.TokenID != "") {
		return ErrPayload
	}
	// An undeliverable old address is recorded as a failed message. The change
	// then cannot finish without the old address's approval, so the person
	// needs their administrator to change the address.
	if !validAddress(recipient) {
		if kind != "email_change_notice" && kind != "email_change_completed_old" {
			return ErrPayload
		}
		_, err := tx.Exec(ctx, `INSERT INTO account_mail_outbox(id,user_id,workflow_id,token_id,purpose,expires_at,state,error_category)
		 VALUES($1,$2,$3,NULLIF($4,'')::uuid,$5,$6,'failed','payload_invalid')`, b.ID, b.UserID, b.WorkflowID, b.TokenID, kind, b.ExpiresAt)
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('grant:account-mail-queue:v1',0))`); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM account_mail_outbox WHERE payload IS NOT NULL`).Scan(&count); err != nil {
		return err
	}
	if count >= QueueLimit || routine(kind) && count >= QueueLimit-reservedRoom {
		return ErrQueueFull
	}
	plain, err := json.Marshal(payload{Recipient: recipient, Token: token})
	if err != nil {
		return ErrPayload
	}
	_, err = tx.Exec(ctx, `INSERT INTO account_mail_outbox(id,user_id,workflow_id,token_id,purpose,payload,expires_at)
	 VALUES($1,$2,$3,NULLIF($4,'')::uuid,$5,$6,$7)`, b.ID, b.UserID, b.WorkflowID, b.TokenID, kind, plain, b.ExpiresAt)
	return err
}

type job struct {
	Binding
	LeaseID                      string
	Payload                      []byte
	CreatedAt                    time.Time
	Attempts                     int
	PreviousEmail, ProposedEmail string
	Username                     string
	// BlockedBy and MadeBy explain a notice; see Message.
	BlockedBy []string
	MadeBy    string
	Access    *AccessEnding
	Request   *RequestNotice
	// Chosen says the person has chosen a password, so a set-password link
	// is a reset, not a welcome.
	Chosen bool
}

// Each claim is committed before external work. Conditional lease fencing
// rejects late bookkeeping after replacement, expiry or another worker claim.
func (s *Store) claim(ctx context.Context) (*job, error) {
	j := &job{LeaseID: string(p.CorrelationID())}
	err := s.pool.QueryRow(ctx, `UPDATE account_mail_outbox m SET state='leased',lease_id=$1,
	 lease_until=clock_timestamp()+interval '30 seconds'
	 WHERE m.id=(SELECT id FROM account_mail_outbox WHERE payload IS NOT NULL AND expires_at>clock_timestamp()
	 AND next_attempt_at<=clock_timestamp()
	 AND (state IN ('queued','retrying')
	 OR state='leased' AND lease_until<=clock_timestamp()) ORDER BY next_attempt_at,created_at FOR UPDATE SKIP LOCKED LIMIT 1)
	 RETURNING m.id::text,m.user_id::text,m.workflow_id::text,COALESCE(m.token_id::text,''),m.payload,m.expires_at,m.created_at,m.attempts,m.purpose`, j.LeaseID).
		Scan(&j.ID, &j.UserID, &j.WorkflowID, &j.TokenID, &j.Payload, &j.ExpiresAt, &j.CreatedAt, &j.Attempts, &j.Purpose)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return j, err
}

func (s *Store) transact(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, accountstate.TransactionBudget)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		tx.Rollback(c)
	}()
	if err = fn(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// authorize rechecks the person, exact address/version/purpose and proof under
// shared exclusion. No network I/O or plaintext is held in a SQL transaction.
func (s *Store) authorize(ctx context.Context, j *job, plain payload) (bool, error) {
	valid := false
	err := s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := accountstate.LockUsers(ctx, tx, j.UserID); err != nil {
			return err
		}
		var email string
		if err := tx.QueryRow(ctx, `SELECT email,username FROM users WHERE id=$1 FOR UPDATE`, j.UserID).Scan(&email, &j.Username); err != nil {
			return err
		}
		if _, err := accountstate.Read(ctx, tx, j.UserID, true); err != nil {
			return err
		}
		if j.Purpose == "enrollment" {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 `+accountstate.PasswordsSinceRetirement+`) FROM users u WHERE u.id=$1`, j.UserID).Scan(&j.Chosen); err != nil {
				return err
			}
		}
		var workflowState string
		if err := tx.QueryRow(ctx, `SELECT state,COALESCE(previous_email,''),COALESCE(proposed_email,'') FROM account_workflows WHERE id=$1 AND user_id=$2 FOR UPDATE`, j.WorkflowID, j.UserID).Scan(&workflowState, &j.PreviousEmail, &j.ProposedEmail); err != nil {
			return err
		}
		if notice(j.Purpose) {
			valid = workflowState == "completed" && j.PreviousEmail == plain.Recipient && plain.Token == ""
			if valid {
				var err error
				if valid, err = noticeDetails(ctx, tx, j); err != nil {
					return err
				}
			}
		} else if completionNotice(j.Purpose) {
			recipient := j.ProposedEmail
			if j.Purpose == "email_change_completed_old" || j.Purpose == "recovery_completed" || j.Purpose == "password_changed" {
				recipient = j.PreviousEmail
			}
			valid = workflowState == "completed" && recipient == plain.Recipient && plain.Token == ""
		} else {
			tokenPurpose, recipient := "current_verification", email
			if j.Purpose == "enrollment" {
				tokenPurpose = "enrollment"
			}
			if j.Purpose == "recovery" {
				tokenPurpose = "recovery"
			}
			if j.Purpose == "new_mailbox" {
				tokenPurpose, recipient = "new_mailbox", j.ProposedEmail
			}
			if j.Purpose == "email_change_notice" {
				tokenPurpose, recipient = "cancellation", j.PreviousEmail
			}
			var matches bool
			if err := tx.QueryRow(ctx, `SELECT token_hash=sha256($2::bytea) AND workflow_id=$3 AND purpose=$5
			 FROM account_tokens WHERE id=$1 AND user_id=$4 FOR UPDATE`, j.TokenID, []byte(plain.Token), j.WorkflowID, j.UserID, tokenPurpose).Scan(&matches); err != nil {
				return err
			}
			owner, err := accountstate.TokenUser(ctx, tx, hash(plain.Token), tokenPurpose)
			if err != nil && !errors.Is(err, accountstate.ErrInvalidAuthority) {
				return err
			}
			valid = matches && err == nil && owner == j.UserID && recipient == plain.Recipient
		}
		if !valid {
			_, err := tx.Exec(ctx, `UPDATE account_mail_outbox SET state='cancelled',payload=NULL,lease_id=NULL,lease_until=NULL,error_category='none'
			 WHERE id=$1 AND lease_id=$2 AND state='leased'`, j.ID, j.LeaseID)
			return err
		}
		result, err := tx.Exec(ctx, `UPDATE account_mail_outbox SET attempts=attempts+1
		 WHERE id=$1 AND lease_id=$2 AND state='leased' AND lease_until>clock_timestamp() AND expires_at>clock_timestamp()`, j.ID, j.LeaseID)
		valid = err == nil && result.RowsAffected() == 1
		return err
	})
	return valid, err
}

// finish records an attempt and returns the state the mail is left in: a
// retry that would come after the mail expires gives up now instead. A lost
// lease records nothing and returns "".
func (s *Store) finish(ctx context.Context, j *job, state, category, detail string, erase bool) (string, error) {
	var final string
	err := s.pool.QueryRow(ctx, `WITH outcome AS (SELECT id,CASE WHEN $3='retrying' AND clock_timestamp()+`+retryDelay+`>=expires_at
	 THEN 'failed' ELSE $3 END AS state FROM account_mail_outbox WHERE id=$1)
	 UPDATE account_mail_outbox m SET state=outcome.state,error_category=$4,
	 last_error=CASE WHEN $6='' THEN last_error ELSE $6 END,
	 payload=CASE WHEN $5 OR outcome.state='failed' THEN NULL ELSE payload END,lease_id=NULL,lease_until=NULL,
	 accepted_at=CASE WHEN $3='accepted' THEN clock_timestamp() ELSE NULL END,
	 next_attempt_at=clock_timestamp()+`+retryDelay+`
	 FROM outcome WHERE m.id=outcome.id AND lease_id=$2 AND m.state='leased' AND lease_until>clock_timestamp()
	 RETURNING m.state`, j.ID, j.LeaseID, state, category, erase, detail).Scan(&final)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return final, err
}

// failed counts and logs an email Grant gave up on. The log names the
// message and what it was for, never its address.
func failed(j *job, attempts int, detail string) {
	failedTotal.Add(1)
	log.Printf("account mail %s (%s): gave up after %s: %s", j.ID, j.Purpose, count(attempts, "attempt"), detail)
}

func count(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return strconv.Itoa(n) + " " + thing + "s"
}

// Step makes at most one SMTP attempt. A crash after relay acceptance may cause
// a duplicate message with the same Message-ID; proof redemption remains one-use.
func (s *Store) Step(ctx context.Context, transport Transport) (bool, error) {
	j, err := s.claim(ctx)
	if err != nil || j == nil {
		return false, err
	}
	var plain payload
	completion := completionNotice(j.Purpose) || notice(j.Purpose) // no link
	if json.Unmarshal(j.Payload, &plain) != nil || !validAddress(plain.Recipient) || !completion && !p.ValidSecret(string(plain.Token)) || completion && plain.Token != "" {
		final, err := s.finish(ctx, j, "failed", "payload_invalid", "the stored message is not valid", true)
		if final == "failed" {
			failed(j, j.Attempts, "the stored message is not valid")
		}
		return true, err
	}
	valid, err := s.authorize(ctx, j, plain)
	if err != nil || !valid {
		return true, err
	}
	work, cancel := context.WithTimeout(ctx, DispatchBudget)
	link := s.origin + "/email/confirm#token=" + string(plain.Token)
	if j.Purpose == "email_change_notice" {
		link = s.origin + "/email/cancel-link#token=" + string(plain.Token)
	}
	// A welcome link opens the welcome page. Someone who has chosen a
	// password gets the reset page, which also takes welcome links.
	if j.Purpose == "enrollment" {
		link = s.origin + "/enroll#token=" + string(plain.Token)
		if j.Chosen {
			link = s.origin + "/reset-password#token=" + string(plain.Token)
		}
	}
	if j.Purpose == "recovery" {
		link = s.origin + "/reset-password#token=" + string(plain.Token)
	}
	if completion {
		link = ""
	}
	if j.Access != nil && j.Access.KeepInMyAccount {
		link = s.origin + "/account/services"
	}
	if j.Request != nil && j.Purpose == NoticeRequestWaiting {
		link = s.origin + "/account/approvals/" + j.Request.ID
	} else if j.Request != nil {
		link = s.origin + "/account/requests/" + j.Request.ID
	}
	err = transport.Send(work, Message{ID: j.ID, Recipient: plain.Recipient, Link: link, Purpose: j.Purpose,
		Username: j.Username, PreviousEmail: j.PreviousEmail, ProposedEmail: j.ProposedEmail, CreatedAt: j.CreatedAt, ExpiresAt: j.ExpiresAt,
		BlockedBy: j.BlockedBy, MadeBy: j.MadeBy, Access: j.Access, Request: j.Request})
	cancel()
	state, category, detail, erase := "accepted", "none", "", true
	if err != nil {
		state, category, erase = "retrying", "smtp_temporary", false
		detail = "the relay could not be reached"
		var delivery *DeliveryError
		if errors.As(err, &delivery) {
			if delivery.Detail != "" {
				detail = delivery.Detail
			}
			if delivery.Permanent {
				state, category, erase = "failed", "smtp_rejected", true
			}
		}
	}
	// A shutdown may interrupt sending. Keep bookkeeping bounded independently;
	// losing this update leaves the committed lease available after expiration.
	finish, cancel := context.WithTimeout(context.Background(), accountstate.TransactionBudget)
	defer cancel()
	final, err := s.finish(finish, j, state, category, detail, erase)
	switch final {
	case "failed":
		failed(j, j.Attempts+1, detail)
	case "retrying":
		log.Printf("account mail %s (%s): attempt %d failed, trying again later: %s", j.ID, j.Purpose, j.Attempts+1, detail)
	}
	return true, err
}

func (s *Store) Cleanup(ctx context.Context) error {
	// Get immutable candidates without holding rows in the wrong lock order.
	rows, err := s.pool.Query(ctx, `SELECT id::text,user_id::text FROM account_workflows
	 WHERE purpose IN ('current_verification','email_change','enrollment','recovery') AND ended_at IS NULL AND expires_at<=clock_timestamp() ORDER BY expires_at LIMIT 20`)
	if err != nil {
		return err
	}
	var candidates [][2]string
	for rows.Next() {
		var c [2]string
		if err = rows.Scan(&c[0], &c[1]); err != nil {
			rows.Close()
			return err
		}
		candidates = append(candidates, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, c := range candidates {
		if err = s.transact(ctx, func(ctx context.Context, tx pgx.Tx) error {
			if err := accountstate.LockUsers(ctx, tx, c[1]); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, c[1]); err != nil {
				return err
			}
			if _, err := accountstate.Read(ctx, tx, c[1], true); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `UPDATE account_workflows SET state='expired',ended_at=clock_timestamp()
			 WHERE id=$1 AND ended_at IS NULL AND expires_at<=clock_timestamp()`, c[0])
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE account_tokens SET revoked_at=clock_timestamp() WHERE workflow_id=$1 AND revoked_at IS NULL AND consumed_at IS NULL AND expires_at<=clock_timestamp()`, c[0])
			return err
		}); err != nil {
			return err
		}
	}
	// Mail that expires unsent after failed attempts has failed; mail never
	// tried has expired, which only happens while no worker runs.
	rows, err = s.pool.Query(ctx, `UPDATE account_mail_outbox SET state=CASE WHEN attempts>0 THEN 'failed' ELSE 'expired' END,
	 error_category=CASE WHEN attempts=0 THEN 'none' WHEN error_category='none' THEN 'smtp_temporary' ELSE error_category END,
	 payload=NULL,lease_id=NULL,lease_until=NULL
	 WHERE id IN (SELECT id FROM account_mail_outbox WHERE payload IS NOT NULL AND expires_at<=clock_timestamp() AND (state<>'leased' OR lease_until<=clock_timestamp()) LIMIT 100)
	 RETURNING id::text,purpose,state,attempts,last_error`)
	if err != nil {
		return err
	}
	expired := 0
	for rows.Next() {
		var j job
		var state, detail string
		if err = rows.Scan(&j.ID, &j.Purpose, &state, &j.Attempts, &detail); err != nil {
			rows.Close()
			return err
		}
		if state == "failed" {
			failed(&j, j.Attempts, "it expired before an attempt succeeded; the last error was: "+detail)
		} else {
			expired++
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	if expired > 0 {
		log.Printf("account mail: %s expired before Grant could try to send them", count(expired, "email"))
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM account_mail_outbox WHERE id IN
	 (SELECT id FROM account_mail_outbox WHERE payload IS NULL AND created_at<clock_timestamp()-interval '7 days' LIMIT 100)`)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM account_tokens t WHERE t.id IN
	 (SELECT id FROM account_tokens WHERE expires_at<clock_timestamp()-interval '7 days' AND purpose IN ('current_verification','new_mailbox','cancellation','enrollment','recovery') LIMIT 100)
	 AND NOT EXISTS(SELECT 1 FROM account_mail_outbox WHERE token_id=t.id)`)
	return err
}

// Polling is the source of liveness; no wake-up signal or in-memory queue is
// needed. Each second the worker sends until nothing is due, so a full queue
// drains at the relay's pace rather than one email a second.
func (s *Store) Run(ctx context.Context, transport Transport) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	cleanup := time.NewTicker(time.Minute)
	defer cleanup.Stop()
	schema := grantpostgres.SchemaGate("selfservice mail worker", s.pool)
	clean := func() {
		if !schema.Open(ctx) {
			return
		}
		if err := s.Cleanup(ctx); err != nil && ctx.Err() == nil {
			log.Printf("account mail: cleanup: %v", err)
		}
	}
	clean()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cleanup.C:
			clean()
		case <-ticker.C:
			for ctx.Err() == nil && schema.Open(ctx) {
				worked, err := s.Step(ctx, transport)
				if err != nil && ctx.Err() == nil {
					log.Printf("account mail: %v", err)
				}
				if !worked || err != nil {
					break
				}
				select {
				case <-cleanup.C:
					clean()
				default:
				}
			}
		}
	}
}
