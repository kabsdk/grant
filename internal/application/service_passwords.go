package application

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Service-account passwords. Grant makes them, keeps them encrypted, and
// writes them to LDAP; people allowed to may look one up again at any time,
// so a service account shared by many consumers never has to be reset just
// because someone lost its password. A rebuilt LDAP directory gets the same
// password back. People's passwords are never kept.

// PasswordCipher encrypts kept passwords. passwordkey.Key implements it.
type PasswordCipher interface {
	ID() string
	Seal(plaintext, associatedData []byte) (nonce, ciphertext []byte, err error)
	Open(nonce, ciphertext, associatedData []byte) ([]byte, error)
}

// ConfigureServicePasswords sets the key that encrypts kept passwords.
// Without one, new service accounts get no password from Grant, and kept
// passwords can't be shown or written to LDAP.
func (s *Service) ConfigureServicePasswords(cipher PasswordCipher) { s.passwordCipher = cipher }

// ServicePasswordsConfigured reports whether Grant has the key.
func (s *Service) ServicePasswordsConfigured() bool { return s.passwordCipher != nil }

// Service-password states, as the API and UI show them.
const (
	// Grant doesn't know this account's password.
	ServicePasswordNone = "none"
	// The account's first password waits for the next LDAP sync.
	ServicePasswordWaiting = "waiting"
	// LDAP has the password Grant keeps.
	ServicePasswordCurrent = "current"
	// A new password waits for the next LDAP sync; the old one works until then.
	ServicePasswordChanging = "changing"
)

type ServicePasswordStatus struct {
	Username string
	State    string
	// CreatedAt is when Grant made the password that is or will be in LDAP.
	CreatedAt *time.Time
	// WrittenAt is when LDAP last got the current password.
	WrittenAt *time.Time
}

type ShownServicePassword struct {
	Username  string
	Password  string
	CreatedAt time.Time
}

// ServicePasswordActs are, from a service account's history, who last made
// its password and who last saw it, with when. A name is empty when nobody
// signed in did it.
type ServicePasswordActs struct {
	ChangedAt *time.Time
	ChangedBy string
	ShownAt   *time.Time
	ShownTo   string
}

// ServicePasswordHistory reads ServicePasswordActs, for those who may read
// the account's history.
func (s *Service) ServicePasswordHistory(ctx context.Context, userID string) (ServicePasswordActs, error) {
	var out ServicePasswordActs
	if !historyCursor.MatchString(userID) {
		return out, &AppError{Kind: KindNotFound, Message: "user was not found"}
	}
	if err := s.authorizeHistory(ctx, "user", userID); err != nil {
		return out, err
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (event.event_type) event.event_type,event.occurred_at,COALESCE(actor.username,'')
		FROM audit_event_entities entity JOIN audit_events event ON event.id=entity.audit_event_id
		LEFT JOIN users actor ON actor.id=event.actor_user_id
		WHERE entity.entity_type='user' AND entity.entity_id=$1 AND event.event_type IN ('service_password.changed','service_password.shown')
		ORDER BY event.event_type,event.id DESC`, userID)
	if err != nil {
		return out, databaseError(err, "history")
	}
	defer rows.Close()
	for rows.Next() {
		var eventType, actor string
		var at time.Time
		if err := rows.Scan(&eventType, &at, &actor); err != nil {
			return out, databaseError(err, "history")
		}
		if eventType == "service_password.changed" {
			out.ChangedAt, out.ChangedBy = &at, actor
		} else {
			out.ShownAt, out.ShownTo = &at, actor
		}
	}
	if err := rows.Err(); err != nil {
		return out, databaseError(err, "history")
	}
	return out, nil
}

// generateServicePassword returns 256 random bits in unpadded base64url: 43
// characters that are safe in configuration files and URLs.
func generateServicePassword() ([]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate a password: %w", err)
	}
	password := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
	base64.RawURLEncoding.Encode(password, raw)
	return password, nil
}

// passwordAssociatedData binds a ciphertext to its row and user.
func passwordAssociatedData(rowID, userID string) []byte {
	return []byte("grant:service-password:v1|" + rowID + "|" + userID)
}

func missingKey() error {
	return &AppError{Kind: KindUnavailable, Message: "Grant has no service-account encryption key; set service_account_encryption_key in grant.yaml"}
}

// addPendingPassword makes a new password for a service account and keeps it
// until LDAP has it. The caller has checked the account.
func (s *Service) addPendingPassword(ctx context.Context, tx pgx.Tx, userID string) error {
	if s.passwordCipher == nil {
		return missingKey()
	}
	password, err := generateServicePassword()
	if err != nil {
		return err
	}
	defer clear(password)
	var rowID string
	if err := tx.QueryRow(ctx, `SELECT uuidv7()::text`).Scan(&rowID); err != nil {
		return err
	}
	nonce, ciphertext, err := s.passwordCipher.Seal(password, passwordAssociatedData(rowID, userID))
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO service_passwords(id,user_id,state,key_id,nonce,ciphertext) VALUES($1,$2,'pending',$3,$4,$5)`,
		rowID, userID, s.passwordCipher.ID(), nonce, ciphertext); err != nil {
		return databaseError(err, "service password")
	}
	return s.recordGeneric(ctx, tx, "service_password.changed", map[string]string{"user_id": userID})
}

// keptPassword is one row of service_passwords.
type keptPassword struct {
	id, userID, state, keyID string
	nonce, ciphertext        []byte
	createdAt                time.Time
	writtenAt                *time.Time
}

func keptPasswords(ctx context.Context, db queryer, userID string, lock bool) (current, pending *keptPassword, err error) {
	query := `SELECT id::text,user_id::text,state,key_id,nonce,ciphertext,created_at,written_at FROM service_passwords WHERE user_id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	rows, err := db.Query(ctx, query, userID)
	if err != nil {
		return nil, nil, err
	}
	values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (keptPassword, error) {
		var kept keptPassword
		return kept, row.Scan(&kept.id, &kept.userID, &kept.state, &kept.keyID, &kept.nonce, &kept.ciphertext, &kept.createdAt, &kept.writtenAt)
	})
	if err != nil {
		return nil, nil, err
	}
	for index := range values {
		if values[index].state == "current" {
			current = &values[index]
		} else {
			pending = &values[index]
		}
	}
	return current, pending, nil
}

func (s *Service) decrypt(kept *keptPassword) ([]byte, error) {
	if s.passwordCipher == nil {
		return nil, missingKey()
	}
	if kept.keyID != s.passwordCipher.ID() {
		return nil, &AppError{Kind: KindUnavailable, Message: fmt.Sprintf(
			"this password was encrypted with key %s, but Grant has key %s; configure the key it was made with", kept.keyID, s.passwordCipher.ID())}
	}
	plaintext, err := s.passwordCipher.Open(kept.nonce, kept.ciphertext, passwordAssociatedData(kept.id, kept.userID))
	if err != nil {
		return nil, &AppError{Kind: KindUnavailable, Message: err.Error()}
	}
	return plaintext, nil
}

func passwordStatus(username string, current, pending *keptPassword) ServicePasswordStatus {
	status := ServicePasswordStatus{Username: username, State: ServicePasswordNone}
	switch {
	case current != nil && pending != nil:
		status.State, status.CreatedAt, status.WrittenAt = ServicePasswordChanging, &current.createdAt, current.writtenAt
	case current != nil:
		status.State, status.CreatedAt, status.WrittenAt = ServicePasswordCurrent, &current.createdAt, current.writtenAt
	case pending != nil:
		status.State, status.CreatedAt = ServicePasswordWaiting, &pending.createdAt
	}
	return status
}

// serviceAccount is the account a password command acts on.
type serviceAccount struct {
	id, username, kind, status string
	breakGlass                 bool
}

// lockServiceAccount finds the account, checks that the acting user may
// manage its password, and that it is an active service account.
func lockServiceAccount(ctx context.Context, tx pgx.Tx, username string) (serviceAccount, error) {
	var account serviceAccount
	if err := validateMachineName("username", username); err != nil {
		return account, err
	}
	err := tx.QueryRow(ctx, `SELECT id::text,username,kind,status,is_break_glass FROM users WHERE username=$1 FOR UPDATE`, username).
		Scan(&account.id, &account.username, &account.kind, &account.status, &account.breakGlass)
	if err != nil {
		return account, databaseError(scanNotFound(err, "user"), "user")
	}
	if err := authorizeObject(ctx, tx, ActionManageServicePasswords, "user", account.id); err != nil {
		return account, err
	}
	if account.kind != UserKindService || account.breakGlass {
		return account, &AppError{Kind: KindValidation, Field: "username", Message: "only service accounts have a password kept by Grant"}
	}
	if account.status != "active" {
		return account, &AppError{Kind: KindImmutable, Message: account.username + " is " + account.status +
			"; its password can be shown or changed only while it is active"}
	}
	return account, nil
}

// ServicePassword says whether Grant keeps a service account's password and
// whether LDAP has it. It never contains the password.
func (s *Service) ServicePassword(ctx context.Context, username string) (ServicePasswordStatus, error) {
	if err := validateMachineName("username", username); err != nil {
		return ServicePasswordStatus{}, err
	}
	var userID, kind string
	var breakGlass bool
	err := s.pool.QueryRow(ctx, `SELECT id::text,kind,is_break_glass FROM users WHERE username=$1`, username).Scan(&userID, &kind, &breakGlass)
	if err != nil {
		return ServicePasswordStatus{}, databaseError(scanNotFound(err, "user"), "user")
	}
	if kind != UserKindService || breakGlass {
		return ServicePasswordStatus{}, &AppError{Kind: KindValidation, Field: "username", Message: "only service accounts have a password kept by Grant"}
	}
	current, pending, err := keptPasswords(ctx, s.pool, userID, false)
	if err != nil {
		return ServicePasswordStatus{}, err
	}
	return passwordStatus(username, current, pending), nil
}

// ShowServicePassword returns the password LDAP has for a service account.
// The history records who saw it before it is returned.
func (s *Service) ShowServicePassword(ctx context.Context, username string) (ShownServicePassword, error) {
	var shown ShownServicePassword
	err := s.transact(ctx, func(tx pgx.Tx) error {
		account, err := lockServiceAccount(ctx, tx, username)
		if err != nil {
			return err
		}
		if err := requireConfirmed(ctx, tx); err != nil {
			return err
		}
		current, pending, err := keptPasswords(ctx, tx, account.id, false)
		if err != nil {
			return err
		}
		switch {
		case current == nil && pending == nil:
			return &AppError{Kind: KindConflict, Message: "Grant doesn't know the password of " + account.username + "; make a new one first"}
		case current == nil:
			return &AppError{Kind: KindConflict, Message: "LDAP hasn't got the first password of " + account.username + " yet; it will at the next LDAP sync"}
		case pending != nil:
			return &AppError{Kind: KindConflict, Message: "a new password for " + account.username + " is waiting for the next LDAP sync; show it after that"}
		}
		password, err := s.decrypt(current)
		if err != nil {
			return err
		}
		shown = ShownServicePassword{Username: account.username, Password: string(password), CreatedAt: current.createdAt}
		clear(password)
		return s.recordGeneric(ctx, tx, "service_password.shown", map[string]string{"user_id": account.id})
	})
	if err != nil {
		return ShownServicePassword{}, err
	}
	return shown, nil
}

// ChangeServicePassword makes a new password for a service account. LDAP gets
// it at the next sync; until then the old password still works.
func (s *Service) ChangeServicePassword(ctx context.Context, username string) (ServicePasswordStatus, error) {
	var status ServicePasswordStatus
	err := s.transact(ctx, func(tx pgx.Tx) error {
		account, err := lockServiceAccount(ctx, tx, username)
		if err != nil {
			return err
		}
		_, pending, err := keptPasswords(ctx, tx, account.id, true)
		if err != nil {
			return err
		}
		if pending != nil {
			return &AppError{Kind: KindConflict, Message: "a new password for " + account.username + " is already waiting for the next LDAP sync"}
		}
		if err := s.addPendingPassword(ctx, tx, account.id); err != nil {
			return err
		}
		current, pending, err := keptPasswords(ctx, tx, account.id, false)
		if err != nil {
			return err
		}
		status = passwordStatus(account.username, current, pending)
		return nil
	})
	return status, err
}

// ServicePasswordWrite is a kept password that LDAP should have.
type ServicePasswordWrite struct {
	ID, Username, Password string
}

// MarkServicePasswordsUnwritten records that LDAP lacks these accounts'
// current passwords. The LDAP sync calls it before it creates their entries,
// so if it stops after creating an entry, the next run still writes the
// password.
func (s *Service) MarkServicePasswordsUnwritten(ctx context.Context, usernames []string) error {
	if len(usernames) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `UPDATE service_passwords password SET written_at=NULL
		FROM users member WHERE member.id=password.user_id AND member.username=ANY($1) AND password.state='current'`, usernames)
	return err
}

// ServicePasswordToWrite returns the password LDAP should have for a service
// account: its new password while one waits, otherwise its current one.
func (s *Service) ServicePasswordToWrite(ctx context.Context, username string) (ServicePasswordWrite, error) {
	var userID string
	if err := s.pool.QueryRow(ctx, `SELECT id::text FROM users WHERE username=$1`, username).Scan(&userID); err != nil {
		return ServicePasswordWrite{}, databaseError(scanNotFound(err, "user"), "user")
	}
	current, pending, err := keptPasswords(ctx, s.pool, userID, false)
	if err != nil {
		return ServicePasswordWrite{}, err
	}
	kept := pending
	if kept == nil {
		kept = current
	}
	if kept == nil {
		return ServicePasswordWrite{}, &AppError{Kind: KindNotFound, Message: "Grant keeps no password for " + username}
	}
	password, err := s.decrypt(kept)
	if err != nil {
		return ServicePasswordWrite{}, err
	}
	write := ServicePasswordWrite{ID: kept.id, Username: username, Password: string(password)}
	clear(password)
	return write, nil
}

// ServicePasswordWritten records that LDAP has a kept password. A new
// password becomes the current one, and the old one is deleted.
func (s *Service) ServicePasswordWritten(ctx context.Context, id string) error {
	return s.transact(ctx, func(tx pgx.Tx) error {
		var userID, state string
		err := tx.QueryRow(ctx, `SELECT user_id::text,state FROM service_passwords WHERE id=$1 FOR UPDATE`, id).Scan(&userID, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if state == "pending" {
			if _, err := tx.Exec(ctx, `DELETE FROM service_passwords WHERE user_id=$1 AND state='current'`, userID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE service_passwords SET state='current',written_at=transaction_timestamp() WHERE id=$1`, id); err != nil {
			return databaseError(err, "service password")
		}
		return s.recordGeneric(ctx, tx, "service_password.written", map[string]string{"user_id": userID})
	})
}
