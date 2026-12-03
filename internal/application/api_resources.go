package application

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const idempotencyRetention = 24 * time.Hour

// claimCreate serializes requests sharing a key and returns the resource from
// a completed request. It runs in the same transaction as resource creation.
func (s *Service) claimCreate(ctx context.Context, tx pgx.Tx, endpoint, key, requestHash string) ([]byte, bool, error) {
	if key == "" {
		return nil, false, nil
	}
	var locked bool
	lockName := endpoint + ":" + key
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0))`, lockName).Scan(&locked); err != nil {
		return nil, false, err
	}
	if !locked {
		return nil, false, &AppError{Kind: KindIdempotencyInProgress, Message: "a request with this idempotency key is still in progress"}
	}

	var storedHash string
	var snapshot []byte
	err := tx.QueryRow(ctx, `SELECT request_hash,response_snapshot
		FROM api_idempotency_keys
		WHERE endpoint=$1 AND idempotency_key=$2 AND expires_at>transaction_timestamp()
		FOR UPDATE`, endpoint, key).Scan(&storedHash, &snapshot)
	if err == nil {
		if storedHash != requestHash {
			return nil, false, &AppError{Kind: KindIdempotencyReused, Field: "Idempotency-Key", Message: "the idempotency key was already used with different request content"}
		}
		return snapshot, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM api_idempotency_keys
		WHERE endpoint=$1 AND idempotency_key=$2`, endpoint, key); err != nil {
		return nil, false, err
	}
	return nil, false, nil
}

// authorizeReplay gives a repeated create its first response only if the
// caller may make that request now. Keys aren't tied to who sent them, so this
// is what keeps a response from anyone who repeats a key and body. The domain
// may have been retired since, which doesn't change who may see the answer.
func authorizeReplay(ctx context.Context, tx pgx.Tx, action, domainPath string) error {
	var domainID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM domains WHERE path=$1`, domainPath).Scan(&domainID); err != nil {
		return scanNotFound(err, "domain")
	}
	return authorize(ctx, tx, action, Scope{DomainID: domainID})
}

func (s *Service) finishCreate(ctx context.Context, tx pgx.Tx, endpoint, key, requestHash, resourceID string, resource any) error {
	if key == "" {
		return nil
	}
	snapshot, err := json.Marshal(resource)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO api_idempotency_keys
		(endpoint,idempotency_key,request_hash,resource_id,response_snapshot,expires_at)
		VALUES($1,$2,$3,$4,$5,transaction_timestamp()+$6*interval '1 second')`,
		endpoint, key, requestHash, resourceID, snapshot, int64(idempotencyRetention/time.Second))
	return databaseError(err, "idempotency key")
}

func validLifecycle(resource, status string) error {
	if status != "active" && status != "disabled" && status != "retired" {
		return &AppError{Kind: KindValidation, Field: "status", Message: "status must be active, disabled, or retired"}
	}
	return nil
}

func precondition(resource string) error {
	return &AppError{Kind: KindPrecondition, Message: fmt.Sprintf("%s has changed since it was loaded; reload it and try again", resource)}
}
