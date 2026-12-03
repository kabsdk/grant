// Package accounts owns private account capacity independently of management.
package accounts

import (
	"context"
	"errors"
	"time"

	grantpostgres "grant/internal/postgres"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Ready reports whether selfservice can serve: PostgreSQL answers on its
// pool within a second and has this release's schema.
func (s *Service) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	return grantpostgres.SchemaCurrent(ctx, s.pool)
}

func NewPool(ctx context.Context, databaseURL string, max int32) (*pgxpool.Pool, error) {
	if max < 1 || max > 8 {
		return nil, errors.New("invalid account database budget")
	}
	c, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("account database unavailable")
	}
	c.MaxConns = max
	c.MinConns = 0
	c.ConnConfig.ConnectTimeout = 2 * time.Second
	c.ConnConfig.RuntimeParams["application_name"] = "grant-account"
	c.ConnConfig.RuntimeParams["statement_timeout"] = "3000"
	c.ConnConfig.RuntimeParams["lock_timeout"] = "2000"
	c.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "3000"
	pool, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		return nil, errors.New("account database unavailable")
	}
	ready, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if pool.Ping(ready) != nil {
		pool.Close()
		return nil, errors.New("account database unavailable")
	}
	return pool, nil
}
