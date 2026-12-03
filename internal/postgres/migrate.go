package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

//go:embed migrations/*.sql
var migrations embed.FS

var errSchemaNewer = errors.New("database schema is newer than this Grant version; use a matching Grant release")

// minimumPostgres is the oldest server_version_num Grant runs on. Its
// migrations use uuidv7(), which PostgreSQL 18 added.
const minimumPostgres = 180000

var errPostgresTooOld = errors.New("PostgreSQL 18 or later is required")

func checkPostgresVersion(number int, version string) error {
	if number < minimumPostgres {
		return fmt.Errorf("%w; this server runs %s", errPostgresTooOld, version)
	}
	return nil
}

// Migrate brings the database up to this Grant version. grant serve runs it
// at every start; a PostgreSQL session lock serializes concurrent starts. It
// never touches a database from a newer Grant, so a rollback cannot run on it.
func Migrate(ctx context.Context, databaseURL string) error {
	if err := CheckSchema(ctx, databaseURL); err == nil || errors.Is(err, errSchemaNewer) || errors.Is(err, errPostgresTooOld) {
		return err
	}
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return fmt.Errorf("parse database URL: %w", err)
	}
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect for migrations: %w", err)
	}
	sources, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, sources, goose.WithSessionLocker(locker))
	if err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}

// CheckSchema is read-only. Maintenance commands must never initialize or
// upgrade a database as a side effect.
func CheckSchema(ctx context.Context, databaseURL string) error {
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("connect for schema check: %w", err)
	}
	defer conn.Close(ctx)
	var number int
	var version string
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::int,current_setting('server_version')`).Scan(&number, &version); err != nil {
		return fmt.Errorf("read the PostgreSQL version: %w", err)
	}
	if err := checkPostgresVersion(number, version); err != nil {
		return err
	}
	return SchemaCurrent(ctx, conn)
}

// Queryer is a connection or a pool.
type Queryer interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// SchemaCurrent checks, read-only, that the database has exactly this
// release's migrations. Readiness checks run it on the pools that serve
// requests.
func SchemaCurrent(ctx context.Context, conn Queryer) error {
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('goose_db_version') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("database schema is not initialized; start grant serve once to create it")
	}
	rows, err := conn.Query(ctx, `SELECT version_id FROM
		(SELECT DISTINCT ON (version_id) version_id,is_applied FROM goose_db_version
		 ORDER BY version_id,id DESC) versions
		WHERE is_applied AND version_id>0 ORDER BY version_id`)
	if err != nil {
		return err
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	files, err := fs.ReadDir(migrations, "migrations")
	if err != nil {
		return err
	}
	for i, file := range files {
		version, err := strconv.ParseInt(strings.SplitN(file.Name(), "_", 2)[0], 10, 64)
		if err != nil {
			return fmt.Errorf("invalid migration filename: %w", err)
		}
		if i >= len(applied) || applied[i] != version {
			return fmt.Errorf("database schema is older than this Grant version; start this release's grant serve to upgrade it")
		}
	}
	if len(applied) != len(files) {
		return errSchemaNewer
	}
	return nil
}
