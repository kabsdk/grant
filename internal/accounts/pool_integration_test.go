package accounts

import (
	"context"
	"testing"
	"time"

	"grant/internal/testenv"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestAccountExhaustionPreservesManagementCapacity(t *testing.T) {
	url := testenv.Require(t, "GRANT_TEST_DATABASE_URL")
	ctx := context.Background()
	account, err := NewPool(ctx, url, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer account.Close()
	management, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer management.Close()
	a, err := account.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	b, err := account.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	limited, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if conn, err := account.Acquire(limited); err == nil {
		conn.Release()
		t.Fatal("account budget exceeded")
	}
	reserved, cancelReserved := context.WithTimeout(ctx, time.Second)
	defer cancelReserved()
	if management.Ping(reserved) != nil {
		t.Fatal("account exhaustion blocked management")
	}
	for name, expected := range map[string]string{"statement_timeout": "3s", "lock_timeout": "2s", "idle_in_transaction_session_timeout": "3s"} {
		var value string
		if a.QueryRow(ctx, "SHOW "+name).Scan(&value) != nil || value != expected {
			t.Fatal("account SQL budget missing")
		}
	}
}
