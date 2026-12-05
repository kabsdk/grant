package accounts

import (
	"context"
	"fmt"
	"testing"

	p "grant/internal/accountprotocol"

	"github.com/jackc/pgx/v5"
)

func (f accountFixture) admitted(t *testing.T, ip string, global, perIP, reserved int) bool {
	t.Helper()
	var ok bool
	address := p.ClientIP(ip)
	if err := f.service.transact(context.Background(), func(ctx context.Context, tx pgx.Tx) error {
		verdict, _, err := clientBudget(ctx, tx, "login", &address, global, perIP, reserved, 900)
		ok = verdict == clientAdmitted
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return ok
}

// A /48 is 65,536 /64s and free to get, so one IPv6 client is also counted
// per /48: twice a /64's limit, and the /48's reserved attempts, not each
// /64's.
func TestIPv6ClientsAreCountedPer48(t *testing.T) {
	f := accountSetup(t, nil)
	admitted := 0
	for i := range 30 {
		if f.admitted(t, fmt.Sprintf("2001:db8:7:%x::1", i), 1000, 10, 3) {
			admitted++
		}
	}
	if admitted != 20 {
		t.Fatalf("one /48 got %d attempts from many /64s, want 20", admitted)
	}
	if !f.admitted(t, "2001:db8:8::1", 1000, 10, 3) {
		t.Fatal("another /48 was refused")
	}
	// With the global budget gone, only the /48's reserved attempts pass.
	admitted = 0
	for i := range 10 {
		if f.admitted(t, fmt.Sprintf("2001:db8:9:%x::1", i), 0, 10, 3) {
			admitted++
		}
	}
	if admitted != 3 {
		t.Fatalf("one /48 took %d reserved attempts from many /64s, want 3", admitted)
	}
	// IPv4 clients are counted per address, as before.
	for i := range 10 {
		if !f.admitted(t, "198.51.100.77", 1000, 10, 3) {
			t.Fatalf("IPv4 attempt %d refused within its own limit", i+1)
		}
	}
}

// A username already waiting in the recovery queue isn't queued again.
func TestRecoveryQueueHoldsOneRequestPerUsername(t *testing.T) {
	f, _ := recoverySetup(t)
	for i := range 3 {
		requestReset(t, f, f.preauth(t), "anyone_at_all", 10+i)
	}
	var waiting int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM account_recovery_intake WHERE username='anyone_at_all'`).Scan(&waiting); err != nil || waiting != 1 {
		t.Fatalf("%d requests waiting for one username, want 1 (%v)", waiting, err)
	}
}
