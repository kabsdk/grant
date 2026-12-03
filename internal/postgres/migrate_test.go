package postgres

import (
	"errors"
	"strings"
	"testing"
)

func TestPostgresVersion(t *testing.T) {
	err := checkPostgresVersion(170004, "17.4")
	if !errors.Is(err, errPostgresTooOld) || !strings.Contains(err.Error(), "17.4") {
		t.Fatal("PostgreSQL 17:", err)
	}
	for _, number := range []int{180000, 180001, 190000} {
		if err := checkPostgresVersion(number, "new enough"); err != nil {
			t.Errorf("%d: %v", number, err)
		}
	}
}
