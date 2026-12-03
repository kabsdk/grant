package accountmail

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMailLinksUseThePublicURL(t *testing.T) {
	pool := &pgxpool.Pool{}
	for _, origin := range []string{"http://127.0.0.1:8081", "http://accounts.example.test", "https://accounts.example.test"} {
		store, err := NewStore(pool, origin)
		if err != nil || store.origin != origin {
			t.Fatal("public URL refused", origin, err)
		}
	}
	for _, origin := range []string{"ftp://accounts.example.test", "https://accounts.example.test/path", "https://user@accounts.example.test"} {
		if _, err := NewStore(pool, origin); err == nil {
			t.Fatal("invalid public URL accepted", origin)
		}
	}
}
