package postgres_test

import (
	"context"
	"strings"
	"testing"

	"github.com/elloloop/workspace/internal/repo/postgres"
)

func withPoolMaxConns(dsn, n string) string {
	if strings.Contains(dsn, "?") {
		return dsn + "&pool_max_conns=" + n
	}
	return dsn + "?pool_max_conns=" + n
}

func TestOpenCapsThePool(t *testing.T) {
	dsn := testPostgresDSN(t)
	for _, tc := range []struct {
		name string
		dsn  string
		opts []postgres.Option
		want int32
	}{
		{"by the option", dsn, []postgres.Option{postgres.WithMaxConns(17)}, 17},
		{"by the DSN when the option is unset", withPoolMaxConns(dsn, "9"), []postgres.Option{postgres.WithMaxConns(0)}, 9},
		{"by the option over the DSN", withPoolMaxConns(dsn, "9"), []postgres.Option{postgres.WithMaxConns(17)}, 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := postgres.Open(context.Background(), tc.dsn, tc.opts...)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(store.Close)
			if got := store.Pool().Config().MaxConns; got != tc.want {
				t.Fatalf("the pool may open %d connections, want %d", got, tc.want)
			}
		})
	}
}

func TestOpenRefusesAMalformedDSN(t *testing.T) {
	if store, err := postgres.Open(context.Background(), "postgres://localhost/db?pool_max_conns=many"); err == nil {
		store.Close()
		t.Fatal("a DSN whose pool_max_conns is no number was accepted")
	}
}

// TestMigrateAcceptsPoolSettingsInTheDSN pins that the migration's own
// connection leaves out the pool_* settings a server refuses as unknown.
func TestMigrateAcceptsPoolSettingsInTheDSN(t *testing.T) {
	ctx := context.Background()
	store, err := postgres.Open(ctx, withPoolMaxConns(testPostgresDSN(t), "2"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(store.Close)
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
}
