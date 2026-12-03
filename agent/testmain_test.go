package agent

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) so a
// `go test ./...` run does not make db/agent/server tests contend for one database.
// Tests that need PG still skip themselves when no DSN is set.
func TestMain(m *testing.M) {
	if _, err := testdb.Isolate("agent"); err != nil {
		println(err.Error())
		os.Exit(1)
	}
	os.Exit(m.Run())
}
