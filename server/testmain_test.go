package server

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) so a
// `go test ./...` run does not make db/agent/server tests contend for one database.
// Without it the packages serialized on a shared advisory lock and leftover rows from
// one package changed another package's expectations.
func TestMain(m *testing.M) {
	if _, err := testdb.Isolate("server"); err != nil {
		println(err.Error())
		os.Exit(1)
	}
	os.Exit(m.Run())
}
