package evidence

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) so a
// `go test ./...` run does not make db/agent/server/evidence tests contend for one
// database. Previously these packages serialized on a shared advisory lock, which made
// the suite slow and sensitive to what other packages had written.
func TestMain(m *testing.M) {
	if _, err := testdb.Isolate("evidence"); err != nil {
		println(err.Error())
		os.Exit(1)
	}
	os.Exit(m.Run())
}
