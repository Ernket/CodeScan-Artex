package evidence

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) so a
// `go test ./...` run does not make db/agent/server/evidence tests contend for one
// database. Previously these packages serialized on a shared advisory lock, which made
// the suite slow and sensitive to what other packages had written. Setup also empties the
// database, so a run no longer inherits the previous run's rows.
func TestMain(m *testing.M) {
	dsn, err := testdb.Setup("evidence")
	if err != nil {
		println(err.Error())
		os.Exit(1)
	}
	if dsn == "" {
		println("testdb: 未配置 ARTEX_PG_DSN —— evidence 的数据库测试会跳过")
	}
	os.Exit(m.Run())
}
