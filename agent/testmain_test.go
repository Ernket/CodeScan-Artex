package agent

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) so a
// `go test ./...` run does not make db/agent/server tests contend for one database.
// Tests that need PG still skip themselves when no DSN is set. Setup also empties the
// database so a run does not inherit the previous run's rows.
func TestMain(m *testing.M) {
	dsn, err := testdb.Setup("agent")
	if err != nil {
		println(err.Error())
		os.Exit(1)
	}
	if dsn == "" {
		println("testdb: 未配置 ARTEX_PG_DSN —— agent 的数据库测试会跳过")
	}
	os.Exit(m.Run())
}
