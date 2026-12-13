package db

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) so a
// `go test ./...` run does not make db/agent/server tests contend for one database
// (they used to serialize on a shared advisory lock, which made the suite both slow
// and order-dependent).
//
// Setup also empties the database: rows left by an earlier run are the reason a test can
// pass alone and fail in a full run.
func TestMain(m *testing.M) {
	dsn, err := testdb.Setup("db")
	if err != nil {
		println(err.Error())
		os.Exit(1)
	}
	if dsn == "" {
		println("testdb: 未配置 ARTEX_PG_DSN — 需要数据库的测试会失败（不是跳过）；用 -short 跑非数据库子集")
	}
	os.Exit(m.Run())
}
