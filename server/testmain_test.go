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
//
// Setup also EMPTIES that database. Leaving it populated meant a full run inherited the
// previous run's tasks: the manager reloads every task at startup, so leftover `created`
// tasks started planners that called the configured LLM for real while unrelated tests
// were asserting on the same tables. That is why the same test passed alone and failed in
// a full run, and why the failing set changed between runs.
func TestMain(m *testing.M) {
	dsn, err := testdb.Setup("server")
	if err != nil {
		println(err.Error())
		os.Exit(1)
	}
	if dsn == "" {
		println("testdb: 未配置 ARTEX_PG_DSN —— server 的数据库测试会跳过，本次 ok 不代表 SQL 跑过")
	}
	// 本包不做真实扫描。semgrep 是子进程，扫完之前一直持有源码目录的句柄，Windows 上
	// t.TempDir 的 RemoveAll 会报 "file is being used by another process" —— 表现成一个
	// 与断言无关的 FAIL。扫描本身由 semgrep/ 包的测试覆盖，这里只验接线（leads.txt →
	// DTO、409 单飞），不需要真跑 CLI。
	os.Setenv("ARTEX_SEMGREP", "off")
	os.Exit(m.Run())
}
