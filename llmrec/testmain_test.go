package llmrec

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/testdb"
)

// TestMain gives this package its own PostgreSQL database (see internal/testdb) and
// provisions the metering ledger this package writes to.
//
// Two separate problems are fixed here:
//
//  1. Isolation. Several packages used to call db.Open against the SAME database in
//     parallel; schema.sql contains ALTER/DROP CONSTRAINT/CREATE INDEX blocks, so
//     concurrent DDL could leave the database half-migrated. The symptom was
//     "relation llm_usage does not exist" only when the whole suite ran.
//  2. Provisioning. llm_usage is NOT created by schema.sql — it lives in
//     db.EnsureLLMUsageTable, which the server calls at startup. A test that queries
//     the ledger must create it itself instead of depending on some other process
//     having run first.
func TestMain(m *testing.M) {
	os.Exit(runSuite(m))
}

func runSuite(m *testing.M) int {
	// Setup also empties the database: without it a previous run's ledger rows (and the
	// tasks they point at) are still there when this run starts.
	dsn, err := testdb.Setup("llmrec")
	if err != nil {
		println(err.Error())
		return 1
	}
	if dsn == "" {
		return m.Run() // no database configured: DB-backed tests skip themselves
	}
	pg, err := db.Open(dsn)
	if err != nil {
		// Leave the decision to the tests: they skip when the DB is unreachable, and a
		// hard failure here would turn "no postgres" into a confusing package error.
		return m.Run()
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		return m.Run()
	}
	return m.Run()
}
