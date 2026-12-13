// Package testdb isolates PostgreSQL tests in a database named <base>_<pkg>.
package testdb

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Isolate must succeed before a database-backed test package calls m.Run.
// An empty result means no database was configured; DB tests can skip as usual.
func Isolate(pkg string) (string, error) {
	base := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if base == "" {
		if _, _, err := config.PostgresDSN(); err == nil {
			return "", isolationError(pkg)
		}
		return "", nil
	}
	fragment := sanitize(pkg)
	parsed, err := url.Parse(base)
	if err != nil || fragment == "" || parsed.Host == "" || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") {
		return "", isolationError(pkg)
	}
	name := strings.TrimPrefix(parsed.Path, "/")
	if name == "" {
		name = "artex_test"
	}
	if !strings.HasSuffix(name, "_"+fragment) {
		name += "_" + fragment
	}
	if len(name) > 63 {
		return "", isolationError(pkg)
	}
	parsed.Path = "/" + name
	isolated := parsed.String()
	resolved, err := pgx.ParseConfig(isolated)
	if err != nil || resolved.Database != name {
		return "", isolationError(pkg)
	}
	if err := os.Setenv("ARTEX_PG_DSN", isolated); err != nil {
		return "", isolationError(pkg)
	}
	return isolated, nil
}

func isolationError(pkg string) error {
	return fmt.Errorf("testdb: %s 的测试库无法隔离；请显式设置指向测试库的 PostgreSQL URL 形态 ARTEX_PG_DSN", pkg)
}

// Setup is what a package's TestMain should call: isolate pkg's database and empty it.
// An empty returned DSN means no database is configured; the package then runs its
// non-DB subset.
func Setup(pkg string) (string, error) {
	dsn, err := Isolate(pkg)
	if err != nil {
		return "", err
	}
	if err := Reset(pkg, dsn); err != nil {
		return "", err
	}
	return dsn, nil
}

// Reset empties the isolated database before a package's tests run, so a run never starts
// from the previous run's rows.
//
// Without it the state accumulates: the isolated DB is created once and never cleaned, so
// tasks left in `created` state by an earlier run are reloaded by the manager at startup
// and their planners immediately start calling the configured LLM (a real outbound call
// from a unit test). That is why a test could pass alone and fail in a full run, and
// differ again on the next run.
//
// The schema is re-applied by db.Open, so dropping it is the cheapest honest reset. An
// empty isolated string (no database configured) is a no-op.
func Reset(pkg, isolated string) error {
	if isolated == "" {
		return nil
	}
	parsed, err := url.Parse(isolated)
	if err != nil {
		return isolationError(pkg)
	}
	name := strings.TrimPrefix(parsed.Path, "/")
	// Destructive, and ARTEX_PG_DSN is typed by a human: only ever drop a database that
	// carries this package's isolating suffix, never `artex` itself.
	if fragment := sanitize(pkg); fragment == "" || !strings.HasSuffix(name, "_"+fragment) {
		return fmt.Errorf("testdb: 拒绝清空数据库 %q；它不是 %s 的隔离测试库（库名应以 _%s 结尾）", name, pkg, fragment)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, isolated)
	if err != nil {
		// 3D000 = invalid_catalog_name: the isolated database has never been created, so
		// there is nothing stale to drop. db.Open creates it on first use.
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "3D000" {
			return nil
		}
		return err
	}
	defer conn.Close(context.Background())
	// One round trip: DDL in two statements is fine over the simple protocol.
	if _, err := conn.Exec(ctx, `DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;`); err != nil {
		return fmt.Errorf("testdb: 清空 %s 失败: %w", name, err)
	}
	return nil
}

func sanitize(input string) string {
	var result strings.Builder
	for _, char := range strings.ToLower(input) {
		switch {
		case char >= 'a' && char <= 'z', char >= '0' && char <= '9':
			result.WriteRune(char)
		default:
			result.WriteByte('_')
		}
	}
	return strings.Trim(result.String(), "_")
}
