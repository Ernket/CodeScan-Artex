// Package testdb isolates PostgreSQL tests in a database named <base>_<pkg>.
package testdb

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5"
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
