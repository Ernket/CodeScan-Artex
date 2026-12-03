package testdb

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsolate(t *testing.T) {
	for _, test := range []struct {
		name, dsn, want  string
		config, rejected bool
	}{
		{name: "unconfigured"},
		{name: "package suffix", dsn: "postgres://test@localhost/base?sslmode=disable", want: "postgres://test@localhost/base_db?sslmode=disable"},
		{name: "config fallback", config: true, rejected: true},
		{name: "keyword DSN", dsn: "host=localhost password=private-test-value", rejected: true},
		{name: "query database override", dsn: "postgres://test@localhost/base?dbname=external", rejected: true},
		{name: "identifier truncated by postgres", dsn: "postgres://test@localhost/" + strings.Repeat("a", 63), rejected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if test.config {
				if err := os.WriteFile(path, []byte(`{"database":{"host":"localhost","user":"test"}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("ARTEX_CONFIG", path)
			t.Setenv("ARTEX_PG_DSN", test.dsn)
			result, err := Isolate("db")
			if test.rejected {
				if err == nil || result != "" || os.Getenv("ARTEX_PG_DSN") != test.dsn || strings.Contains(err.Error(), "private-test-value") {
					t.Fatalf("expected safe rejection: result %q, error %v", result, err)
				}
				return
			}
			if err != nil || result != test.want || os.Getenv("ARTEX_PG_DSN") != test.want {
				t.Fatalf("expected result and environment %q: result %q, error %v", test.want, result, err)
			}
		})
	}
}
