package server

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCountExpectedRoutesDistinguishesMissingFromEmpty pins the difference between "the file
// is gone" and "the file lists no interfaces". Both used to return 0, so a deleted routes.txt
// was persisted as `routes_expected=0, complete=true` — a denominator of zero with an exact
// marker, which tells the coverage gate there is nothing left to cover. The caller now
// rebuilds instead, and only an existing file can report zero.
func TestCountExpectedRoutesDistinguishesMissingFromEmpty(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "routes.txt")
	if n, ok := countExpectedRoutes(missing); ok || n != 0 {
		t.Fatalf("countExpectedRoutes(missing) = (%d, %v), want (0, false)", n, ok)
	}

	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, ok := countExpectedRoutes(empty); !ok || n != 0 {
		t.Fatalf("countExpectedRoutes(empty) = (%d, %v), want (0, true)", n, ok)
	}

	// Duplicates collapse and placeholders / MOUNT rows do not count, exactly as in
	// srcindex.ExpectedRoutes — this is the same denominator the index reports.
	real := filepath.Join(dir, "real.txt")
	body := "GET\t/users\tf:1\tphp\nGET\t/users\tf:9\tphp\nPOST\t/users\tf:2\tphp\n" +
		"MOUNT\t/api\tf:3\tjs\nGET\t(见注解/类级前缀)\tf:4\tspring\n"
	if err := os.WriteFile(real, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if n, ok := countExpectedRoutes(real); !ok || n != 2 {
		t.Fatalf("countExpectedRoutes(real) = (%d, %v), want (2, true)", n, ok)
	}
}
