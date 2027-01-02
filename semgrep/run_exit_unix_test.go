//go:build !windows

package semgrep

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRunSignalExitIsFailure: a CLI killed by a Unix signal reports exit code -1 from
// os/exec; that must be treated as a failure (not as "<= 1 = usable").
func TestRunSignalExitIsFailure(t *testing.T) {
	stub := buildRunStub(t)
	rules := t.TempDir()
	if err := os.WriteFile(filepath.Join(rules, "x.yml"), []byte(validTestRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	writeMode(t, src, "signal")
	_, err := Run(context.Background(), src, Options{Bin: stub, Rules: rules, Timeout: 15 * time.Second})
	var ec *ExitCodeError
	if !errors.As(err, &ec) || ec.Code != -1 {
		t.Fatalf("Run signal err = %v, want ExitCodeError with Code -1", err)
	}
}
