//go:build windows

package semgrep

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

// taskkillPath returns the absolute taskkill.exe under %SystemRoot%\System32. Resolving
// it through PATH would let a directory in PATH (or a malicious PATH entry) stand in
// for the system utility; PATH is only used when SystemRoot is unavailable.
func taskkillPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return "taskkill"
	}
	return filepath.Join(root, "System32", "taskkill.exe")
}

// configureProcessGroup is a no-op on Windows: there is no process-group id to set,
// and the tree is taken down by parent pid instead (see killProcessTree).
func configureProcessGroup(cmd *exec.Cmd) {}

// killProcessTree kills the CLI and everything it spawned.
//
// The scan is `python -c bootstrap`, which forks semgrep-core. exec.CommandContext's
// default cancellation calls TerminateProcess on the Python process only, leaving
// semgrep-core alive — it keeps a handle on the source directory, which is what makes a
// later RemoveAll (task delete / archive) fail with "being used by another process".
//
// taskkill /T walks the parent/child chain, which is the only mechanism available
// without creating the process inside a Job Object (a Job would have to be assigned
// before the child starts, i.e. a suspended-start dance Windows makes awkward from Go).
// Failure here is not fatal: WaitDelay still bounds the wait, and the direct child is
// killed as a fallback.
func killProcessTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	pid := cmd.Process.Pid
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Ignore the error: "no such process" is the common case when the CLI already
	// exited on its own before the deadline.
	_ = exec.CommandContext(ctx, taskkillPath(), "/F", "/T", "/PID", strconv.Itoa(pid)).Run()
	_ = cmd.Process.Kill()
	return nil
}
