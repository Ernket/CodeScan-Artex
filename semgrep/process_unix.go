//go:build !windows

package semgrep

import (
	"os/exec"
	"syscall"
)

// configureProcessGroup puts the CLI into its own process group.
//
// The scan is `python -c bootstrap`, which forks semgrep-core. exec.CommandContext's
// default cancellation signals the direct child only, so a timeout would leave
// semgrep-core running (burning CPU, holding the source tree open). With Setpgid the
// group id equals the child's pid, and a single kill(-pid) takes the whole tree down.
func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessTree kills the process group started by configureProcessGroup, falling
// back to the direct child if the group is already gone.
func killProcessTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
