//go:build linux

package semgrep

import "syscall"

// newUnixSysProcAttr puts the CLI into its own process group and asks the kernel to
// kill it if the server process dies abruptly (crash/kill/self-update), so a shutdown
// cannot leave an orphan semgrep holding the source tree open.
//
// Pdeathsig only exists on Linux; macOS and the BSDs use process_unix_other.go.
func newUnixSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
