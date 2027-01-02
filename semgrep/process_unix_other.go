//go:build !windows && !linux

package semgrep

import "syscall"

// newUnixSysProcAttr puts the CLI into its own process group so killProcessTree can
// take down the whole group. Pdeathsig is Linux-only and not available here.
func newUnixSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
