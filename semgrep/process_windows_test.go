//go:build windows

package semgrep

import (
	"path/filepath"
	"testing"
)

func TestTaskkillPathUsesSystemRoot(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	want := filepath.Join(`C:\Windows`, "System32", "taskkill.exe")
	if got := taskkillPath(); got != want {
		t.Fatalf("taskkillPath = %q, want %q", got, want)
	}
	t.Setenv("SystemRoot", "")
	if got := taskkillPath(); got != "taskkill" {
		t.Fatalf("taskkillPath without SystemRoot = %q, want taskkill", got)
	}
}
