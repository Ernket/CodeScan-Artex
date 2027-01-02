//go:build !windows

package semgrep

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestHiddenEnvTargetsResolvesSymlinkRoot: filepath.WalkDir does not descend into a
// symlinked root; hiddenEnvTargets must resolve it and still return paths under the
// caller's srcRoot.
func TestHiddenEnvTargetsResolvesSymlinkRoot(t *testing.T) {
	realRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(realRoot, ".env"), []byte("A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "src-link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlink not supported here: %v", err)
	}
	targets, _ := hiddenEnvTargets(context.Background(), link, Defaults().MaxTargetBytes)
	if len(targets) != 1 {
		t.Fatalf("targets = %v, want 1", targets)
	}
	rel, err := filepath.Rel(link, targets[0])
	if err != nil || filepath.ToSlash(rel) != ".env" {
		t.Fatalf("target = %q (rel=%q, err=%v), want .env under link", targets[0], rel, err)
	}
	if _, err := os.Stat(targets[0]); err != nil {
		t.Fatalf("target not accessible: %v", err)
	}
}

// TestInspectRulesDirRejectsSymlinkRule: a symlink named *.yml must be rejected even
// when its target is a valid rule file outside the rules directory.
func TestInspectRulesDirRejectsSymlinkRule(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "real.yml")
	if err := os.WriteFile(outside, []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "link.yml")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink not supported here: %v", err)
	}
	if _, _, err := InspectRulesDir(dir); err == nil || !strings.Contains(err.Error(), "不是普通文件") {
		t.Fatalf("symlink rule file should be rejected, got %v", err)
	}
}

// TestInspectRulesDirRejectsSymlinkDir: a symlinked subdirectory must be rejected
// explicitly rather than silently skipped (WalkDir does not follow symlinks), matching
// the rejection of symlinked rule files.
func TestInspectRulesDirRejectsSymlinkDir(t *testing.T) {
	realDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(realDir, "r.yml"),
		[]byte("rules:\n  - id: audit.x\n    metadata:\n      subcategory: x\n      confidence: HIGH\n      audit-hint: h\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(realDir, link); err != nil {
		t.Skipf("symlink not supported here: %v", err)
	}
	if _, _, err := InspectRulesDir(dir); err == nil || !strings.Contains(err.Error(), "符号链接") {
		t.Fatalf("symlink rule directory should be rejected, got %v", err)
	}
}

// TestInspectRulesDirRejectsFIFOWithoutBlocking: reading a FIFO named *.yml would block
// forever; Lstat must reject it before any ReadFile.
func TestInspectRulesDirRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.yml")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo not supported here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := InspectRulesDir(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "不是普通文件") {
			t.Fatalf("FIFO rule file should be rejected, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("InspectRulesDir blocked on a FIFO rule file")
	}
}
