package srcindex

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRenameWithRetry pins the Windows-safe atomic write behaviour: a rename that
// fails because a concurrent reader still holds INDEX.md open is retried a bounded
// number of times instead of failing the rebuild.
func TestRenameWithRetry(t *testing.T) {
	t.Run("retries until success", func(t *testing.T) {
		attempts := 0
		err := renameWithRetryUsing(func(_, _ string) error {
			attempts++
			if attempts < 3 {
				return errors.New("Access is denied")
			}
			return nil
		}, "old", "new", 5, time.Millisecond)
		if err != nil {
			t.Fatalf("rename should succeed on third attempt: %v", err)
		}
		if attempts != 3 {
			t.Fatalf("attempts=%d want 3", attempts)
		}
	})

	t.Run("gives up after attempts", func(t *testing.T) {
		attempts := 0
		boom := errors.New("sharing violation")
		err := renameWithRetryUsing(func(_, _ string) error {
			attempts++
			return boom
		}, "old", "new", 4, time.Millisecond)
		if !errors.Is(err, boom) {
			t.Fatalf("err=%v want %v", err, boom)
		}
		if attempts != 4 {
			t.Fatalf("attempts=%d want 4", attempts)
		}
	})

	t.Run("zero attempts treated as one", func(t *testing.T) {
		attempts := 0
		err := renameWithRetryUsing(func(_, _ string) error {
			attempts++
			return errors.New("fail")
		}, "old", "new", 0, time.Millisecond)
		if err == nil || attempts != 1 {
			t.Fatalf("attempts=%d err=%v, want 1 attempt and error", attempts, err)
		}
	})

	t.Run("real rename replaces existing file", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "new.tmp")
		dst := filepath.Join(dir, "INDEX.md")
		if err := os.WriteFile(src, []byte("new content"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("old content"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := renameWithRetry(src, dst); err != nil {
			t.Fatalf("renameWithRetry: %v", err)
		}
		b, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != "new content" {
			t.Fatalf("dst content = %q", b)
		}
	})
}
