//go:build windows

package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A Windows handle opened without FILE_SHARE_DELETE makes the directory rename
// fail. Deletion must then leave the active version and every source file
// untouched, instead of removing some files and rolling back only the database.
func TestDeleteTaskVersionWindowsLockKeepsActiveVersionIntact(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"a.txt":     "keep-a",
		"sub/b.txt": "keep-b",
	})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	sourceDir := env.versionSourcePath(v1.ID)
	lockedPath := filepath.Join(sourceDir, "sub", "b.txt")
	ptr, err := syscall.UTF16PtrFromString(lockedPath)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(ptr, syscall.GENERIC_READ, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("lock source file: %v", err)
	}
	locked := true
	defer func() {
		if locked {
			_ = syscall.CloseHandle(h)
		}
	}()

	resp := env.deleteVersion(v1.ID, versionAdmin)
	if resp.Code != http.StatusInternalServerError || !strings.Contains(resp.Body.String(), "移出版本源码失败") {
		t.Fatalf("delete with locked source should fail cleanly: code=%d body=%s", resp.Code, resp.Body.String())
	}
	for _, rel := range []string{"a.txt", "sub/b.txt"} {
		if _, err := os.Stat(filepath.Join(sourceDir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("failed delete removed source file %s: %v", rel, err)
		}
	}
	row, err := env.pg.GetTaskVersion(context.Background(), env.taskRow.ID, v1.ID)
	if err != nil || row == nil || row.SourcePurged || row.InUse {
		t.Fatalf("failed delete did not roll back cleanly: row=%+v err=%v", row, err)
	}

	if err := syscall.CloseHandle(h); err != nil {
		t.Fatal(err)
	}
	locked = false
	retry := env.deleteVersion(v1.ID, versionAdmin)
	if retry.Code != http.StatusOK {
		t.Fatalf("delete after unlocking failed: code=%d body=%s", retry.Code, retry.Body.String())
	}
	if gone, _ := env.pg.GetTaskVersion(context.Background(), env.taskRow.ID, v1.ID); gone != nil {
		t.Fatalf("version still active after successful delete: %+v", gone)
	}
	versionDir := filepath.Dir(sourceDir)
	if _, err := os.Stat(versionDir); !os.IsNotExist(err) {
		t.Fatalf("canonical version directory still exists after delete: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(versionDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".ver_") {
			t.Fatalf("detached trash directory was not reclaimed: %s", entry.Name())
		}
	}
}
