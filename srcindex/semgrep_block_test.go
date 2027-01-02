package srcindex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/semgrep"
)

// TestSemgrepBlockMarkersStayInSync: srcindex duplicates the marker literals to stay
// independent of the scanner package; this guards against the two drifting apart.
func TestSemgrepBlockMarkersStayInSync(t *testing.T) {
	if semgrepBlockStart != semgrep.IndexMarkStart || semgrepBlockEnd != semgrep.IndexMarkEnd {
		t.Fatalf("srcindex markers (%q/%q) != semgrep markers (%q/%q)",
			semgrepBlockStart, semgrepBlockEnd, semgrep.IndexMarkStart, semgrep.IndexMarkEnd)
	}
}

// TestIndexPreservesSemgrepBlock pins P0-5: rebuilding the map must carry the semgrep
// leads block forward instead of wiping it (which made the agent blind to leads.txt).
func TestIndexPreservesSemgrepBlock(t *testing.T) {
	srcRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcRoot, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	block := semgrep.IndexMarkStart + "\n## 静态扫描线索（Semgrep）\n\n- 命中：共 3 条\n" + semgrep.IndexMarkEnd + "\n"
	oldDoc := "# 源码索引（旧）\n\n旧内容应被新地图替换。\n\n" + block
	indexPath := filepath.Join(outDir, IndexFile)
	if err := os.WriteFile(indexPath, []byte(oldDoc), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := Index(srcRoot, outDir, Defaults()); err != nil {
		t.Fatalf("Index: %v", err)
	}
	b, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	if strings.Contains(doc, "旧内容应被新地图替换") {
		t.Fatal("old map body survived the rebuild")
	}
	if !strings.Contains(doc, "# 源码索引（候选面清单）") {
		t.Fatal("new map body missing")
	}
	if n := strings.Count(doc, semgrep.IndexMarkStart); n != 1 {
		t.Fatalf("start marker appears %d times, want 1\n%s", n, doc)
	}
	if n := strings.Count(doc, semgrep.IndexMarkEnd); n != 1 {
		t.Fatalf("end marker appears %d times, want 1\n%s", n, doc)
	}
	if !strings.Contains(doc, "命中：共 3 条") {
		t.Fatalf("semgrep block content lost:\n%s", doc)
	}
	// Atomic write leaves no temp files behind.
	ents, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".index-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// TestIndexWithoutExistingBlockWritesCleanDoc: a fresh build has no block and no
// malformed markers copied from a damaged file.
func TestIndexWithoutExistingBlockWritesCleanDoc(t *testing.T) {
	srcRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcRoot, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	indexPath := filepath.Join(outDir, IndexFile)
	// Start marker without an end marker must not be carried forward.
	if err := os.WriteFile(indexPath, []byte("# old\n"+semgrep.IndexMarkStart+"\ntruncated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Index(srcRoot, outDir, Defaults()); err != nil {
		t.Fatalf("Index: %v", err)
	}
	b, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), semgrep.IndexMarkStart) {
		t.Fatalf("malformed marker was carried forward:\n%s", b)
	}
}
