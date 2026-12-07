package sourcehistory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowBounds(t *testing.T) {
	from, to, err := (Window{From: "2026-11-01", To: "2026-11-01"}).Bounds()
	if err != nil || to.Sub(from).Hours() != 24 || from.Location().String() != "UTC" {
		t.Fatalf("bounds: %v %v %v", from, to, err)
	}
	for _, window := range []Window{
		{From: "2026-11-02", To: "2026-11-01"}, {From: "2026-01-01", To: "2026-04-01"},
		{From: "2026-11-31", To: "2026-12-01"}, {From: "2026-11-01"},
	} {
		if _, _, err := window.Bounds(); err == nil {
			t.Errorf("accepted invalid window: %+v", window)
		}
	}
}

func TestVerifyImpactRequiresPinnedSourceAndDefaultsToUnknown(t *testing.T) {
	root := t.TempDir()
	head, parent, absent := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	for _, dir := range []string{"source", filepath.Join(Dir, "snapshots", parent)} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	manifest := Manifest{RepoURL: "https://github.com/o/r", Head: head,
		Commits: []Commit{{SHA: head, Parent: parent}}, Tags: []Tag{{Name: "v2", SHA: head}, {Name: "v1", SHA: absent}},
		Snapshots: map[string]bool{head: true, parent: true},
	}
	observed := Location{SHA: parent, Path: "main.go", Line: 3}
	after := Location{SHA: head, Path: "main.go", Line: 3}
	input := Impact{Observed: observed, Fixed: &after, Versions: []Version{{Tag: "v2", Status: "fixed", Evidence: &after}}}
	verified, err := manifest.VerifyImpact(root, input)
	if err != nil || verified.RepoURL != manifest.RepoURL || len(verified.Versions) != 2 || verified.Versions[1].Status != "unknown" || verified.Versions[0].SHA != head {
		t.Fatalf("verified: %+v err=%v", verified, err)
	}
	input.Versions[0].Evidence = &observed
	if _, err := manifest.VerifyImpact(root, input); err == nil {
		t.Fatal("accepted a version decision with evidence from a different commit")
	}
	input.Versions = nil
	input.Observed.Path = "../main.go"
	if _, err := manifest.VerifyImpact(root, input); err == nil {
		t.Fatal("accepted a path outside the snapshot")
	}
	input.Observed = observed
	input.Observed.Line = 4
	if _, err := manifest.VerifyImpact(root, input); err == nil {
		t.Fatal("accepted an out-of-bounds line")
	}
}
