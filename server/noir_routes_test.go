package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveNoirBinAcceptsDirectory(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "noir.exe")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveNoirBin(dir); got != bin {
		t.Fatalf("resolveNoirBin(dir) = %q, want %q", got, bin)
	}
	if got := resolveNoirBin(bin); got != bin {
		t.Fatalf("resolveNoirBin(file) = %q, want %q", got, bin)
	}
}

func TestResolveNoirBinKeepsMissingPathForTheError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-noir")
	if got := resolveNoirBin(missing); got != missing {
		t.Fatalf("resolveNoirBin(missing) = %q, want the path so exec reports it", got)
	}
}

func TestNoirFingerprintChangesWithBinary(t *testing.T) {
	if got := noirFingerprint(""); got != "off" {
		t.Fatalf("disabled fingerprint = %q, want off", got)
	}
	bin := filepath.Join(t.TempDir(), "noir.exe")
	if err := os.WriteFile(bin, []byte("one"), 0o755); err != nil {
		t.Fatal(err)
	}
	first := noirFingerprint(bin)
	if err := os.WriteFile(bin, []byte("one-two"), 0o755); err != nil { // size changes
		t.Fatal(err)
	}
	second := noirFingerprint(bin)
	if first == second {
		t.Fatalf("fingerprint did not change after the binary changed: %q", first)
	}
}
