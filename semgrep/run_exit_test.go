package semgrep

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// buildRunStub compiles a tiny standalone fake semgrep used to exercise Run's exit-code,
// timeout/cancel, output and child-env handling without a real Python installation.
func buildRunStub(t *testing.T) string {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH; skipping fake-semgrep exit tests")
	}
	base := t.TempDir()
	probeDir := filepath.Join(base, "probe")
	if err := os.MkdirAll(probeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(probeDir, "go.mod"), []byte("module runstub\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	exe, _ := os.Executable()
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "--version" {
		f, _ := os.OpenFile(filepath.Join(filepath.Dir(exe), "version-count"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if f != nil {
			f.WriteString(os.Getenv("SEMGREP_SETTINGS_FILE") + "\n")
			f.Close()
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "version-long")); err == nil {
			os.Stdout.WriteString(strings.Repeat("v", 100000) + "\n")
			return
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(exe), "version-fail")); err == nil {
			os.Exit(1)
		}
		os.Stdout.WriteString("9.9.9-test\n")
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		os.Exit(3)
	}
	out := ""
	for i, a := range os.Args {
		if a == "--output" && i+1 < len(os.Args) {
			out = os.Args[i+1]
		}
	}
	modeBytes, _ := os.ReadFile("_mode")
	mode := strings.TrimSpace(string(modeBytes))
	if mode == "" {
		mode = "ok"
	}
	writeJSON := func(msg string) {
		doc := map[string]any{
			"results": []map[string]any{{
				"check_id": "audit.stub.ran",
				"path":     "a.php",
				"start":    map[string]int{"line": 1},
				"extra":    map[string]any{"message": msg, "severity": "ERROR"},
			}},
			"errors": []any{},
			"paths":  map[string]any{"scanned": []string{"a.php"}},
		}
		b, _ := json.Marshal(doc)
		os.WriteFile(out, b, 0o644)
	}
	switch mode {
	case "exit1-good":
		writeJSON("exit1 good")
		os.Exit(1)
	case "exit1-empty":
		os.Stderr.WriteString("boom stderr")
		os.Exit(1)
	case "exit1-badjson":
		os.WriteFile(out, []byte("{not json"), 0o644)
		os.Stderr.WriteString("bad json stderr")
		os.Exit(1)
	case "exit2":
		os.Stderr.WriteString("fatal stderr")
		os.Exit(2)
	case "empty-ok":
		os.WriteFile(out, nil, 0o644)
		os.Exit(0)
	case "sleep":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "signal":
		if p, err := os.FindProcess(os.Getpid()); err == nil {
			_ = p.Kill()
		}
		time.Sleep(2 * time.Second)
		os.Exit(0)
	case "capture-settings":
		writeJSON(os.Getenv("SEMGREP_SETTINGS_FILE") + "|" + os.Getenv("ARTEX_PG_DSN"))
	default:
		writeJSON("ok")
	}
}
`
	if err := os.WriteFile(filepath.Join(probeDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	stub := filepath.Join(base, "semgrep")
	if runtime.GOOS == "windows" {
		stub += ".exe"
	}
	build := exec.Command(goTool, "build", "-o", stub, ".")
	build.Dir = probeDir
	build.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOPROXY=off")
	if out, berr := build.CombinedOutput(); berr != nil {
		t.Fatalf("build fake semgrep: %v\n%s", berr, out)
	}
	return stub
}

func writeMode(t *testing.T, dir, mode string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "_mode"), []byte(mode), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunExitCodesOutputAndCancellation(t *testing.T) {
	stub := buildRunStub(t)
	rules := t.TempDir()
	if err := os.WriteFile(filepath.Join(rules, "x.yml"), []byte(validTestRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_PG_DSN", "postgres://secret-must-not-leak")

	cases := []struct {
		mode    string
		wantErr func(error) bool
		wantOK  bool
	}{
		{"ok", nil, true},
		{"exit1-good", nil, true},
		{"exit1-empty", func(e error) bool { return errors.Is(e, ErrEmptyOutput) }, false},
		{"exit1-badjson", func(e error) bool { return errors.Is(e, ErrParseOutput) }, false},
		{"exit2", func(e error) bool {
			var ec *ExitCodeError
			return errors.As(e, &ec) && ec.Code == 2
		}, false},
		{"empty-ok", func(e error) bool { return errors.Is(e, ErrEmptyOutput) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			src := t.TempDir()
			writeMode(t, src, tc.mode)
			res, err := Run(context.Background(), src, Options{
				Bin: stub, Rules: rules, Timeout: 15 * time.Second,
			})
			if tc.wantOK {
				if err != nil {
					t.Fatalf("Run(%s) error: %v", tc.mode, err)
				}
				if len(res.Leads) != 1 || res.Version != "9.9.9-test" {
					t.Fatalf("Run(%s) result: %+v", tc.mode, res)
				}
				return
			}
			if err == nil || !tc.wantErr(err) {
				t.Fatalf("Run(%s) err = %v, want matching failure", tc.mode, err)
			}
		})
	}

	// Timeout: a hung engine is a failure, not an empty success.
	t.Run("timeout", func(t *testing.T) {
		src := t.TempDir()
		writeMode(t, src, "sleep")
		start := time.Now()
		_, err := Run(context.Background(), src, Options{
			Bin: stub, Rules: rules, Timeout: 300 * time.Millisecond,
		})
		if !errors.Is(err, ErrTimeout) {
			t.Fatalf("timeout err = %v, want ErrTimeout", err)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("timeout took too long: %s", time.Since(start))
		}
	})

	// Cancellation: distinguish canceled from timeout.
	t.Run("cancel", func(t *testing.T) {
		src := t.TempDir()
		writeMode(t, src, "sleep")
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(250 * time.Millisecond)
			cancel()
		}()
		_, err := Run(ctx, src, Options{Bin: stub, Rules: rules, Timeout: 15 * time.Second})
		if !errors.Is(err, ErrCanceled) {
			t.Fatalf("cancel err = %v, want ErrCanceled", err)
		}
	})

	// Settings file reaches the child and host secrets do not.
	t.Run("settings-env", func(t *testing.T) {
		src := t.TempDir()
		writeMode(t, src, "capture-settings")
		settings := filepath.Join(t.TempDir(), "settings.yml")
		res, err := Run(context.Background(), src, Options{
			Bin: stub, Rules: rules, Timeout: 15 * time.Second, SettingsFile: settings,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(res.Leads) != 1 {
			t.Fatalf("leads=%d", len(res.Leads))
		}
		msg := res.Leads[0].Message
		if !strings.HasPrefix(msg, settings+"|") || strings.Contains(msg, "secret-must-not-leak") {
			t.Fatalf("child env wrong: %q", msg)
		}
	})
}

func TestVersionCachesAndPassesSettings(t *testing.T) {
	stub := buildRunStub(t)
	settings := filepath.Join(t.TempDir(), "settings.yml")
	// Reset cache for this stub path (unique temp dir anyway).
	r := Runner{Bin: stub}
	v1 := Version(context.Background(), r, settings)
	if v1 != "9.9.9-test" {
		t.Fatalf("Version = %q", v1)
	}
	v2 := Version(context.Background(), r, settings)
	if v2 != v1 {
		t.Fatalf("cached Version = %q, want %q", v2, v1)
	}
	// Even an already-expired context returns the cached value.
	dead, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if v := Version(dead, r, settings); v != v1 {
		t.Fatalf("expired-context Version = %q, want cached %q", v, v1)
	}
	count, err := os.ReadFile(filepath.Join(filepath.Dir(stub), "version-count"))
	if err != nil {
		t.Fatalf("version-count missing: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(count)), "\n")
	if len(lines) != 1 {
		t.Fatalf("--version invoked %d times, want 1 (cache miss only): %v", len(lines), lines)
	}
	if lines[0] != settings {
		t.Fatalf("--version child settings file = %q, want %q", lines[0], settings)
	}
	if v, ok := CachedVersion(stub); !ok || v != v1 {
		t.Fatalf("CachedVersion = %q, %v; want %q, true", v, ok, v1)
	}
}

// TestVersionOutputIsBounded: a hostile/broken executable printing megabytes on
// --version must not make the server buffer it all.
func TestVersionOutputIsBounded(t *testing.T) {
	stub := buildRunStub(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(stub), "version-long"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	v := Version(context.Background(), Runner{Bin: stub}, "")
	if v == "" {
		t.Fatal("Version returned empty for long output")
	}
	if len(v) > maxVersionOutputBytes {
		t.Fatalf("Version output not bounded: %d bytes > %d", len(v), maxVersionOutputBytes)
	}
}

// TestRunNilContext: Run must tolerate a nil context instead of panicking.
func TestRunNilContext(t *testing.T) {
	stub := buildRunStub(t)
	rules := t.TempDir()
	if err := os.WriteFile(filepath.Join(rules, "x.yml"), []byte(validTestRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	//nolint:staticcheck // deliberately passing nil context to test the fallback
	res, err := Run(nil, src, Options{Bin: stub, Rules: rules, Timeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("Run(nil ctx): %v", err)
	}
	if len(res.Leads) != 1 {
		t.Fatalf("leads=%d", len(res.Leads))
	}
}

// TestRunRelativeBinResolvedAgainstServerCwd: an explicit relative bin must be
// absolutised against the server's working directory, never resolved against cmd.Dir
// (the audited source root) where an uploaded same-named file could hijack it.
func TestRunRelativeBinResolvedAgainstServerCwd(t *testing.T) {
	stub := buildRunStub(t)
	base := t.TempDir()
	relDir := filepath.Join(base, "relbin")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatal(err)
	}
	name := "semgrep"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	good := filepath.Join(relDir, name)
	data, err := os.ReadFile(stub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, data, 0o755); err != nil {
		t.Fatal(err)
	}
	rules := t.TempDir()
	if err := os.WriteFile(filepath.Join(rules, "x.yml"), []byte(validTestRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	// Decoy at the same relative path inside the source root: if the relative bin
	// leaked into cmd.Dir, this would run (and fail) instead of the configured copy.
	src := t.TempDir()
	decoyDir := filepath.Join(src, "relbin")
	if err := os.MkdirAll(decoyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoyDir, name), []byte("#!/bin/sh\nexit 42\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	relBin := filepath.Join("relbin", name)
	r, err := ResolveRunner(relBin)
	if err != nil {
		t.Fatalf("ResolveRunner(%q): %v", relBin, err)
	}
	if !filepath.IsAbs(r.Bin) {
		t.Fatalf("ResolveRunner returned relative bin %q", r.Bin)
	}
	res, err := Run(context.Background(), src, Options{Bin: relBin, Rules: rules, Timeout: 15 * time.Second})
	if err != nil {
		t.Fatalf("Run with relative bin: %v", err)
	}
	if len(res.Leads) != 1 {
		t.Fatalf("leads=%d", len(res.Leads))
	}
}

func TestExitCodeUsable(t *testing.T) {
	cases := map[int]bool{0: true, 1: true, -1: false, 2: false, 137: false}
	for code, want := range cases {
		if got := exitCodeUsable(code); got != want {
			t.Errorf("exitCodeUsable(%d) = %v, want %v", code, got, want)
		}
	}
}

func TestOpenScanOutputLimits(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openScanOutput(empty, 10); !errors.Is(err, ErrEmptyOutput) {
		t.Fatalf("empty output err = %v, want ErrEmptyOutput", err)
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte("0123456789abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := openScanOutput(big, 10); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("oversized output err = %v, want ErrOutputTooLarge", err)
	}
	f, err := openScanOutput(big, 100)
	if err != nil {
		t.Fatalf("within-limit output: %v", err)
	}
	_ = f.Close()
}

func TestStderrTailKeepsTailAndBoundsMemory(t *testing.T) {
	var b stderrTail
	b.max = 16
	_, _ = b.Write([]byte("0123456789abcdef"))
	_, _ = b.Write([]byte("XYZ"))
	if got := b.String(); got != "3456789abcdefXYZ" {
		t.Fatalf("tail = %q", got)
	}
	_, _ = b.Write([]byte(strings.Repeat("z", 100)))
	if got := b.String(); len(got) != 16 || !strings.HasSuffix(got, "zzzz") {
		t.Fatalf("bounded tail wrong: %q (%d)", got, len(got))
	}
}
