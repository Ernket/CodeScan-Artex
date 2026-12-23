package greptool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

var fakeRGBin string

// TestMain builds the tiny fake rg helper (testdata/fakerg) once. Tests that
// exercise the ripgrep path inject its path as the resolver; no test ever
// invokes a real rg binary or npm.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "greptool-fakerg-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "greptool tests: create temp dir:", err)
		os.Exit(1)
	}
	name := "fakerg"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	fakeRGBin = filepath.Join(dir, name)
	build := exec.Command("go", "build", "-o", fakeRGBin, "./testdata/fakerg")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "greptool tests: build fake rg: %v\n%s\n", err, out)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func noRipgrep(context.Context) string { return "" }

func fakeResolver(t *testing.T) func(context.Context) string {
	t.Helper()
	return func(context.Context) string { return fakeRGBin }
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runGrep(t *testing.T, tool actool.CoreTool, wd string, in map[string]any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := actool.ValidateInput(tool.InputSchema(), raw); err != nil {
		t.Fatalf("schema rejected test input: %v", err)
	}
	res, err := tool.Call(context.Background(), raw, &actool.ToolContext{WorkingDir: wd})
	if err != nil {
		t.Fatalf("Grep call failed: %v", err)
	}
	return res
}

func TestGrepPathConfinement(t *testing.T) {
	root := t.TempDir()
	taskDir := filepath.Join(root, "tasks", "7")
	sourceDir := filepath.Join(taskDir, "source")
	runDir := filepath.Join(taskDir, "i3")
	sibling := filepath.Join(root, "tasks", "8", "source")
	outside := filepath.Join(root, "secret")
	writeTestFile(t, filepath.Join(sourceDir, "a.go"), "needleAllowed\n")
	writeTestFile(t, filepath.Join(runDir, "local.txt"), "needleLocal\n")
	writeTestFile(t, filepath.Join(sibling, "b.go"), "needleSibling\n")
	writeTestFile(t, filepath.Join(outside, "secret.txt"), "needleSecret\n")

	tool := newTool(Options{AllowedRoots: []string{taskDir}, ResolveRipgrep: noRipgrep})
	ok := runGrep(t, tool, runDir, map[string]any{"pattern": "needleAllowed", "path": "../source"})
	if ok.IsError || !strings.Contains(ok.Flatten(), "a.go") {
		t.Fatalf("in-scope relative path should work: err=%v out=%q", ok.IsError, ok.Flatten())
	}
	ok = runGrep(t, tool, runDir, map[string]any{"pattern": "needleAllowed", "path": sourceDir})
	if ok.IsError || !strings.Contains(ok.Flatten(), "a.go") {
		t.Fatalf("in-scope absolute path should work: err=%v out=%q", ok.IsError, ok.Flatten())
	}
	ok = runGrep(t, tool, runDir, map[string]any{"pattern": "needleAllowed", "path": "../source/a.go", "output_mode": "content"})
	if ok.IsError || !strings.Contains(ok.Flatten(), "needleAllowed") {
		t.Fatalf("in-scope single file should work: err=%v out=%q", ok.IsError, ok.Flatten())
	}
	ok = runGrep(t, tool, runDir, map[string]any{"pattern": "needleLocal"})
	if ok.IsError || !strings.Contains(ok.Flatten(), "local.txt") {
		t.Fatalf("default working directory search should work: err=%v out=%q", ok.IsError, ok.Flatten())
	}

	for name, in := range map[string]map[string]any{
		"dotdot-to-sibling":   {"pattern": "needleSibling", "path": "../../8/source"},
		"absolute-sibling":    {"pattern": "needleSibling", "path": sibling},
		"absolute-outside":    {"pattern": "needleSecret", "path": outside},
		"tasks-parent":        {"pattern": "needleSecret", "path": "../.."},
		"nonexistent-outside": {"pattern": "x", "path": filepath.Join(outside, "missing")},
	} {
		res := runGrep(t, tool, runDir, in)
		if !res.IsError || !strings.Contains(res.Flatten(), "outside the allowed search roots") {
			t.Fatalf("%s: want outside-roots denial, got err=%v out=%q", name, res.IsError, res.Flatten())
		}
		if strings.Contains(res.Flatten(), "needleSecret") || strings.Contains(res.Flatten(), "needleSibling") {
			t.Fatalf("%s: leaked out-of-scope content: %q", name, res.Flatten())
		}
	}

	// The default no-root constructor is confined to its working directory.
	wdOnly := newTool(Options{ResolveRipgrep: noRipgrep})
	res := runGrep(t, wdOnly, runDir, map[string]any{"pattern": "needleAllowed", "path": "../source"})
	if !res.IsError || !strings.Contains(res.Flatten(), "outside the allowed search roots") {
		t.Fatalf("working-directory-only default should reject parent path: err=%v out=%q", res.IsError, res.Flatten())
	}
}

func TestGrepRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	taskDir := filepath.Join(root, "tasks", "7")
	sourceDir := filepath.Join(taskDir, "source")
	outside := filepath.Join(root, "outside")
	writeTestFile(t, filepath.Join(sourceDir, "a.go"), "needleInside\n")
	writeTestFile(t, filepath.Join(outside, "secret.txt"), "needleOutside\n")
	if err := os.Symlink(outside, filepath.Join(sourceDir, "escape")); err != nil {
		t.Skipf("symlink not available on this host: %v", err)
	}
	tool := newTool(Options{AllowedRoots: []string{taskDir}, ResolveRipgrep: noRipgrep})
	res := runGrep(t, tool, taskDir, map[string]any{"pattern": "needleOutside", "path": "source/escape"})
	if !res.IsError || !strings.Contains(res.Flatten(), "outside the allowed search roots") {
		t.Fatalf("symlink escape should be rejected: err=%v out=%q", res.IsError, res.Flatten())
	}
	// Scanning the parent must not follow the symlink either.
	res = runGrep(t, tool, taskDir, map[string]any{"pattern": "needleOutside", "path": "source", "output_mode": "content"})
	if res.IsError || strings.Contains(res.Flatten(), "needleOutside") {
		t.Fatalf("in-tree scan must not follow escaping symlink: err=%v out=%q", res.IsError, res.Flatten())
	}
}

func TestGrepNormalFunctionalityGoFallback(t *testing.T) {
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, ResolveRipgrep: noRipgrep})

	writeTestFile(t, filepath.Join(root, "one.go"), "package main\nfunc Foo(){}\n")
	writeTestFile(t, filepath.Join(root, "two.txt"), "Foo lives\n")
	res := runGrep(t, tool, root, map[string]any{"pattern": "Foo", "glob": "*.go"})
	if res.IsError || !strings.Contains(res.Flatten(), "one.go") || strings.Contains(res.Flatten(), "two.txt") {
		t.Fatalf("glob filter: err=%v out=%q", res.IsError, res.Flatten())
	}
	res = runGrep(t, tool, root, map[string]any{"pattern": "foo", "-i": true, "type": "go", "output_mode": "content"})
	if res.IsError || !strings.Contains(res.Flatten(), "one.go:2:func Foo(){}") || strings.Contains(res.Flatten(), "two.txt") {
		t.Fatalf("type + -i + content: err=%v out=%q", res.IsError, res.Flatten())
	}
	res = runGrep(t, tool, root, map[string]any{"pattern": "lives", "type": "txt", "output_mode": "count"})
	if res.IsError || !strings.Contains(res.Flatten(), "two.txt: 1") {
		t.Fatalf("unknown type fallback + count: err=%v out=%q", res.IsError, res.Flatten())
	}

	writeTestFile(t, filepath.Join(root, "ctx.txt"), "a\nb\nMATCH\nd\ne\n")
	res = runGrep(t, tool, root, map[string]any{"pattern": "MATCH", "output_mode": "content", "-C": 1})
	out := res.Flatten()
	for _, want := range []string{"ctx.txt-2-b", "ctx.txt:3:MATCH", "ctx.txt-4-d"} {
		if !strings.Contains(out, want) {
			t.Fatalf("context output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ctx.txt-1-a") {
		t.Fatalf("-C 1 should not reach line 1:\n%s", out)
	}

	writeTestFile(t, filepath.Join(root, "multi.txt"), "start\nalpha\nbeta\nend\n")
	res = runGrep(t, tool, root, map[string]any{"pattern": "alpha.*beta", "glob": "multi.txt"})
	if strings.Contains(res.Flatten(), "multi.txt") {
		t.Fatalf("cross-line pattern should not match without multiline: %q", res.Flatten())
	}
	res = runGrep(t, tool, root, map[string]any{"pattern": "alpha.*beta", "glob": "multi.txt", "multiline": true})
	if !strings.Contains(res.Flatten(), "multi.txt") {
		t.Fatalf("multiline should match across lines: %q", res.Flatten())
	}

	bad := runGrep(t, tool, root, map[string]any{"pattern": "("})
	if !bad.IsError || !strings.Contains(bad.Flatten(), "invalid regex") {
		t.Fatalf("invalid regex should be an error result: err=%v out=%q", bad.IsError, bad.Flatten())
	}
	bad = runGrep(t, tool, root, map[string]any{"pattern": "Foo", "output_mode": "lines"})
	if !bad.IsError || !strings.Contains(bad.Flatten(), "invalid output_mode") {
		t.Fatalf("invalid output_mode should be rejected: err=%v out=%q", bad.IsError, bad.Flatten())
	}
}

func TestGrepHeadLimitOffsetAndSafetyCapGoFallback(t *testing.T) {
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, ResolveRipgrep: noRipgrep})
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		writeTestFile(t, filepath.Join(root, n+".txt"), "hit\n")
	}
	res := runGrep(t, tool, root, map[string]any{"pattern": "hit", "head_limit": 2})
	out := res.Flatten()
	if strings.Count(out, ".txt") != 2 || !strings.Contains(out, "more result") || !strings.Contains(out, "offset=2") {
		t.Fatalf("head_limit=2 should keep 2 and note the rest: %q", out)
	}
	res = runGrep(t, tool, root, map[string]any{"pattern": "hit", "head_limit": 2, "offset": 2})
	out = res.Flatten()
	if !strings.Contains(out, "c.txt") || strings.Contains(out, "a.txt") || strings.Contains(out, "b.txt") {
		t.Fatalf("offset=2 should skip a/b and show c: %q", out)
	}
	// A broad pattern that matches every line must stop at the page limit.
	var many strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&many, "line-%03d\n", i)
	}
	writeTestFile(t, filepath.Join(root, "many.log"), many.String())
	res = runGrep(t, tool, root, map[string]any{"pattern": ".*", "glob": "many.log", "output_mode": "content", "head_limit": 7})
	out = res.Flatten()
	if res.IsError || strings.Count(out, "many.log:") != 7 || !strings.Contains(out, "more result") {
		t.Fatalf("broad pattern should return exactly 7 lines + notice: err=%v out=%q", res.IsError, out)
	}
	// head_limit=0 ("all") is still capped at MaxCollectedLines.
	res = runGrep(t, tool, root, map[string]any{"pattern": ".*", "glob": "many.log", "output_mode": "content", "head_limit": 0})
	out = res.Flatten()
	if res.IsError || strings.Count(out, "many.log:") != 200 || strings.Contains(out, "more result") {
		t.Fatalf("200 results should fit under the safety cap: err=%v count=%d", res.IsError, strings.Count(out, "many.log:"))
	}
}

func TestLineCollectorSafetyCaps(t *testing.T) {
	c := &lineCollector{offset: 1, limit: 3}
	for _, line := range []string{"skip", "a", "b", "c"} {
		if !c.add(line) {
			t.Fatalf("unexpected stop on %q", line)
		}
	}
	if c.add("d") {
		t.Fatal("collector should stop once one extra result proves there are more")
	}
	if !c.more || len(c.lines) != 3 || strings.Join(c.lines, ",") != "a,b,c" {
		t.Fatalf("paging/limit wrong: %+v", c)
	}

	c = &lineCollector{limit: MaxCollectedLines}
	for i := 0; i <= MaxCollectedLines; i++ {
		if !c.add("x") {
			if i != MaxCollectedLines || !c.more || len(c.lines) != MaxCollectedLines {
				t.Fatalf("safety cap wrong at i=%d: len=%d more=%v", i, len(c.lines), c.more)
			}
			break
		}
	}
	if !c.more || len(c.lines) != MaxCollectedLines {
		t.Fatalf("limit=0-style request must still cap at %d lines: len=%d", MaxCollectedLines, len(c.lines))
	}

	c = &lineCollector{limit: 100}
	if c.add(strings.Repeat("x", MaxLineBytes+1)) || !c.truncated || len(c.lines) != 0 {
		t.Fatalf("oversized line should be rejected and mark truncation: %+v", c)
	}

	c = &lineCollector{limit: 5000}
	chunk := strings.Repeat("y", 64<<10)
	stopped := false
	for i := 0; i < 100; i++ {
		if !c.add(chunk) {
			stopped = true
			break
		}
	}
	if !stopped || !c.truncated || c.bytes > MaxOutputBytes {
		t.Fatalf("output byte cap not enforced: stopped=%v truncated=%v bytes=%d", stopped, c.truncated, c.bytes)
	}
}

func TestGrepRipgrepStreamingLimitAndPaging(t *testing.T) {
	t.Setenv("GREPTOOL_FAKE_MODE", "normal")
	t.Setenv("GREPTOOL_FAKE_OUT", "x.go\ny.go\nz.go")
	resolver := fakeResolver(t)
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, ResolveRipgrep: resolver})

	res := runGrep(t, tool, root, map[string]any{"pattern": "hit", "head_limit": 2})
	out := res.Flatten()
	if res.IsError || !strings.Contains(out, "x.go") || !strings.Contains(out, "y.go") || strings.Contains(out, "z.go") {
		t.Fatalf("rg backend head_limit should keep only 2 lines: err=%v out=%q", res.IsError, out)
	}
	if !strings.Contains(out, "more result") || !strings.Contains(out, "offset=2") {
		t.Fatalf("rg backend should report more results without draining rg: %q", out)
	}
	res = runGrep(t, tool, root, map[string]any{"pattern": "hit", "head_limit": 1, "offset": 1})
	out = res.Flatten()
	if !strings.Contains(out, "y.go") || strings.Contains(out, "x.go") || strings.Contains(out, "z.go") {
		t.Fatalf("rg backend offset paging wrong: %q", out)
	}
	res = runGrep(t, tool, root, map[string]any{"pattern": "hit"})
	out = res.Flatten()
	if res.IsError || !strings.Contains(out, "x.go") || !strings.Contains(out, "z.go") || strings.Contains(out, "more result") {
		t.Fatalf("rg backend normal result within limit should be unchanged: err=%v out=%q", res.IsError, out)
	}
}

func TestGrepRipgrepArgsAndNoConfigLeak(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	t.Setenv("GREPTOOL_FAKE_MODE", "normal")
	t.Setenv("GREPTOOL_FAKE_OUT", "x.go:1:Needle")
	t.Setenv("GREPTOOL_FAKE_ARGS_FILE", argsFile)
	t.Setenv("RIPGREP_CONFIG_PATH", filepath.Join(dir, "evil-rg.conf"))
	tool := newTool(Options{AllowedRoots: []string{dir}, ResolveRipgrep: fakeResolver(t)})
	res := runGrep(t, tool, dir, map[string]any{
		"pattern": "Needle", "-i": true, "multiline": true, "output_mode": "content",
		"-C": 1, "glob": "*.go", "type": "go",
	})
	if res.IsError || !strings.Contains(res.Flatten(), "x.go:1:Needle") {
		t.Fatalf("fake rg result should pass through: err=%v out=%q", res.IsError, res.Flatten())
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("fake rg did not record args: %v", err)
	}
	got := string(raw)
	for _, want := range []string{"--color\nnever", "-i", "-U", "--multiline-dotall", "--no-heading", "-n", "-B\n1", "-A\n1", "--glob\n*.go", "--type\ngo", "-e\nNeedle", "--\n.", "RIPGREP_CONFIG_PATH=\n"} {
		if !strings.Contains(got, want) {
			t.Fatalf("rg args missing %q in:\n%s", want, got)
		}
	}
}

func TestGrepRipgrepStopsEarlyOnFullPage(t *testing.T) {
	t.Setenv("GREPTOOL_FAKE_MODE", "flood")
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, Timeout: 5 * time.Second, ResolveRipgrep: fakeResolver(t)})
	start := time.Now()
	res := runGrep(t, tool, root, map[string]any{"pattern": "hit", "output_mode": "content", "head_limit": 3})
	elapsed := time.Since(start)
	out := res.Flatten()
	if res.IsError || strings.Count(out, ".txt:") != 3 || !strings.Contains(out, "more result") {
		t.Fatalf("flooding rg should stop at 3 lines + notice: err=%v out=%q", res.IsError, out)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("rg was not terminated promptly after page filled: %s", elapsed)
	}
}

func TestGrepRipgrepOversizedLineIsBounded(t *testing.T) {
	t.Setenv("GREPTOOL_FAKE_MODE", "longline")
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, Timeout: 5 * time.Second, ResolveRipgrep: fakeResolver(t)})
	res := runGrep(t, tool, root, map[string]any{"pattern": "x", "output_mode": "content", "head_limit": 10})
	out := res.Flatten()
	if res.IsError || !strings.Contains(out, "output truncated") {
		t.Fatalf("oversized rg line should be replaced by a truncation notice: err=%v len=%d out=%q", res.IsError, len(out), out)
	}
	if len(out) > 4096 {
		t.Fatalf("oversized line leaked into the tool result: %d bytes", len(out))
	}
}

func TestGrepRipgrepTimeoutKillsProcess(t *testing.T) {
	t.Setenv("GREPTOOL_FAKE_MODE", "slowflood")
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, Timeout: 180 * time.Millisecond, ResolveRipgrep: fakeResolver(t)})
	start := time.Now()
	res := runGrep(t, tool, root, map[string]any{"pattern": "hit", "output_mode": "content", "head_limit": 100})
	elapsed := time.Since(start)
	if !res.IsError || !strings.Contains(res.Flatten(), "timed out") {
		t.Fatalf("slow rg should hit the per-call timeout: err=%v out=%q", res.IsError, res.Flatten())
	}
	if elapsed > 10*time.Second {
		t.Fatalf("timeout did not stop the search promptly: %s", elapsed)
	}
}

func TestGrepRipgrepHonoursContextCancellation(t *testing.T) {
	t.Setenv("GREPTOOL_FAKE_MODE", "slowflood")
	root := t.TempDir()
	tool := newTool(Options{AllowedRoots: []string{root}, Timeout: 5 * time.Second, ResolveRipgrep: fakeResolver(t)})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(120*time.Millisecond, cancel)
	raw, _ := json.Marshal(map[string]any{"pattern": "hit", "output_mode": "content", "head_limit": 100})
	start := time.Now()
	res, err := tool.Call(ctx, raw, &actool.ToolContext{WorkingDir: root})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "cancelled") {
		t.Fatalf("cancelled context should terminate the search: err=%v out=%q", res.IsError, res.Flatten())
	}
	if elapsed > 10*time.Second {
		t.Fatalf("cancellation did not stop the search promptly: %s", elapsed)
	}
}

func TestGrepRipgrepExit1AndFallbackOnError(t *testing.T) {
	t.Setenv("GREPTOOL_FAKE_MODE", "normal")
	t.Setenv("GREPTOOL_FAKE_EXIT", "1")
	t.Setenv("GREPTOOL_FAKE_OUT", "")
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "real.txt"), "needleReal\n")
	tool := newTool(Options{AllowedRoots: []string{root}, ResolveRipgrep: fakeResolver(t)})
	res := runGrep(t, tool, root, map[string]any{"pattern": "needleReal"})
	if res.IsError || res.Flatten() != "No matches found" {
		t.Fatalf("rg exit 1 should mean no matches, not fallback: err=%v out=%q", res.IsError, res.Flatten())
	}

	t.Setenv("GREPTOOL_FAKE_EXIT", "2")
	t.Setenv("GREPTOOL_FAKE_OUT", "partial-should-be-discarded")
	res = runGrep(t, tool, root, map[string]any{"pattern": "needleReal"})
	if res.IsError || !strings.Contains(res.Flatten(), "real.txt") || strings.Contains(res.Flatten(), "partial-should-be-discarded") {
		t.Fatalf("rg exit 2 should fall back to the in-process scanner: err=%v out=%q", res.IsError, res.Flatten())
	}
}
