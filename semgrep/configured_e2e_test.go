package semgrep

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestConfiguredEngineEndToEnd exercises the only supported engine shape: a semgrep
// executable the user installed themselves and pointed Options.Bin at. No runtime is
// bundled, so the fake CLI here is a plain standalone program: it must be invoked
// directly as `semgrep scan ...` (no interpreter bootstrap), with our offline/safety
// environment in place, and produce a real JSON document that Run parses.
func TestConfiguredEngineEndToEnd(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go 工具链不在 PATH，跳过（本测试需要编译替身 semgrep）")
	}

	base := t.TempDir()
	probeDir := filepath.Join(base, "probe")
	if err := os.MkdirAll(probeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(probeDir, "go.mod"),
		[]byte("module probe\n\ngo 1.21\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	probeSrc := `package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "--version" {
		os.Stdout.WriteString("0.0.0-test\n")
		return
	}
	// 必须是直接启动的 semgrep CLI，而不是被当成解释器传入 scan 之类的参数。
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		os.Exit(3)
	}
	// --config 必须是绝对路径且真实存在：Run 的 cmd.Dir 是源码根，相对路径会被解析到错误位置。
	configDir := ""
	for i, a := range os.Args {
		if a == "--config" && i+1 < len(os.Args) {
			configDir = os.Args[i+1]
		}
	}
	if configDir == "" || !filepath.IsAbs(configDir) {
		os.Exit(8)
	}
	if fi, err := os.Stat(configDir); err != nil || !fi.IsDir() {
		os.Exit(9)
	}
	if os.Getenv("SEMGREP_SEND_METRICS") != "off" || os.Getenv("PYTHONSAFEPATH") != "1" {
		os.Exit(4)
	}
	// 内置运行时已移除：不应再有任何引导式环境或 -P/-c 前置参数。
	for _, a := range os.Args {
		if a == "-P" || a == "-c" || a == "from semgrep.console_scripts.pysemgrep import main" {
			os.Exit(5)
		}
	}
	out := ""
	for i, a := range os.Args {
		if a == "--output" && i+1 < len(os.Args) {
			out = os.Args[i+1]
		}
	}
	if out == "" {
		os.Exit(6)
	}
	doc := map[string]any{
		"results": []map[string]any{{
			"check_id": "audit.probe.ran",
			"path":     "a.php",
			"start":    map[string]int{"line": 2},
			"extra": map[string]any{
				"message":  "argv: " + strings.Join(os.Args[1:3], " "),
				"severity": "ERROR",
			},
		}},
		"errors": []any{},
		"paths":  map[string]any{"scanned": []string{"a.php"}},
	}
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(out, b, 0o644); err != nil {
		os.Exit(7)
	}
}
`
	if err := os.WriteFile(filepath.Join(probeDir, "main.go"), []byte(probeSrc), 0o644); err != nil {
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
		t.Fatalf("编译替身 semgrep 失败: %v\n%s", berr, out)
	}

	if err := Available(stub); err != nil {
		t.Fatalf("显式配置的替身 semgrep 应可用: %v", err)
	}

	src := filepath.Join(base, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.php"),
		[]byte("<?php\nsystem($_GET[\"c\"]);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A rules directory configured as a relative path must still reach semgrep as an
	// absolute --config path (the child's cwd is the audited source root).
	rulesDir, err := os.MkdirTemp(".", "custom-rules-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rulesDir) })
	if err := os.WriteFile(filepath.Join(rulesDir, "x.yml"), []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := Run(ctx, src, Options{Bin: stub, Rules: filepath.Base(rulesDir), Timeout: 40 * time.Second})
	if err != nil {
		t.Fatalf("显式配置的引擎启动失败: %v", err)
	}
	if res.Version != "0.0.0-test" {
		t.Fatalf("Version = %q，替身没被以 --version 正常调用", res.Version)
	}
	if len(res.Leads) != 1 {
		t.Fatalf("leads = %d，预期 1", len(res.Leads))
	}
	if !strings.Contains(res.Leads[0].Message, "scan --config") {
		t.Fatalf("替身收到的参数不对: %q", res.Leads[0].Message)
	}
}
