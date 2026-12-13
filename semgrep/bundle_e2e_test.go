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

// TestBundledRuntimeEndToEnd is the only test that exercises the package-internal
// runtime the way a release build actually uses it.
//
// It exists because every other integration test passes no Options.Bin, which means
// ResolveRunner never finds a bundle under the test binary's temp dir and quietly falls
// through to the PATH install. That gap is exactly how the shipped bug survived a fully
// green suite: the server resolved the bundle to a bare interpreter path and fed it back
// as Bin, so ResolveRunner treated the bundled CPython as a plain semgrep executable and
// dropped `-P -c <bootstrap>` plus ARTEX_SEMGREP_SITE. `python.exe scan ...` then exits 2
// on every task. Here a stand-in interpreter is staged at the layout build.sh produces
// and the call shape is the server's: Available(cfg.Bin), then Run(Options{Bin: cfg.Bin}).
//
// The stand-in is compiled from stdlib-only Go, built with GOPROXY=off, so the test stays
// offline. It fails with exit 3 if it is not started with -P, reproducing the old
// behaviour, and it writes a real semgrep JSON document so the whole parse path runs.
func TestBundledRuntimeEndToEnd(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go 工具链不在 PATH，跳过（本测试需要编译替身解释器）")
	}

	base := t.TempDir()

	// 1) 编译替身解释器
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
	"strings"
)

func main() {
	// Version() 会在 Runner.Args 后面追加 --version。
	if len(os.Args) > 1 && os.Args[len(os.Args)-1] == "--version" {
		os.Stdout.WriteString("0.0.0-test\n")
		return
	}
	// 修复前的形态：第一个参数是 "scan"，没有 -P。以退出码 3 失败，让测试说清原因。
	if len(os.Args) < 2 || os.Args[1] != "-P" {
		_ = os.WriteFile(os.Getenv("MARKER"), []byte(strings.Join(os.Args, " ")), 0o644)
		os.Exit(3)
	}
	// -P 之后必须紧跟 -c <引导脚本>，且 ARTEX_SEMGREP_SITE 已注入。
	if len(os.Args) < 4 || os.Args[2] != "-c" || os.Getenv("ARTEX_SEMGREP_SITE") == "" {
		os.Exit(4)
	}
	out := ""
	for i, a := range os.Args {
		if a == "--output" && i+1 < len(os.Args) {
			out = os.Args[i+1]
		}
	}
	if out == "" {
		os.Exit(5)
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
		os.Exit(6)
	}
}
`
	if err := os.WriteFile(filepath.Join(probeDir, "main.go"), []byte(probeSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	built := filepath.Join(probeDir, "fakepython")
	if runtime.GOOS == "windows" {
		built += ".exe"
	}
	build := exec.Command(goTool, "build", "-o", built, ".")
	build.Dir = probeDir
	build.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOPROXY=off")
	if out, berr := build.CombinedOutput(); berr != nil {
		t.Fatalf("编译替身解释器失败: %v\n%s", berr, out)
	}

	// 2) 铺出 build.sh 的目录布局：<exeDir>/semgrep/python/...
	exeDir := filepath.Join(base, "app")
	root := filepath.Join(exeDir, bundledRoot, "python")
	var interp, site string
	if runtime.GOOS == "windows" {
		interp = filepath.Join(root, "python.exe")
		site = filepath.Join(root, "Lib", "site-packages")
	} else {
		interp = filepath.Join(root, "bin", "python3")
		site = filepath.Join(root, "lib", "python3.12", "site-packages")
	}
	if err := os.MkdirAll(filepath.Dir(interp), 0o755); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(built)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(interp, blob, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}

	orig := executablePath
	executablePath = func() (string, error) { return filepath.Join(exeDir, "artex"), nil }
	t.Cleanup(func() { executablePath = orig })

	// 3) 服务端的调用形态：先探测可用性，再把**配置值**（这里为空）交给 Run。
	cfgBin := ""
	if err := Available(cfgBin); err != nil {
		t.Fatalf("内置运行时在场时 Available 判为不可用: %v", err)
	}

	src := filepath.Join(base, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.php"),
		[]byte("<?php\nsystem($_GET[\"c\"]);\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(base, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "x.yml"), []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(base, "marker.txt")
	t.Setenv("MARKER", marker)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := Run(ctx, src, Options{Bin: cfgBin, Rules: rulesDir, Timeout: 40 * time.Second})
	if err != nil {
		if mb, rerr := os.ReadFile(marker); rerr == nil {
			t.Fatalf("内置运行时启动失败（替身收到的是 %q，应为 -P -c ...）: %v", string(mb), err)
		}
		t.Fatalf("内置运行时启动失败: %v", err)
	}

	if res.Version != "0.0.0-test" {
		t.Fatalf("Version = %q，替身没被以 --version 正常调用", res.Version)
	}
	if len(res.Leads) != 1 {
		t.Fatalf("leads = %d，预期 1", len(res.Leads))
	}
	if !strings.Contains(res.Leads[0].Message, "-P -c") {
		t.Fatalf("替身收到的前置参数不对: %q", res.Leads[0].Message)
	}
}
