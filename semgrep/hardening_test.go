package semgrep

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestChildEnvBlocksGitConfigExecution(t *testing.T) {
	env := childEnv("")
	seen := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		seen[k] = v
	}
	want := map[string]string{
		"GIT_CONFIG_COUNT":                   "1",
		"GIT_CONFIG_KEY_0":                   "core.fsmonitor",
		"GIT_CONFIG_VALUE_0":                 "false",
		"GIT_CONFIG_NOSYSTEM":                "1",
		"GIT_CONFIG_GLOBAL":                  os.DevNull,
		"GIT_CONFIG_SYSTEM":                  os.DevNull,
		"GIT_TERMINAL_PROMPT":                "0",
		"NoDefaultCurrentDirectoryInExePath": "1",
	}
	for k, v := range want {
		if got, ok := seen[k]; !ok || got != v {
			t.Errorf("childEnv %s = %q (present=%v), want %q", k, got, ok, v)
		}
	}
}

func TestChildEnvCleansInheritedPath(t *testing.T) {
	absDir := t.TempDir()
	sep := string(os.PathListSeparator)
	raw := strings.Join([]string{"", ".", "relative/dir", absDir, `"` + absDir + `"`}, sep)
	t.Setenv("PATH", raw)
	env := childEnv("")
	var pathVal string
	found := false
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "PATH") {
			if found {
				t.Fatalf("PATH appeared twice in child env")
			}
			found = true
			pathVal = v
		}
	}
	if !found {
		t.Fatal("PATH missing from child env")
	}
	parts := strings.Split(pathVal, sep)
	if len(parts) == 0 {
		t.Fatal("cleaned PATH is empty")
	}
	for _, p := range parts {
		if p == "" || !filepath.IsAbs(p) {
			t.Fatalf("PATH still contains empty/relative entry %q in %q", p, pathVal)
		}
	}
	if len(parts) != 1 || parts[0] != absDir {
		t.Fatalf("cleaned PATH = %q, want only %q", pathVal, absDir)
	}
}

func TestHasIndexSuccessBlock(t *testing.T) {
	dir := t.TempDir()
	indexPath := filepath.Join(dir, IndexFile)
	if err := os.WriteFile(indexPath, []byte("# 源码索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(indexPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ok := &Result{Total: 2, Files: 3, Version: "1.157.0", RulesHash: "h",
		BySeverity: map[string]int{SeverityError: 2}, ScannedAt: time.Now(),
		Warnings: []string{"semgrep 报告跳过了 2 个路径"}}
	if err := PatchIndexMD(dir, ok); err != nil {
		t.Fatal(err)
	}
	if !HasIndexSuccessBlock(indexPath) {
		t.Fatal("success block (even with a skipped-paths warning) must be reusable")
	}
	if err := PatchIndexMDFailed(dir, "扫描失败"); err != nil {
		t.Fatal(err)
	}
	if HasIndexSuccessBlock(indexPath) {
		t.Fatal("failure block must not be treated as success")
	}
	if err := PatchIndexMDSkipped(dir, "扫描器不可用"); err != nil {
		t.Fatal(err)
	}
	if HasIndexSuccessBlock(indexPath) {
		t.Fatal("skipped block must not be treated as success")
	}
	write("# 索引\n\n" + IndexMarkStart + "\n## 静态扫描线索（Semgrep）\n\n- ⚠️ 扫描中，请稍候\n" + IndexMarkEnd + "\n")
	if HasIndexSuccessBlock(indexPath) {
		t.Fatal("running block must not be treated as success")
	}
	write("# 索引\n\n没有块\n")
	if HasIndexSuccessBlock(indexPath) {
		t.Fatal("missing block must not be success")
	}
}

func TestRenderBlockFilesMissingAndErrorWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte("# 源码索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := &Result{Files: -1, Errors: 1, ErrorDetail: []string{"a.php: Syntax error"},
		BySeverity: map[string]int{}, ScannedAt: time.Now()}
	if err := PatchIndexMD(dir, res); err != nil {
		t.Fatal(err)
	}
	doc := string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, "解析文件：未提供") {
		t.Fatalf("missing paths.scanned should render 未提供:\n%s", doc)
	}
	if !strings.Contains(doc, "⚠️ 扫描器自身报错") {
		t.Fatalf("scanner error section must carry ⚠️ so IndexWarn detects it:\n%s", doc)
	}
}

func TestParseMissingScannedIsUnknown(t *testing.T) {
	root := t.TempDir()
	res, err := parse(root, []byte(`{"results":[],"errors":[],"paths":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.Files != -1 {
		t.Fatalf("missing paths.scanned Files = %d, want -1", res.Files)
	}
	res2, err := parse(root, []byte(`{"results":[],"errors":[],"paths":{"scanned":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if res2.Files != 0 {
		t.Fatalf("empty paths.scanned Files = %d, want 0", res2.Files)
	}
}

func TestParseErrorDetailNormalisesHostPaths(t *testing.T) {
	root := t.TempDir()
	inTree := filepath.Join(root, "src", "Broken.java")
	raw := fmt.Sprintf(`{"results":[],"errors":[
	  {"message":"Syntax error","type":"SyntaxError","path":%q},
	  {"message":"Bad path","type":"SyntaxError","path":%q}
	],"paths":{"scanned":[]}}`, inTree, filepath.Join(filepath.Dir(root), "elsewhere", "secret.go"))
	res, err := parse(root, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ErrorDetail) != 2 {
		t.Fatalf("details = %v", res.ErrorDetail)
	}
	if !strings.HasPrefix(res.ErrorDetail[0], "src/Broken.java:") {
		t.Fatalf("in-tree error path not relativised: %q", res.ErrorDetail[0])
	}
	if strings.Contains(res.ErrorDetail[1], root) || strings.Contains(res.ErrorDetail[1], "elsewhere") {
		t.Fatalf("out-of-tree host path leaked into ErrorDetail: %q", res.ErrorDetail[1])
	}
	if !strings.Contains(res.ErrorDetail[1], "secret.go") {
		t.Fatalf("out-of-tree error should keep only the base name: %q", res.ErrorDetail[1])
	}
}

func TestOneLinePathKeepsSpacesAndStripsBidi(t *testing.T) {
	if got := oneLinePath("a  b.go", 100); got != "a  b.go" {
		t.Fatalf("ordinary repeated spaces must be preserved: %q", got)
	}
	if got := oneLinePath("a\tb\nc\x00d", 100); got != "a b c d" {
		t.Fatalf("control chars should become spaces: %q", got)
	}
	bidi := "a\u202Eb\u200Bc\u202Ad\u2066e\u2069f\uFEFFg"
	if got := oneLinePath(bidi, 100); got != "abcdefg" {
		t.Fatalf("bidi/zero-width runes not stripped: %q", got)
	}
	if got := oneLine("a\u202Eb\u200Bc", 100); got != "abc" {
		t.Fatalf("oneLine did not strip bidi/zero-width: %q", got)
	}
	// Parse keeps repeated spaces in a path and strips bidi characters.
	root := t.TempDir()
	raw := `{"results":[{"check_id":"r","path":"dir/a  b\u202E.go","start":{"line":1},
	  "extra":{"severity":"ERROR","metadata":{}}}],"errors":[],"paths":{"scanned":["x"]}}`
	res, err := parse(root, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Leads) != 1 || res.Leads[0].RelPath != "dir/a  b.go" {
		t.Fatalf("RelPath = %+v", res.Leads)
	}
}

func TestRenameWithRetry(t *testing.T) {
	attempts := 0
	err := renameWithRetryUsing(func(oldpath, newpath string) error {
		attempts++
		if attempts < 3 {
			return errors.New("Access is denied.")
		}
		return nil
	}, "a", "b", 5, time.Millisecond)
	if err != nil || attempts != 3 {
		t.Fatalf("retry success: attempts=%d err=%v", attempts, err)
	}
	attempts = 0
	boom := errors.New("sharing violation")
	err = renameWithRetryUsing(func(oldpath, newpath string) error {
		attempts++
		return boom
	}, "a", "b", 5, time.Millisecond)
	if !errors.Is(err, boom) || attempts != 5 {
		t.Fatalf("retry exhaustion: attempts=%d err=%v", attempts, err)
	}
}

func TestInspectRulesDirRejectsInvalidStructure(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"empty file", "   \n", "为空"},
		{"bad yaml", "rules: [\n", "不是合法 YAML"},
		{"no rules", "rules: []\n", "未定义任何规则"},
		{"missing id", "rules:\n  - metadata:\n      subcategory: x\n      confidence: HIGH\n      audit-hint: h\n", "缺少 id"},
		{"missing metadata", "rules:\n  - id: audit.x\n    metadata:\n      subcategory: x\n", "缺少必填 metadata"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "r.yml"), []byte(c.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, _, err := InspectRulesDir(dir); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want contains %q", err, c.want)
			}
		})
	}
	// The embedded packs must all satisfy the validation.
	cache := t.TempDir()
	rulesDir, _, err := PrepareRules(cache)
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	if _, _, err := InspectRulesDir(rulesDir); err != nil {
		t.Fatalf("embedded rules failed structural validation: %v", err)
	}
}

func TestHiddenEnvTargetsLimitAndCoverageWarnings(t *testing.T) {
	root := t.TempDir()
	// Excluded dir + oversized file trigger coverage warnings.
	if err := os.MkdirAll(filepath.Join(root, "build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "build", "x.js"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(root, "big.bin")
	if err := os.WriteFile(big, make([]byte, (2<<20)+1), 0o644); err != nil {
		t.Fatal(err)
	}
	_, warnings := hiddenEnvTargets(context.Background(), root, 2<<20)
	joined := strings.Join(warnings, "；")
	if !strings.Contains(joined, "build/") || !strings.Contains(joined, "默认排除目录") {
		t.Fatalf("missing excluded-dir warning: %v", warnings)
	}
	if !strings.Contains(joined, "max-target-bytes") || !strings.Contains(joined, "big.bin") {
		t.Fatalf("missing max-target-bytes warning: %v", warnings)
	}

	// More .env files than the cap: capped at maxHiddenEnvTargets with a warning.
	envRoot := t.TempDir()
	for i := 0; i < maxHiddenEnvTargets+5; i++ {
		p := filepath.Join(envRoot, fmt.Sprintf(".env.%03d", i))
		if err := os.WriteFile(p, []byte("A=1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	targets, envWarnings := hiddenEnvTargets(context.Background(), envRoot, 2<<20)
	if len(targets) != maxHiddenEnvTargets {
		t.Fatalf("targets = %d, want cap %d", len(targets), maxHiddenEnvTargets)
	}
	if len(envWarnings) == 0 || !strings.Contains(strings.Join(envWarnings, " "), fmt.Sprint(maxHiddenEnvTargets)) {
		t.Fatalf("missing .env cap warning: %v", envWarnings)
	}
}

func TestPrepareRulesLeavesNoStaleDirs(t *testing.T) {
	cache := t.TempDir()
	dir, _, err := PrepareRules(cache)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		t.Fatalf("read dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ents[0].Name()), []byte("corrupt: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PrepareRules(cache); err != nil {
		t.Fatalf("repair: %v", err)
	}
	entries, err := os.ReadDir(cache)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".rules-stale-") {
			t.Fatalf("stale cache dir left behind: %s", e.Name())
		}
	}
}
