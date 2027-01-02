package semgrep

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// validTestRuleYAML is a minimal rule file accepted by InspectRulesDir's structural
// validation (id + subcategory/confidence/audit-hint metadata).
const validTestRuleYAML = `rules:
  - id: audit.test.one
    languages: [generic]
    severity: ERROR
    message: test rule
    metadata:
      category: security
      subcategory: test
      confidence: HIGH
      audit-hint: test hint
    pattern: $X
`

const sampleJSON = `{
  "results": [
    {"check_id":"audit.java.sql-concat-taint","path":"%ROOT%/src/a/UserController.java",
     "start":{"line":42},"end":{"line":42},
     "extra":{"message":"请求参数经字符串拼接进入 SQL 执行","severity":"WARNING",
       "metadata":{"category":"security","subcategory":"sqli","confidence":"MEDIUM",
                   "audit-hint":"确认 $SQL 是否来自 @RequestParam；走 PreparedStatement 则误报"}}},
    {"check_id":"audit.generic.hardcoded-secret","path":"%ROOT%/src/a/Conf.java",
     "start":{"line":7},"end":{"line":7},
     "extra":{"message":"源码中出现疑似硬编码凭证","severity":"ERROR",
       "metadata":{"subcategory":"secret","confidence":"HIGH","audit-hint":"先排除 changeme"}}},
    {"check_id":"other.rule.with\tinvalid\tpath","path":"/etc/passwd",
     "start":{"line":1},"end":{"line":1},
     "extra":{"severity":"INFO","metadata":{}}},
    {"check_id":"audit.java.sql-concat-taint","path":"%ROOT%/src/a/UserController.java",
     "start":{"line":42},"end":{"line":42},
     "extra":{"message":"duplicate line","severity":"WARNING","metadata":{}}}
  ],
  "errors": [{"message":"Syntax error at line 3","type":"SyntaxError","path":"src/b/Broken.java"}],
  "paths": {"scanned": ["src/a/UserController.java","src/a/Conf.java","src/b/Broken.java"]}
}`

func TestParseNormalisesAndRanks(t *testing.T) {
	root := t.TempDir()
	raw := strings.ReplaceAll(sampleJSON, "%ROOT%", filepath.ToSlash(root))
	res, err := parse(root, []byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// 4 results, one duplicate → 3 leads. The /etc/passwd one is outside the root and
	// must be dropped (a lead the agent cannot open is noise).
	if res.Total != 2 || len(res.Leads) != 2 {
		t.Fatalf("total=%d leads=%d, want 2/2 (leads: %+v)", res.Total, len(res.Leads), res.Leads)
	}
	if res.Files != 3 {
		t.Fatalf("files=%d, want 3", res.Files)
	}
	if res.Errors != 1 || len(res.ErrorDetail) != 1 {
		t.Fatalf("errors=%d detail=%v", res.Errors, res.ErrorDetail)
	}
	// ERROR must sort before WARNING regardless of input order.
	if res.Leads[0].Severity != SeverityError {
		t.Fatalf("first lead severity = %s, want ERROR (leads: %+v)", res.Leads[0].Severity, res.Leads)
	}
	if res.Leads[0].RelPath != "src/a/Conf.java" || res.Leads[0].Line != 7 {
		t.Fatalf("first lead path/line = %s:%d", res.Leads[0].RelPath, res.Leads[0].Line)
	}
	if !strings.Contains(res.Leads[0].Hint, "changeme") {
		t.Fatalf("hint not carried through: %q", res.Leads[0].Hint)
	}
	if res.Leads[1].Sink != "sqli" || res.Leads[1].Confidence != "MEDIUM" {
		t.Fatalf("metadata not mapped: %+v", res.Leads[1])
	}
}

func TestCapKeepsHighestSeverity(t *testing.T) {
	root := t.TempDir()
	raw := strings.ReplaceAll(sampleJSON, "%ROOT%", filepath.ToSlash(root))
	res, _ := parse(root, []byte(raw))
	res.Total = 5 // pretend more came in
	if !capLeads(res, 1) {
		t.Fatal("capLeads should report truncation")
	}
	if len(res.Leads) != 1 || res.Leads[0].Severity != SeverityError {
		t.Fatalf("cap kept the wrong lead: %+v", res.Leads)
	}
}

func TestWriteReadLeadsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	res := &Result{
		Leads: []Lead{
			{Severity: SeverityError, RuleID: "audit.php.request-to-sink", RelPath: "a/b.php", Line: 12,
				Sink: "injection", Confidence: "MEDIUM", Message: "请求参数流入危险函数", Hint: "看 intval"},
			{Severity: SeverityInfo, RuleID: "audit.java.cors-wildcard", RelPath: "a/C.java", Line: 3},
		},
		Total: 2, Files: 4,
	}
	if _, err := WriteLeads(dir, res); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := ReadLeads(dir)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 leads, got %d: %+v", len(got), got)
	}
	if got[0].RelPath != "a/b.php" || got[0].Line != 12 || got[0].Hint != "看 intval" {
		t.Fatalf("roundtrip lost data: %+v", got[0])
	}
	if got[1].Sink != "" || got[1].Message != "" {
		t.Fatalf("dash placeholders should read back as empty: %+v", got[1])
	}
}

func TestEmptyScanWritesEmptyFileNotMissing(t *testing.T) {
	dir := t.TempDir()
	p, err := WriteLeads(dir, &Result{})
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("leads file must exist for a clean scan: %v", err)
	}
	if fi.Size() != 0 {
		t.Fatalf("want empty file, got %d bytes", fi.Size())
	}
}

func TestPatchIndexIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	orig := "# 源码索引（候选面清单）\n\n原有内容，不能被吞。\n"
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	res := &Result{Total: 3, Files: 9, RulesHash: "abc123", Version: "1.157.0",
		BySeverity: map[string]int{SeverityError: 1, SeverityWarning: 2},
		Leads:      []Lead{{Severity: SeverityError, RuleID: "r", RelPath: "a", Line: 1}}}

	for i := 0; i < 3; i++ {
		if err := PatchIndexMD(dir, res); err != nil {
			t.Fatalf("patch %d: %v", i, err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, IndexFile))
	doc := string(b)
	if !strings.Contains(doc, "原有内容，不能被吞") {
		t.Fatal("original INDEX.md content was destroyed")
	}
	if n := strings.Count(doc, IndexMarkStart); n != 1 {
		t.Fatalf("block appears %d times, want 1\n%s", n, doc)
	}
	if !strings.Contains(doc, "`index/leads.txt`") {
		t.Fatalf("block does not document leads.txt:\n%s", doc)
	}
}

func TestPrepareRulesExtractsEmbedded(t *testing.T) {
	dir := t.TempDir()
	rules, hash, err := PrepareRules(dir)
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	if hash == "" || hash != RulesHash() {
		t.Fatalf("hash mismatch: %q vs %q", hash, RulesHash())
	}
	ents, err := os.ReadDir(rules)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) < 4 {
		t.Fatalf("expected the 4 embedded rule packs, got %d", len(ents))
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".yml") {
			t.Fatalf("non-rule file extracted into --config dir: %s", e.Name())
		}
	}
	// Second call must reuse the same directory and stay stable.
	rules2, hash2, err := PrepareRules(dir)
	if err != nil || rules2 != rules || hash2 != hash {
		t.Fatalf("not idempotent: %s/%s vs %s/%s (%v)", rules, hash, rules2, hash2, err)
	}
}

// TestInspectRulesDirValidatesAndHashes pins the runtime custom-rule contract:
// a configured directory must exist, be a directory and contain at least one
// .yml/.yaml rule file (nested directories included). The returned hash must track
// content edits/additions so the scan record and the reuse check can tell rule sets
// apart without recompiling anything.
func TestInspectRulesDirValidatesAndHashes(t *testing.T) {
	if _, _, err := InspectRulesDir("   "); err == nil {
		t.Fatal("空白路径应被拒绝")
	}
	missing := filepath.Join(t.TempDir(), "no-such-rules")
	if _, _, err := InspectRulesDir(missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("缺失的规则目录应报错并带路径，得到 %v", err)
	}
	notDir := filepath.Join(t.TempDir(), "rule.yml")
	if err := os.WriteFile(notDir, []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InspectRulesDir(notDir); err == nil || !strings.Contains(err.Error(), "不是目录") {
		t.Fatalf("规则文件路径（非目录）应被拒绝，得到 %v", err)
	}
	empty := t.TempDir()
	if err := os.WriteFile(filepath.Join(empty, "notes.txt"), []byte("not a rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InspectRulesDir(empty); err == nil || !strings.Contains(err.Error(), "没有") {
		t.Fatalf("没有 yml/yaml 的目录应被拒绝，得到 %v", err)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "python"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeRule := func(rel, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeRule("custom.yml", validTestRuleYAML)
	writeRule("python/extra.yaml", strings.ReplaceAll(validTestRuleYAML, "audit.test.one", "audit.custom.two"))
	writeRule("notes.md", "# ignored\n")

	abs, hash1, err := InspectRulesDir(dir)
	if err != nil {
		t.Fatalf("合法规则目录应通过: %v", err)
	}
	wantAbs, aerr := filepath.Abs(dir)
	if aerr != nil {
		t.Fatal(aerr)
	}
	if real, rerr := filepath.EvalSymlinks(wantAbs); rerr == nil {
		wantAbs = real
	}
	if abs != wantAbs {
		t.Fatalf("abs = %q, want %q", abs, wantAbs)
	}
	if hash1 == "" || len(hash1) != 16 {
		t.Fatalf("规则 hash 形状不对: %q", hash1)
	}
	if hashDir(dir) != hash1 {
		t.Fatalf("hashDir 与 InspectRulesDir 不一致: %q vs %q", hashDir(dir), hash1)
	}
	if hash1 == RulesHash() {
		t.Fatal("自定义规则 hash 不应偶然等于内置规则 hash")
	}
	if _, hashAgain, err := InspectRulesDir(dir); err != nil || hashAgain != hash1 {
		t.Fatalf("内容未变时 hash 应稳定: %q vs %q (%v)", hashAgain, hash1, err)
	}
	// 非规则文件不参与 hash。
	writeRule("notes.md", "# changed, still ignored\n")
	if _, hashIgnored, err := InspectRulesDir(dir); err != nil || hashIgnored != hash1 {
		t.Fatalf("非规则文件变化不应改变 hash: %q vs %q (%v)", hashIgnored, hash1, err)
	}
	// 修改既有规则 -> hash 变化（下一次扫描自动使用新内容）。
	writeRule("custom.yml", strings.Replace(validTestRuleYAML, "message: test rule", "message: changed", 1))
	_, hash2, err := InspectRulesDir(dir)
	if err != nil {
		t.Fatalf("修改后仍应有效: %v", err)
	}
	if hash2 == hash1 {
		t.Fatal("修改规则内容后 hash 未变化")
	}
	// 新增 .yaml -> hash 变化。
	writeRule("extra.yaml", strings.ReplaceAll(validTestRuleYAML, "audit.test.one", "audit.custom.three"))
	_, hash3, err := InspectRulesDir(dir)
	if err != nil {
		t.Fatalf("新增规则后仍应有效: %v", err)
	}
	if hash3 == hash2 || hash3 == hash1 {
		t.Fatal("新增规则文件后 hash 未变化")
	}
}

func TestOneLineStripsTabsAndNewlines(t *testing.T) {
	got := oneLine("a\tb\nc\r\nd", 0)
	if strings.ContainsAny(got, "\t\n\r") {
		t.Fatalf("TSV separator survived: %q", got)
	}
	if got != "a b c d" {
		t.Fatalf("got %q", got)
	}
}

func TestRelPath(t *testing.T) {
	root := t.TempDir()
	inTree := filepath.Join(root, "a", "b.java")
	if got := relPath(root, inTree); got != "a/b.java" {
		t.Fatalf("in-tree abs path = %q, want a/b.java", got)
	}
	// Sibling of the root: outside the audited tree, must be dropped.
	sibling := filepath.Join(filepath.Dir(root), "elsewhere", "x.java")
	if got := relPath(root, sibling); got != "" {
		t.Fatalf("out-of-tree abs path = %q, want empty", got)
	}
	// Rooted-but-not-absolute (the Windows "/etc/passwd" shape) must be dropped on
	// every platform: it is never a file inside the uploaded archive.
	if got := relPath(root, "/etc/passwd"); got != "" {
		t.Fatalf("rooted path = %q, want empty", got)
	}
	if got := relPath(root, "a/b.java"); got != "a/b.java" {
		t.Fatalf("relative path = %q, want a/b.java", got)
	}
}

// TestOneLineKeepsValidUTF8 guards the rune budget in oneLine.
//
// Rule messages and audit hints are mostly Chinese (3 bytes per rune), so a BYTE budget
// silently cut them to a third of the intended length and lands mid-character: the
// orphaned bytes travel into leads.txt and then into the JSON API, where they surface as
// U+FFFD in the UI. Guard both properties: valid UTF-8, and a cut that honours the
// number of characters the caller asked for.
func TestOneLineKeepsValidUTF8(t *testing.T) {
	hint := strings.Repeat("确认参数是否可控，", 80) // 9 runes per repetition
	for _, max := range []int{1, 2, 3, 7, 20, 21, 22, 100, 400} {
		got := oneLine(hint, max)
		if !utf8.ValidString(got) {
			t.Fatalf("oneLine(max=%d) 产生了非法 UTF-8: %q", max, got)
		}
		if strings.HasSuffix(got, "\uFFFD") {
			t.Fatalf("oneLine(max=%d) 以替换字符结尾: %q", max, got)
		}
		// max 按 rune 计：截断后的正文字符数不得超额（省略号另算）。
		if body := strings.TrimSuffix(got, "…"); utf8.RuneCountInString(body) > max {
			t.Fatalf("oneLine(max=%d) 保留了 %d 个字符: %q", max, utf8.RuneCountInString(body), got)
		}
	}
	// 中文按 rune 计量：64 rune 的预算必须真的留下 64 个字，而不是 21 个。
	got := oneLine(hint, 64)
	if !strings.HasSuffix(got, "…") || utf8.RuneCountInString(strings.TrimSuffix(got, "…")) != 64 {
		t.Fatalf("oneLine(64) = %q (%d runes)", got, utf8.RuneCountInString(got))
	}
}

// TestAuditHintSurvivesBudget pins the concrete regression: audit.php.request-to-sink's
// hint is 250 characters / 470 bytes, and its LAST sentence is the verdict ("已过 intval
// / 白名单的判误报") — the whole reason that column exists. A 400-BYTE budget cut exactly
// that sentence off; a 400-RUNE budget keeps it.
func TestAuditHintSurvivesBudget(t *testing.T) {
	const tail = "已过 intval / 白名单的判误报。"
	// 232 个汉字 + 结尾结论 = 250 rune / 640+ 字节，形状与原规则一致。
	hint := strings.Repeat("判", 250-len([]rune(tail))) + tail
	if got, want := len(hint), utf8.RuneCountInString(hint); got <= 400 || want != 250 {
		t.Fatalf("测试样例应 250 rune 且超 400 字节，实际 %d rune / %d 字节", want, got)
	}
	got := oneLine(hint, 400)
	if !strings.HasSuffix(got, tail) {
		t.Fatalf("hint 尾部的判误报结论被截断: %q", got)
	}
}

// TestChildEnvOverridesInheritedMetrics checks that an inherited SEMGREP_SEND_METRICS is
// REMOVED, not shadowed. execve passes a plain array, and glibc's getenv returns the
// first match — so appending our value would leave a host-level `=1` in effect and the
// "zero egress" promise would be quietly broken by the operator's own environment.
func TestChildEnvOverridesInheritedMetrics(t *testing.T) {
	t.Setenv("SEMGREP_SEND_METRICS", "1")
	t.Setenv("SEMGREP_SETTINGS_FILE", "/inherited/settings.yml")
	t.Setenv("PYTHONHOME", "/host/python")
	t.Setenv("PYTHONPATH", "/host/site-packages")
	t.Setenv("PYTHONNOUSERSITE", "0")
	t.Setenv("ARTEX_PG_DSN", "postgres://secret")
	t.Setenv("ARTEX_SEMGREP_BIN", "/secret/semgrep")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("OPENAI_API_KEY", "sk-secret")
	t.Setenv("SEMGREP_CUSTOM_SECRET", "leak")
	t.Setenv("SOME_HOST_SECRET", "leak")

	env := childEnv("/our/settings.yml")
	seen := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		if prev, dup := seen[k]; dup {
			t.Fatalf("环境变量 %s 重复出现（%q 与 %q）：execve 下取哪个由 libc 决定",
				k, prev, v)
		}
		seen[k] = v
	}
	if v := seen["SEMGREP_SEND_METRICS"]; v != "off" {
		t.Fatalf("SEMGREP_SEND_METRICS = %q, want off", v)
	}
	if v := seen["SEMGREP_SETTINGS_FILE"]; v != "/our/settings.yml" {
		t.Fatalf("SEMGREP_SETTINGS_FILE = %q, want /our/settings.yml", v)
	}
	// 宿主机上的 Python 变量必须整个消失：用户自装的 semgrep 也可能是 Python 脚本，
	// PYTHONHOME/PYTHONPATH 会被继承进扫描进程。
	for _, k := range []string{"PYTHONHOME", "PYTHONPATH"} {
		if v, ok := seen[k]; ok {
			t.Fatalf("%s 未被清除：%q", k, v)
		}
	}
	// 最小白名单：ARTEX_*、SEMGREP_*、LLM key 等宿主机秘密不得进入子进程。
	for _, k := range []string{"ARTEX_PG_DSN", "ARTEX_SEMGREP_BIN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "SEMGREP_CUSTOM_SECRET", "SOME_HOST_SECRET"} {
		if v, ok := seen[k]; ok {
			t.Fatalf("敏感环境变量 %s 泄漏进子进程：%q", k, v)
		}
	}
	// PYTHONSAFEPATH 相反：必须被强制为 1。它把 cwd（=被审计源码根）挡在 sys.path 之外，
	// 否则仓库里的 json.py 会顶替标准库并在扫描进程里执行（semgrep 通常以 Python 脚本运行）。
	if v := seen["PYTHONSAFEPATH"]; v != "1" {
		t.Fatalf("PYTHONSAFEPATH = %q, want 1", v)
	}
	if v := seen["PYTHONUTF8"]; v != "1" {
		t.Fatalf("PYTHONUTF8 = %q, want 1", v)
	}
	if v := seen["PYTHONNOUSERSITE"]; v != "1" {
		t.Fatalf("PYTHONNOUSERSITE = %q, want 1", v)
	}
	// 运行必需项仍应继承（PATH 必然存在）。
	if _, ok := seen["PATH"]; !ok {
		if _, okPath := seen["Path"]; !okPath {
			t.Fatal("PATH 未被保留，子进程无法解析命令/运行")
		}
	}
}

func semgrepExeName() string {
	if runtime.GOOS == "windows" {
		return "semgrep.exe"
	}
	return "semgrep"
}

// TestResolveRunnerRequiresExplicitConfiguration pins the opt-in contract shared with
// Noir: nothing is bundled and an empty Bin is disabled even when a "semgrep" executable
// happens to be on PATH. Installing the tool alone must not turn the feature on.
func TestResolveRunnerRequiresExplicitConfiguration(t *testing.T) {
	pathDir := t.TempDir()
	fake := filepath.Join(pathDir, semgrepExeName())
	if err := os.WriteFile(fake, []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := exec.LookPath("semgrep"); err != nil {
		t.Fatalf("测试前置不成立：PATH 上的假 semgrep 找不到: %v", err)
	}

	if err := Available(""); !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("Bin 留空应视为未配置（ErrNotAvailable），得到 %v", err)
	}
	if _, err := ResolveRunner("   "); !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("空白 Bin 应视为未配置，得到 %v", err)
	}
	if got := ResolveBinary(""); got != "" {
		t.Fatalf("ResolveBinary(\"\") = %q, want empty (disabled)", got)
	}
}

// TestResolveRunnerAcceptsExplicitFileDirectoryAndCommand covers the three shapes a
// user may configure: the executable itself, the directory containing it (as Noir
// does, including a venv root's Scripts/ or bin/), and the bare command name resolved
// through PATH — the latter only because it was configured explicitly.
func TestResolveRunnerAcceptsExplicitFileDirectoryAndCommand(t *testing.T) {
	name := semgrepExeName()

	fileDir := t.TempDir()
	file := filepath.Join(fileDir, name)
	if err := os.WriteFile(file, []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	if r, err := ResolveRunner(file); err != nil || r.Bin != file {
		t.Fatalf("显式文件：ResolveRunner(%q) = %+v, %v；want Bin=%q", file, r, err, file)
	}

	// Directory that contains the executable directly.
	directDir := t.TempDir()
	directExe := filepath.Join(directDir, name)
	if err := os.WriteFile(directExe, []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	if r, err := ResolveRunner(directDir); err != nil || r.Bin != directExe {
		t.Fatalf("目录布局：ResolveRunner(%q) = %+v, %v；want Bin=%q", directDir, r, err, directExe)
	}
	if got := ResolveBinary(directDir); got != directExe {
		t.Fatalf("ResolveBinary(dir) = %q；want %q", got, directExe)
	}

	// venv root: <venv>/Scripts/semgrep.exe on Windows, <venv>/bin/semgrep elsewhere.
	venv := t.TempDir()
	sub := "bin"
	if runtime.GOOS == "windows" {
		sub = "Scripts"
	}
	venvExe := filepath.Join(venv, sub, name)
	if err := os.MkdirAll(filepath.Dir(venvExe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(venvExe, []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	if r, err := ResolveRunner(venv); err != nil || r.Bin != venvExe {
		t.Fatalf("venv 目录：ResolveRunner(%q) = %+v, %v；want Bin=%q", venv, r, err, venvExe)
	}

	// Bare command name: only resolves because the user configured it explicitly.
	pathDir := t.TempDir()
	onPath := filepath.Join(pathDir, name)
	if err := os.WriteFile(onPath, []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", pathDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	r, err := ResolveRunner("semgrep")
	if err != nil {
		t.Fatalf("显式配置的 PATH 命令名应可解析: %v", err)
	}
	if fi, serr := os.Stat(r.Bin); serr != nil || fi.IsDir() || filepath.Base(r.Bin) != name {
		t.Fatalf("PATH 命令名解析结果异常: %q (%v)", r.Bin, serr)
	}

	// A configured path that does not exist is an error, never a silent fallback.
	missing := filepath.Join(t.TempDir(), "no-such-semgrep")
	if _, err := ResolveRunner(missing); !errors.Is(err, ErrNotAvailable) || !strings.Contains(err.Error(), missing) {
		t.Fatalf("缺失的显式路径应报 ErrNotAvailable 并带路径，得到 %v", err)
	}
	// A directory without the executable is also an error.
	if _, err := ResolveRunner(t.TempDir()); !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("不含 semgrep 的目录应报 ErrNotAvailable，得到 %v", err)
	}
}

// TestChildEnvForcesSafePath covers the inheritance direction too: a host-level
// PYTHONSAFEPATH=0 must be REPLACED, not shadowed — same reasoning as the metrics var.
func TestChildEnvForcesSafePath(t *testing.T) {
	t.Setenv("PYTHONSAFEPATH", "0")
	env := childEnv("")
	n := 0
	for _, kv := range env {
		if strings.HasPrefix(strings.ToUpper(kv), "PYTHONSAFEPATH=") {
			n++
			if kv != "PYTHONSAFEPATH=1" {
				t.Fatalf("PYTHONSAFEPATH 继承值未被替换：%q", kv)
			}
		}
	}
	if n != 1 {
		t.Fatalf("PYTHONSAFEPATH 出现 %d 次，want 1", n)
	}
}

// TestScanSurfaceWarnings pins what the scan cannot tell us from its own JSON output:
// semgrep does not report ignore-based skips there, so a repository-supplied
// .semgrepignore (or a .git that limits the scan to tracked files) has to be spotted on
// disk and reported as a coverage warning.
func TestScanSurfaceWarnings(t *testing.T) {
	root := t.TempDir()
	if got := scanSurfaceWarnings(root); len(got) != 0 {
		t.Fatalf("干净目录不该有告警: %v", got)
	}

	// .semgrepignore 单独存在就要告警（它是 semgrep 自动读取的排除清单）。
	if err := os.WriteFile(filepath.Join(root, ".semgrepignore"), []byte("*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := scanSurfaceWarnings(root); len(got) != 1 || !strings.Contains(got[0], ".semgrepignore") {
		t.Fatalf(".semgrepignore 未被告警: %v", got)
	}

	// .git 单独存在（目录或 worktree/submodule 的 .git 文件）就会让 semgrep 只扫
	// git 跟踪的文件；不再要求同时存在 .gitignore。
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("*\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := scanSurfaceWarnings(root); len(got) != 1 {
		t.Fatalf("没有 .git 时不应因 .gitignore 告警: %v", got)
	}
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := scanSurfaceWarnings(root)
	if len(got) != 2 || !strings.Contains(got[1], ".git") {
		t.Fatalf(".git 存在即应告警: %v", got)
	}
	// .git 是普通文件（git worktree / submodule）也要告警。
	root2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(root2, ".git"), []byte("gitdir: ../x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got2 := scanSurfaceWarnings(root2); len(got2) != 1 || !strings.Contains(got2[0], ".git") {
		t.Fatalf(".git 文件也应告警: %v", got2)
	}
	// 证据树只读：探测不得删除或改写任何文件。
	if _, err := os.Stat(filepath.Join(root, ".semgrepignore")); err != nil {
		t.Fatalf("探测改动了证据文件: %v", err)
	}
}

// TestPatchIndexMDFailedReplacesSuccessBlock is M-2: the prompts use "INDEX.md 里有没有
// 「静态扫描线索」一节" as the ONLY freshness signal. Leaving a successful block in place
// after a failed rescan makes the agent read yesterday's counts as today's result.
func TestPatchIndexMDFailedReplacesSuccessBlock(t *testing.T) {
	dir := t.TempDir()
	orig := "# 源码索引\n\n原有内容，不能被吞。\n"
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	ok := &Result{Total: 37, Files: 120, RulesHash: "abc123", Version: "1.157.0",
		BySeverity: map[string]int{SeverityError: 2}, ScannedAt: time.Now()}
	if err := PatchIndexMD(dir, ok); err != nil {
		t.Fatalf("patch ok: %v", err)
	}
	if err := PatchIndexMDFailed(dir, "semgrep: 扫描超时（600s）"); err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	doc := string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, "原有内容，不能被吞") {
		t.Fatal("原有 INDEX.md 内容被破坏")
	}
	if n := strings.Count(doc, IndexMarkStart); n != 1 {
		t.Fatalf("块出现 %d 次，want 1", n)
	}
	if strings.Contains(doc, "命中：共 37 条") {
		t.Fatalf("失败后仍保留成功计数（Agent 会把它当本次结果）:\n%s", doc)
	}
	if !strings.Contains(doc, "本次扫描未成功") || !strings.Contains(doc, "扫描超时") {
		t.Fatalf("失败块没有写明原因:\n%s", doc)
	}

	// 再成功一次必须能覆盖回来（块是可替换的，不是只能追加）。
	if err := PatchIndexMD(dir, ok); err != nil {
		t.Fatalf("patch ok again: %v", err)
	}
	doc = string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, "命中：共 37 条") || strings.Contains(doc, "本次扫描未成功") {
		t.Fatalf("恢复成功后块未回到成功形态:\n%s", doc)
	}
}

// TestPatchIndexWritesWarnings: warnings must reach the only document the agent reads,
// otherwise "0 hits" is indistinguishable from "the repository hid its own files".
func TestPatchIndexWritesWarnings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte("# 源码索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := &Result{Total: 0, Files: 0, BySeverity: map[string]int{},
		Warnings:  []string{"源码根存在 .semgrepignore：扫描面可能小于整棵源码树"},
		ScannedAt: time.Now()}
	if err := PatchIndexMD(dir, res); err != nil {
		t.Fatalf("patch: %v", err)
	}
	doc := string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, ".semgrepignore") || !strings.Contains(doc, "不等于") {
		t.Fatalf("告警没有写进 INDEX.md:/n%s", doc)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHiddenEnvTargets(t *testing.T) {
	root := t.TempDir()
	mk := func(rel string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("X=1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk(".env")
	mk(".env.production")
	mk("backend/.env.local")
	mk(".env.example")
	mk(".env.template")
	mk("node_modules/pkg/.env")
	mk("src/app.py")

	got, warnings := hiddenEnvTargets(context.Background(), root, Defaults().MaxTargetBytes)
	var rel []string
	for _, p := range got {
		r, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	want := []string{".env", ".env.production", "backend/.env.local"}
	if strings.Join(rel, ",") != strings.Join(want, ",") {
		t.Fatalf("hiddenEnvTargets = %v, want %v", rel, want)
	}
	// node_modules exists in this fixture and is a default-excluded dir, so the walk
	// must report that the surface was narrowed.
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "node_modules") {
		t.Fatalf("默认排除目录未产生告警: %v", warnings)
	}
	// 已取消的 ctx 应立即停止遍历，不再返回目标。
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, _ := hiddenEnvTargets(canceled, root, Defaults().MaxTargetBytes); len(got) != 0 {
		t.Fatalf("取消后的遍历仍返回了目标: %v", got)
	}
}

// TestPatchIndexConcurrentWriters: concurrent patchBlock calls must never lose the
// original INDEX.md content or leave a torn/duplicated block, and no fixed-name temp
// file may be left behind.
func TestPatchIndexConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	orig := "# 源码索引\n\n原有内容，不能被吞。\n"
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	const writers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				res := &Result{Total: i, Files: 1, RulesHash: "h", Version: "v",
					BySeverity: map[string]int{SeverityError: i}, ScannedAt: time.Now()}
				if err := PatchIndexMD(dir, res); err != nil {
					errCh <- err
				}
				return
			}
			if err := PatchIndexMDFailed(dir, "失败原因"); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent patch failed: %v", err)
	}
	doc := string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, "原有内容，不能被吞") {
		t.Fatal("original INDEX.md content was destroyed by concurrent patch")
	}
	if n := strings.Count(doc, IndexMarkStart); n != 1 {
		t.Fatalf("start marker appears %d times, want 1\n%s", n, doc)
	}
	if n := strings.Count(doc, IndexMarkEnd); n != 1 {
		t.Fatalf("end marker appears %d times, want 1\n%s", n, doc)
	}
	if !strings.HasPrefix(doc, orig) {
		t.Fatalf("original prefix was altered:\n%s", doc)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".semgrep-") || e.Name() == IndexFile+".semgrep.tmp" {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

// TestHasIndexBlock checks the marker parser used by the task-start reuse decision.
func TestHasIndexBlock(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, IndexFile)
	cases := []struct {
		name string
		doc  string
		want bool
	}{
		{"missing file", "", false},
		{"no block", "# 索引\n\n正文\n", false},
		{"start only", "# 索引\n" + IndexMarkStart + "\n内容\n", false},
		{"end before start", IndexMarkEnd + "\n" + IndexMarkStart + "\n", false},
		{"complete", "# 索引\n" + IndexMarkStart + "\n块\n" + IndexMarkEnd + "\n", true},
	}
	for _, c := range cases {
		if c.name == "missing file" {
			if HasIndexBlock(p) {
				t.Fatal("missing file reported as having block")
			}
			continue
		}
		if err := os.WriteFile(p, []byte(c.doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := HasIndexBlock(p); got != c.want {
			t.Errorf("%s: HasIndexBlock=%v want %v", c.name, got, c.want)
		}
	}
}

// TestWriteLeadsIfExistsNeverRecreatesTarget: a scan that finishes after the task was
// deleted/archived must fail with ErrTargetGone instead of resurrecting the task
// directory or sourceref/. If the task directory still exists but sourceref/ was not
// created yet, the write must succeed by creating sourceref/index inside it.
func TestWriteLeadsIfExistsNeverRecreatesTarget(t *testing.T) {
	base := t.TempDir()
	missingTask := filepath.Join(base, "task-gone")
	outDir := filepath.Join(missingTask, "sourceref")
	if _, err := WriteLeadsIfExists(outDir, &Result{Total: 1}); !errors.Is(err, ErrTargetGone) {
		t.Fatalf("missing task dir: err=%v want ErrTargetGone", err)
	}
	if _, err := os.Stat(missingTask); !os.IsNotExist(err) {
		t.Fatalf("WriteLeadsIfExists recreated task dir %s", missingTask)
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatalf("WriteLeadsIfExists recreated %s", outDir)
	}

	// Task dir exists, sourceref/ missing: create sourceref/index and write.
	taskDir := filepath.Join(base, "task-alive")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	createdOutDir := filepath.Join(taskDir, "sourceref")
	p, err := WriteLeadsIfExists(createdOutDir, &Result{Leads: []Lead{{Severity: SeverityError, RuleID: "r", RelPath: "a", Line: 1}}})
	if err != nil {
		t.Fatalf("existing task dir with missing sourceref: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("leads.txt not written when sourceref was created: %v", err)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	p, err = WriteLeadsIfExists(outDir, &Result{Leads: []Lead{{Severity: SeverityError, RuleID: "r", RelPath: "a", Line: 1}}})
	if err != nil {
		t.Fatalf("existing target: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("leads.txt not written: %v", err)
	}
}

// TestParseSanitizesTSVAndRejectsDotDotPaths: every column that reaches leads.txt must
// be free of TSV-breaking control characters, and relative paths must never escape the
// source root via `..` segments.
func TestParseSanitizesTSVAndRejectsDotDotPaths(t *testing.T) {
	root := t.TempDir()
	raw := `{
  "results": [
    {"check_id":"rule\twith\nnewline\u0000null","path":"src/a\tb.java",
     "start":{"line":5},
     "extra":{"message":"msg\twith\nlines","severity":"warning",
       "metadata":{"subcategory":"sink\tX","confidence":"high\n","audit-hint":"hint\r\nmore"}}},
    {"check_id":"rule.dotdot","path":"../outside.java","start":{"line":1},
     "extra":{"severity":"ERROR","metadata":{}}},
    {"check_id":"rule.dotdot2","path":"a/../../outside.java","start":{"line":1},
     "extra":{"severity":"ERROR","metadata":{}}},
    {"check_id":"rule.ok","path":"src/ok.java","start":{"line":2},
     "extra":{"severity":"INFO","metadata":{}}}
  ],
  "paths": {"scanned": ["src/ok.java"], "skipped": ["vendor/a.js", "secret/.env"]}
}`
	res, err := parse(root, []byte(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if res.Total != 2 || len(res.Leads) != 2 {
		t.Fatalf("total=%d leads=%d, want 2/2 (leads: %+v)", res.Total, len(res.Leads), res.Leads)
	}
	for _, l := range res.Leads {
		for _, field := range []string{l.Severity, l.RuleID, l.RelPath, l.Sink, l.Confidence, l.Message, l.Hint} {
			if strings.ContainsAny(field, "\t\r\n\x00") {
				t.Fatalf("lead field still carries control chars: %q (%+v)", field, l)
			}
		}
	}
	// The sanitized warning lead (sorted after INFO? WARNING before INFO) is second.
	var warn Lead
	for _, l := range res.Leads {
		if l.RuleID == "rule with newline null" {
			warn = l
		}
	}
	if warn.RuleID == "" {
		t.Fatalf("sanitized lead missing: %+v", res.Leads)
	}
	if warn.RelPath != "src/a b.java" || warn.Sink != "sink X" || warn.Confidence != "HIGH" ||
		warn.Message != "msg with lines" || warn.Hint != "hint more" {
		t.Fatalf("sanitized fields wrong: %+v", warn)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "跳过") {
		t.Fatalf("paths.skipped should become a coverage warning: %v", res.Warnings)
	}
}

func TestWriteLeadsSanitizesAllColumns(t *testing.T) {
	dir := t.TempDir()
	res := &Result{Leads: []Lead{{
		Severity: "ERROR\t", RuleID: "r\t1\n", RelPath: "a\tb\r\nc.php", Line: 3,
		Sink: "s\tink", Confidence: "HI\tGH", Message: "m\nsg\x00x", Hint: "h\tr\ni",
	}}}
	p, err := WriteLeads(dir, res)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	body, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(body), "\n")
	if strings.ContainsAny(line, "\r\x00") {
		t.Fatalf("control chars survived into leads.txt: %q", line)
	}
	if strings.Count(line, "\t") != 6 {
		t.Fatalf("want 6 column separators, got %d: %q", strings.Count(line, "\t"), line)
	}
	if strings.Contains(line, "\n") {
		t.Fatalf("record was torn across lines: %q", line)
	}
	got, err := ReadLeads(dir)
	if err != nil || len(got) != 1 {
		t.Fatalf("read back: %d leads, %v", len(got), err)
	}
	if got[0].Severity != "ERROR" || got[0].RuleID != "r 1" || got[0].RelPath != "a b  c.php" ||
		got[0].Line != 3 || got[0].Sink != "s ink" || got[0].Confidence != "HI GH" ||
		got[0].Message != "m sg x" || got[0].Hint != "h r i" {
		t.Fatalf("roundtrip fields wrong: %+v", got[0])
	}
}

func TestSortLeadsUsesConfidence(t *testing.T) {
	leads := []Lead{
		{Severity: SeverityWarning, Confidence: "LOW", RelPath: "a.java", Line: 1, RuleID: "low"},
		{Severity: SeverityWarning, Confidence: "HIGH", RelPath: "z.java", Line: 9, RuleID: "high"},
		{Severity: SeverityWarning, Confidence: "", RelPath: "a.java", Line: 1, RuleID: "unknown"},
		{Severity: SeverityWarning, Confidence: "MEDIUM", RelPath: "m.java", Line: 2, RuleID: "medium"},
		{Severity: SeverityError, Confidence: "LOW", RelPath: "z.java", Line: 1, RuleID: "err-low"},
	}
	sortLeads(leads)
	want := []string{"err-low", "high", "medium", "low", "unknown"}
	for i, id := range want {
		if leads[i].RuleID != id {
			t.Fatalf("position %d = %q, want %q (all: %+v)", i, leads[i].RuleID, id, leads)
		}
	}
}

func TestPrepareRulesRepairsCorruptCache(t *testing.T) {
	cache := t.TempDir()
	dir, hash, err := PrepareRules(cache)
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		t.Fatalf("read rules dir: %v (%d entries)", err, len(ents))
	}
	victim := filepath.Join(dir, ents[0].Name())
	orig, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt one cached rule file: the cache must be rebuilt, not reused.
	if err := os.WriteFile(victim, []byte("corrupted: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir2, hash2, err := PrepareRules(cache)
	if err != nil {
		t.Fatalf("PrepareRules after corruption: %v", err)
	}
	if dir2 != dir || hash2 != hash {
		t.Fatalf("dir/hash changed: %q/%q vs %q/%q", dir2, hash2, dir, hash)
	}
	repaired, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(repaired) != string(orig) {
		t.Fatal("corrupt cache file was not re-extracted")
	}
	// Missing rule file must also be restored.
	if err := os.Remove(victim); err != nil {
		t.Fatal(err)
	}
	if _, _, err := PrepareRules(cache); err != nil {
		t.Fatalf("PrepareRules after deletion: %v", err)
	}
	ents2, err := os.ReadDir(dir)
	if err != nil || len(ents2) != len(ents) {
		t.Fatalf("cache file count after repair = %d, want %d (%v)", len(ents2), len(ents), err)
	}
}

func TestInspectRulesDirRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, maxRuleFileBytes+1)
	for i := range big {
		big[i] = 'a'
	}
	if err := os.WriteFile(filepath.Join(dir, "huge.yml"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InspectRulesDir(dir); err == nil || !strings.Contains(err.Error(), "过大") {
		t.Fatalf("oversized rule file should be rejected, got %v", err)
	}
}

func TestPatchIndexMDSkippedReplacesSuccessBlock(t *testing.T) {
	dir := t.TempDir()
	orig := "# 源码索引\n\n原有内容，不能被吞。\n"
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	ok := &Result{Total: 37, Files: 120, RulesHash: "abc123", Version: "1.157.0",
		BySeverity: map[string]int{SeverityError: 2}, ScannedAt: time.Now()}
	if err := PatchIndexMD(dir, ok); err != nil {
		t.Fatalf("patch ok: %v", err)
	}
	if err := PatchIndexMDSkipped(dir, "扫描器不可用（本次未扫描，旧线索可能已过期）"); err != nil {
		t.Fatalf("patch skipped: %v", err)
	}
	doc := string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, "原有内容，不能被吞") {
		t.Fatal("原有 INDEX.md 内容被破坏")
	}
	if n := strings.Count(doc, IndexMarkStart); n != 1 {
		t.Fatalf("块出现 %d 次，want 1", n)
	}
	if strings.Contains(doc, "命中：共 37 条") {
		t.Fatalf("未扫描后仍保留成功计数（Agent 会把它当本次结果）:\n%s", doc)
	}
	if !strings.Contains(doc, "本次未扫描/不可用") || !strings.Contains(doc, "可能已过期") {
		t.Fatalf("未扫描块文案不对:\n%s", doc)
	}
}

func TestRenderBlockHasGrepOutputModeAndTruncationWarning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, IndexFile), []byte("# 源码索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := &Result{Total: 10, Files: 3, BySeverity: map[string]int{SeverityError: 10},
		Leads:     []Lead{{Severity: SeverityError, RuleID: "r", RelPath: "a", Line: 1}},
		Truncated: true, ScannedAt: time.Now()}
	if err := PatchIndexMD(dir, res); err != nil {
		t.Fatalf("patch: %v", err)
	}
	doc := string(mustRead(t, filepath.Join(dir, IndexFile)))
	if !strings.Contains(doc, `output_mode="content"`) {
		t.Fatalf("Grep 指引缺少 output_mode=\"content\":\n%s", doc)
	}
	if !strings.Contains(doc, "⚠️") || !strings.Contains(doc, "清单不全") {
		t.Fatalf("截断告警缺失:\n%s", doc)
	}
}

// TestResolveBinaryBareNameDoesNotFallBackToCwd: a bare command name is resolved ONLY
// through PATH. A file with the same name in the working directory must not silently
// become the configured engine.
func TestResolveBinaryBareNameDoesNotFallBackToCwd(t *testing.T) {
	name := "semgrep-bare-cwd-test"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", t.TempDir())
	if got := ResolveBinary(name); got != name {
		t.Fatalf("ResolveBinary(%q) = %q, want unchanged", name, got)
	}
	if _, err := ResolveRunner(name); !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("bare name missing from PATH must be unavailable even if present in cwd, got %v", err)
	}
}

func TestResolveRunnerRequiresExecutableBitOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no execute-bit mode; regular-file check is covered elsewhere")
	}
	p := filepath.Join(t.TempDir(), "semgrep")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRunner(p); !errors.Is(err, ErrNotAvailable) {
		t.Fatalf("non-executable file must be rejected on Unix, got %v", err)
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRunner(p); err != nil {
		t.Fatalf("executable file should resolve: %v", err)
	}
}
