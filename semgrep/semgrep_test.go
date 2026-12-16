package semgrep

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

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
	res := &Result{Total: 3, Files: 9, RulesHash: "abc123", Version: "1.189.0",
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

	env := childEnv("/our/settings.yml", []string{"ARTEX_SEMGREP_SITE=/pkg/site-packages"})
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
	if v := seen["ARTEX_SEMGREP_SITE"]; v != "/pkg/site-packages" {
		t.Fatalf("ARTEX_SEMGREP_SITE = %q, want /pkg/site-packages", v)
	}
	// 宿主机上的 Python 变量必须整个消失：内置运行时的解释器会被 PYTHONHOME 带偏。
	if v, ok := seen["PYTHONHOME"]; ok {
		t.Fatalf("PYTHONHOME 未被清除：%q", v)
	}
	if v, ok := seen["PYTHONPATH"]; ok {
		t.Fatalf("PYTHONPATH 未被清除：%q", v)
	}
	// PYTHONSAFEPATH 相反：必须被强制为 1。它把 cwd（=被审计源码根）挡在 sys.path 之外，
	// 否则仓库里的 json.py 会顶替标准库并在扫描进程里执行。
	if v := seen["PYTHONSAFEPATH"]; v != "1" {
		t.Fatalf("PYTHONSAFEPATH = %q, want 1", v)
	}
}

// stageBundle lays out the package tree build.sh produces and returns the two paths
// that matter to the resolver.
func stageBundle(t *testing.T, exeDir string) (interp, site string) {
	t.Helper()
	root := filepath.Join(exeDir, bundledRoot, "python")
	if runtime.GOOS == "windows" {
		interp = filepath.Join(root, "python.exe")
		site = filepath.Join(root, "Lib", "site-packages")
	} else {
		interp = filepath.Join(root, "bin", "python3")
		site = filepath.Join(root, "lib", "python3.12", "site-packages")
	}
	for _, f := range []string{interp} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(""), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(site, 0o755); err != nil {
		t.Fatal(err)
	}
	return interp, site
}

// TestAvailableSeesBundledRuntime pins the availability probe to the same resolution
// order Run uses. They must agree: if Available() said "no engine" for a package that
// ships its own runtime, every task would be recorded as unavailable / skipped and the
// release build would look like semgrep was never installed.
func TestAvailableSeesBundledRuntime(t *testing.T) {
	exeDir := t.TempDir()
	stageBundle(t, exeDir)

	orig := executablePath
	executablePath = func() (string, error) { return filepath.Join(exeDir, "artex"), nil }
	t.Cleanup(func() { executablePath = orig })

	if err := Available(""); err != nil {
		t.Fatalf("内置运行时在场时 Available 报不可用: %v", err)
	}
}

// TestBundledRunnerAt checks the package layout build.sh produces: the interpreter
// is what we start, and it is started with the -c bootstrap rather than as a
// `semgrep` binary (`python -m semgrep` exits 2).
func TestBundledRunnerAt(t *testing.T) {
	exeDir := t.TempDir()
	interp, site := stageBundle(t, exeDir)

	r, ok := bundledRunnerAt(exeDir)
	if !ok {
		t.Fatal("bundledRunnerAt 没有识别出完整布局")
	}
	if r.Bin != interp {
		t.Fatalf("Bin = %q, want %q", r.Bin, interp)
	}
	if len(r.Args) != 3 || r.Args[0] != "-P" || r.Args[1] != "-c" || !strings.Contains(r.Args[2], "pysemgrep") {
		t.Fatalf("Args 不是 -P -c 启动器：%v", r.Args)
	}
	if len(r.Env) != 1 || r.Env[0] != "ARTEX_SEMGREP_SITE="+site {
		t.Fatalf("Env = %v, want ARTEX_SEMGREP_SITE=%s", r.Env, site)
	}

	// 缺 site-packages 时必须判为不可用，否则会去跑一个必然 import 失败的解释器。
	if err := os.RemoveAll(site); err != nil {
		t.Fatal(err)
	}
	if _, ok := bundledRunnerAt(exeDir); ok {
		t.Fatal("site-packages 缺失时仍被判为可用")
	}
}

// TestChildEnvForcesSafePath covers the inheritance direction too: a host-level
// PYTHONSAFEPATH=0 must be REPLACED, not shadowed — same reasoning as the metrics var.
func TestChildEnvForcesSafePath(t *testing.T) {
	t.Setenv("PYTHONSAFEPATH", "0")
	env := childEnv("", nil)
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

	// .gitignore 只有在 .git 存在时才影响扫描（semgrep 那时只扫 git 跟踪的文件）。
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
	if len(got) != 2 {
		t.Fatalf(".git + .gitignore 未被告警: %v", got)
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

	got := hiddenEnvTargets(root)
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
}
