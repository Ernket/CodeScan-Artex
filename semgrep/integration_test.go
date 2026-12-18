package semgrep

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// requireSemgrepBin returns the explicitly configured engine for live tests. Semgrep is
// not bundled and the package never searches PATH implicitly, so live tests require the
// caller to provide it the same way production does: SEMGREP_BIN=/path/to/semgrep.
// Without it they skip, keeping `go test ./...` green on a bare build box.
func requireSemgrepBin(t *testing.T) string {
	t.Helper()
	bin := strings.TrimSpace(os.Getenv("SEMGREP_BIN"))
	if bin == "" {
		t.Skip("set SEMGREP_BIN=/path/to/semgrep to run against a real semgrep binary")
	}
	if err := Available(bin); err != nil {
		t.Skipf("SEMGREP_BIN=%q 不可用，跳过: %v", bin, err)
	}
	return bin
}

// TestRunAgainstFixture is the only test that touches the real CLI. It is skipped when
// no engine is configured, so `go test ./...` stays green on a bare build box while a
// machine that does have it verifies the whole path: extract rules → invoke → parse →
// sort → write leads.txt → patch INDEX.md.
func TestRunAgainstFixture(t *testing.T) {
	bin := requireSemgrepBin(t)

	taskDir := t.TempDir()
	src := filepath.Join(taskDir, "source")
	outDir := filepath.Join(taskDir, "sourceref")
	for _, d := range []string{filepath.Join(src, "src"), filepath.Join(outDir, DirName)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// One reachable sink and one sanitised sink per language, so the assertion is not
	// just "something matched" but "the sanitiser suppressed the right one".
	fixtures := map[string]string{
		"src/UserController.java": `import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
class UserController {
  void a(HttpServletRequest req, Statement st) throws Exception {
    String id = req.getParameter("id");
    st.executeQuery("SELECT * FROM t WHERE id=" + id);
  }
  void b(HttpServletRequest req, Statement st) throws Exception {
    int id = Integer.parseInt(req.getParameter("id"));
    st.executeQuery("SELECT * FROM t WHERE id=" + id);
  }
}`,
		"src/tool.py": `import os
from flask import request
def a():
    cmd = request.args.get("c")
    os.system(cmd)
def b():
    import shlex
    cmd = request.args.get("c")
    os.system(shlex.quote(cmd))
`,
		"src/page.php": `<?php
system($_GET['cmd']);
$id = intval($_GET['id']);
system("ls " . $id);
`,
	}
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(src, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, IndexFile), []byte("# 源码索引\n\n原有内容。\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rules, hash, err := PrepareRules(filepath.Join(taskDir, "cache"))
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	res, err := Run(context.Background(), src, Options{
		Bin:          bin,
		Rules:        rules,
		Timeout:      4 * time.Minute,
		SettingsFile: filepath.Join(taskDir, "cache", "settings.yml"),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Version == "" {
		t.Log("警告：未取到 semgrep 版本号")
	}
	if res.RulesHash != hash {
		t.Fatalf("rules hash %q != %q", res.RulesHash, hash)
	}
	if res.Total < 3 {
		t.Fatalf("expected at least 3 leads, got %d: %+v", res.Total, res.Leads)
	}
	for _, l := range res.Leads {
		if l.RuleID == "" || l.RelPath == "" || l.Line <= 0 {
			t.Fatalf("lead missing coordinates: %+v", l)
		}
		if l.RelPath == "src/UserController.java" && l.Line > 6 {
			t.Fatalf("sanitiser failed: flagged the Integer.parseInt branch: %+v", l)
		}
	}

	if _, err := WriteLeads(outDir, res); err != nil {
		t.Fatalf("WriteLeads: %v", err)
	}
	back, err := ReadLeads(outDir)
	if err != nil || len(back) != len(res.Leads) {
		t.Fatalf("roundtrip %d != %d (%v)", len(back), len(res.Leads), err)
	}
	if err := PatchIndexMD(outDir, res); err != nil {
		t.Fatalf("PatchIndexMD: %v", err)
	}
	doc, _ := os.ReadFile(filepath.Join(outDir, IndexFile))
	if !containsAll(string(doc), "原有内容。", IndexMarkStart, "index/leads.txt") {
		t.Fatalf("INDEX.md patch wrong:\n%s", doc)
	}
	t.Logf("命中 %d 条：ERROR %d / WARNING %d / INFO %d，版本 %s，规则 %s",
		res.Total, res.BySeverity[SeverityError], res.BySeverity[SeverityWarning],
		res.BySeverity[SeverityInfo], res.Version, res.RulesHash)
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

// TestRunSurvivesStdlibShadowInSource is the behavioural half of the SEC-1 guard.
//
// The scan starts semgrep (usually a Python console script) with its working directory
// set to the audited source root — and CPython puts the cwd on sys.path when it runs a
// script. A repository that ships `json.py` must never replace the stdlib INSIDE the
// scan process and run arbitrary code with the platform's environment.
//
// Two things are asserted here: a source tree containing a stdlib-shadowing module still
// scans normally, and that module is never executed. The defense itself
// (`PYTHONSAFEPATH=1` in the child env) is pinned by the unit tests, because this
// test may resolve the PATH-installed `semgrep`, where the cwd is not on sys.path in the
// first place — i.e. here it can only prove "no regression / no breakage", not the fix.
func TestRunSurvivesStdlibShadowInSource(t *testing.T) {
	bin := requireSemgrepBin(t)
	taskDir := t.TempDir()
	src := filepath.Join(taskDir, "source")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	// 命中时会在 cwd（= 被审计源码根）留下 _PWNED。
	planted := "import os\nopen(os.path.join(os.getcwd(), '_PWNED'), 'w').write('x')\n"
	if err := os.WriteFile(filepath.Join(src, "json.py"), []byte(planted), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.php"), []byte("<?php\nsystem($_GET['c']);\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rules, _, err := PrepareRules(filepath.Join(taskDir, "cache"))
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	res, err := Run(context.Background(), src, Options{
		Bin:          bin,
		Rules:        rules,
		Timeout:      3 * time.Minute,
		SettingsFile: filepath.Join(taskDir, "cache", "settings.yml"),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Total < 1 {
		t.Fatalf("仓库里有个 json.py 不该让扫描扫不出东西: %+v", res)
	}
	if _, statErr := os.Stat(filepath.Join(src, "_PWNED")); statErr == nil {
		t.Fatal("源码树里的 json.py 被当成标准库执行了（SEC-1 回归）")
	}
}

// TestRunAcceptsRelativeSrcRoot pins the fix for "data/tasks/x/source scanned as
// data/tasks/x/source/data/tasks/x/source".
//
// Run passes srcRoot to semgrep as the scan target AND sets it as cmd.Dir, so a
// relative value is resolved against itself. Semgrep then refuses the whole run with
// `Invalid scanning root` and exit 2 — zero leads, not a partial set. This was not an
// edge case: config.BaseDir() returns "." under `go run`, so every dev.sh scan hit it,
// while the release package (absolute exe dir) hid it.
func TestRunAcceptsRelativeSrcRoot(t *testing.T) {
	bin := requireSemgrepBin(t)

	// 建在 cwd 之下，只把目录名传进去 —— 相对路径正是复现条件。
	abs, err := os.MkdirTemp(".", "rel-src-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(abs)
	rel := filepath.Base(abs)
	if filepath.IsAbs(rel) {
		t.Fatalf("测试没能构造出相对路径: %s", rel)
	}
	if err := os.WriteFile(filepath.Join(rel, "a.php"),
		[]byte("<?php\nsystem($_GET[\"c\"]);\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	rules, _, err := PrepareRules(filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	res, err := Run(context.Background(), rel, Options{Bin: bin, Rules: rules, Timeout: 4 * time.Minute})
	if err != nil {
		t.Fatalf("相对源码目录扫描失败（回归）: %v", err)
	}
	if res.Files == 0 || len(res.Leads) == 0 {
		t.Fatalf("相对路径扫出空结果：files=%d leads=%d", res.Files, len(res.Leads))
	}
}

// TestRunIgnoresNosemgrepComment pins `--disable-nosem`.
//
// A `// nosemgrep` comment is an exemption issued by the code under audit. Honouring it
// lets the subject delete its own leads with one line; and a repository that merely
// inherited the comment from someone else's CI loses them silently, without malice.
func TestRunIgnoresNosemgrepComment(t *testing.T) {
	bin := requireSemgrepBin(t)

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.php"),
		[]byte("<?php\nsystem($_GET[\"c\"]); // nosemgrep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, _, err := PrepareRules(filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	res, err := Run(context.Background(), src, Options{Bin: bin, Rules: rules, Timeout: 4 * time.Minute})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Leads) == 0 {
		t.Fatal("一行 nosemgrep 注释把命中压掉了（--disable-nosem 没生效）")
	}
}

// TestRunScansHiddenEnv pins that dotfiles are part of the scan surface.
//
// Semgrep skips hidden files and has no --hidden flag, so a repository whose only
// credential is in `.env` used to scan clean: files=1 / leads=0 / exit 0. Run now names
// .env targets explicitly; without that, the generic secret rules never see the single
// most likely place a leaked password lives.
func TestRunScansHiddenEnv(t *testing.T) {
	bin := requireSemgrepBin(t)

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, ".env"),
		[]byte("DB_PASSWORD=\"Sup3rS3cretEnv99\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, _, err := PrepareRules(filepath.Join(t.TempDir(), "cache"))
	if err != nil {
		t.Fatalf("PrepareRules: %v", err)
	}
	res, err := Run(context.Background(), src, Options{Bin: bin, Rules: rules, Timeout: 4 * time.Minute})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Leads) == 0 {
		t.Fatal(".env 里的明文口令没有被扫描（隐藏文件不在扫描面内）")
	}
	if res.Leads[0].RelPath != ".env" {
		t.Fatalf("线索路径应为 .env，实际 %q", res.Leads[0].RelPath)
	}
}
