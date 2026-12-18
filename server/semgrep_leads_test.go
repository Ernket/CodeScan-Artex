package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/semgrep"
)

// leadsServer builds the smallest Server that can answer GET /api/tasks/{id}/leads:
// a Manager rooted at dir carrying one in-memory task, and no DB. The handler skips the
// run record when the id is not numeric, which is exactly what the mock fixtures use.
func leadsServer(t *testing.T, dir, taskID, sourceRel string) *Server {
	t.Helper()
	m := &Manager{dir: dir, tasks: map[string]*Task{taskID: {ID: taskID, SourcePath: sourceRel}}}
	return &Server{m: m}
}

// isolateSemgrepEnv clears every external Semgrep input for one test. TestMain turns
// the scanner off for the package; the opt-in tests below need a clean slate instead.
func isolateSemgrepEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	t.Setenv("ARTEX_SEMGREP", "")
	t.Setenv("ARTEX_SEMGREP_BIN", "")
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", "")
	t.Setenv("ARTEX_SEMGREP_TIMEOUT", "")
	t.Setenv("ARTEX_SEMGREP_MAX_LEADS", "")
	t.Setenv("ARTEX_SEMGREP_JOBS", "")
	t.Setenv("ARTEX_SEMGREP_CONCURRENCY", "")
}

func writeFakeSemgrep(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "semgrep")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeLeads drops a leads.txt where the handler looks for it: sourceref/index under the
// task directory, a sibling of source/.
func writeLeads(t *testing.T, dir, sourceRel string, lines []string) string {
	t.Helper()
	src := filepath.Join(dir, filepath.FromSlash(sourceRel))
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	idx := filepath.Join(filepath.Dir(src), SourceRefDirName, semgrep.DirName)
	if err := os.MkdirAll(idx, 0o755); err != nil {
		t.Fatal(err)
	}
	body := ""
	for _, l := range lines {
		body += l + "\n"
	}
	if err := os.WriteFile(filepath.Join(idx, semgrep.LeadsFile), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(filepath.Dir(src), SourceRefDirName)
}

func getLeads(t *testing.T, s *Server, taskID string) (int, taskLeadsDTO) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/leads", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.taskLeads(rec, req)
	var dto taskLeadsDTO
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatalf("decode body: %v (%s)", err, rec.Body.String())
		}
	}
	return rec.Code, dto
}

// TestTaskLeadsServesWhatTheAgentSaw pins the contract of the 扫描线索 tab: the list it
// renders must be parsed from leads.txt, not from a second copy cached elsewhere, or the
// UI and the agent can disagree about which files to look at.
func TestTaskLeadsServesWhatTheAgentSaw(t *testing.T) {
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", []string{
		"ERROR\taudit.java.sql-concat-taint\tWeb.java:42\tsql\tHIGH\t请求参数拼进 SQL\t若走 #{} 则误报",
		"WARNING\taudit.generic.hardcoded-secret\tconf/app.yml:7\tsecret\tMEDIUM\t疑似硬编码凭证\t先判真假",
	})
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")

	code, dto := getLeads(t, s, "t-acme")
	if code != http.StatusOK {
		t.Fatalf("status=%d", code)
	}
	if len(dto.Leads) != 2 {
		t.Fatalf("leads=%d want 2 (%+v)", len(dto.Leads), dto.Leads)
	}
	first := dto.Leads[0]
	if first.Severity != "ERROR" || first.RuleID != "audit.java.sql-concat-taint" ||
		first.RelPath != "Web.java" || first.Line != 42 || first.Sink != "sql" ||
		first.Confidence != "HIGH" || first.Hint == "" {
		t.Fatalf("lead parsed wrong: %+v", first)
	}
	if dto.Engine != "semgrep" {
		t.Fatalf("engine=%q", dto.Engine)
	}
	if dto.LeadsPath != SourceRefDirName+"/"+semgrep.DirName+"/"+semgrep.LeadsFile {
		t.Fatalf("leads_path=%q", dto.LeadsPath)
	}
	if dto.Truncated {
		t.Fatal("no run record exists, so the list cannot be marked truncated")
	}
}

// TestTaskLeadsEmptyStateIsNotAnError covers the three ways a task can legitimately have
// no leads — never scanned, no source tree, scan produced nothing — and requires all of
// them to be a 200 with an empty array, never a 500 and never null (the table maps over
// the array unconditionally).
func TestTaskLeadsEmptyStateIsNotAnError(t *testing.T) {
	// (a) scanned, zero hits: leads.txt exists but is empty.
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", nil)
	code, dto := getLeads(t, leadsServer(t, dir, "t-acme", "tasks/t1/source"), "t-acme")
	if code != http.StatusOK || dto.Leads == nil || len(dto.Leads) != 0 {
		t.Fatalf("empty scan: status=%d leads=%v", code, dto.Leads)
	}

	// (b) never scanned: sourceref/ does not exist at all.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, "tasks", "t2", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, dto = getLeads(t, leadsServer(t, dir2, "t-acme", "tasks/t2/source"), "t-acme")
	if code != http.StatusOK || len(dto.Leads) != 0 || dto.LeadsPath != "" {
		t.Fatalf("never scanned: status=%d leads=%v path=%q", code, dto.Leads, dto.LeadsPath)
	}

	// (c) unknown task id.
	if code, _ := getLeads(t, leadsServer(t, dir, "t-acme", "tasks/t1/source"), "nope"); code != http.StatusNotFound {
		t.Fatalf("unknown task: status=%d want 404", code)
	}
}

// TestRescanTaskLeadsRejectsWhenBusy proves the 409 that keeps a user from stacking scans
// on one task: the per-task inflight marker is the only thing preventing a second CLI
// process from writing the same leads.txt.
func TestRescanTaskLeadsRejectsWhenBusy(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", nil)
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")

	semgrepInflight.Store("t-acme", struct{}{})
	defer semgrepInflight.Delete("t-acme")

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/t-acme/leads/rescan", nil)
	req.SetPathValue("id", "t-acme")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d want 409 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "已有扫描在进行中") {
		t.Fatalf("请求应命中单飞锁而不是配置关闭：%s", rec.Body.String())
	}
}

// TestTaskLeadsReportsUnconfiguredNotEnabled pins the opt-in contract at the API layer:
// with no semgrep executable configured, the feature is simply not enabled. It must not
// claim a scan will run automatically, and it must not pretend the engine is missing
// from an otherwise-enabled setup.
func TestTaskLeadsReportsUnconfiguredNotEnabled(t *testing.T) {
	isolateSemgrepEnv(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "t1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	code, dto := getLeads(t, s, "t-acme")
	if code != http.StatusOK {
		t.Fatalf("status=%d", code)
	}
	if dto.Disabled {
		t.Fatal("未配置不是显式 disabled")
	}
	if dto.Configured || dto.Available {
		t.Fatalf("空 bin 不应启用扫描: configured=%v available=%v", dto.Configured, dto.Available)
	}
	if dto.Run != nil {
		t.Fatalf("未启用时不应产生扫描状态行: %+v", dto.Run)
	}
}

// TestTaskLeadsReportsConfiguredExecutable: an explicitly configured path turns the
// feature on; a configured-but-missing path is a different state (configured, not
// available) so the UI can show an actionable error instead of "not enabled".
func TestTaskLeadsReportsConfiguredExecutable(t *testing.T) {
	isolateSemgrepEnv(t)
	bin := writeFakeSemgrep(t, "fake")
	t.Setenv("ARTEX_SEMGREP_BIN", bin)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "t1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	_, dto := getLeads(t, s, "t-acme")
	if !dto.Configured || !dto.Available || dto.Disabled {
		t.Fatalf("显式配置应启用且可用: configured=%v available=%v disabled=%v", dto.Configured, dto.Available, dto.Disabled)
	}

	missing := filepath.Join(t.TempDir(), "no-such-semgrep")
	t.Setenv("ARTEX_SEMGREP_BIN", missing)
	_, dto = getLeads(t, s, "t-acme")
	if !dto.Configured || dto.Available {
		t.Fatalf("缺失的显式路径应为 configured=true/available=false: %+v", dto)
	}
}

// TestRescanTaskLeadsRejectsWhenNotConfigured: a manual rescan cannot opt the feature
// in on its own. Nothing is queued and no inflight marker is left behind.
func TestRescanTaskLeadsRejectsWhenNotConfigured(t *testing.T) {
	isolateSemgrepEnv(t)
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", nil)
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/t-acme/leads/rescan", nil)
	req.SetPathValue("id", "t-acme")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d want 409 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "未启用") {
		t.Fatalf("应说明未启用: %s", rec.Body.String())
	}
	if _, busy := semgrepInflight.Load("t-acme"); busy {
		t.Fatal("未启用时不应留下 inflight 标记")
	}
}

// TestValidateSemgrepBin pins the server-side validation of the settings-page value:
// empty clears the override, an executable or a directory containing one is accepted,
// and a typo is rejected before it can silently disable every later scan.
func TestValidateSemgrepBin(t *testing.T) {
	if err := validateSemgrepBin(""); err != nil {
		t.Fatalf("空值应允许（清除覆盖）: %v", err)
	}
	if err := validateSemgrepBin("   "); err != nil {
		t.Fatalf("空白应等同空值: %v", err)
	}
	bin := writeFakeSemgrep(t, "fake")
	if err := validateSemgrepBin(bin); err != nil {
		t.Fatalf("存在的可执行文件应通过: %v", err)
	}
	if err := validateSemgrepBin(filepath.Dir(bin)); err != nil {
		t.Fatalf("包含 semgrep 的目录应通过: %v", err)
	}
	if err := validateSemgrepBin(filepath.Join(t.TempDir(), "no-such-semgrep")); err == nil {
		t.Fatal("不存在的路径应被拒绝")
	}
	if err := validateSemgrepBin(t.TempDir()); err == nil {
		t.Fatal("不含 semgrep 的目录应被拒绝")
	}
}

// TestSemgrepCustomRulesDirAndBuiltinFallback covers the runtime rule-directory
// contract end to end on the server side (no engine or DB needed):
//   - nothing configured -> embedded packs are extracted under the data cache and
//     their content hash is used;
//   - a custom directory configured through env/config -> it is used directly and its
//     hash changes as soon as a rule file is edited, without any rebuild;
//   - a configured-but-missing directory is an error (never a silent fallback to the
//     built-in packs);
//   - clearing the configuration falls back to the built-in packs again.
func TestSemgrepCustomRulesDirAndBuiltinFallback(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	s := leadsServer(t, dataDir, "t-acme", "tasks/t1/source")

	cfg := s.semgrepSettings()
	if cfg.RulesDir != "" {
		t.Fatalf("未配置 rules_dir 时应为空，得到 %q", cfg.RulesDir)
	}
	builtinDir, builtinHash, err := s.semgrepRulesFor(cfg)
	if err != nil {
		t.Fatalf("内置规则准备失败: %v", err)
	}
	wantBuiltin := semgrep.RulesHash()
	if wantBuiltin == "" || builtinHash != wantBuiltin {
		t.Fatalf("内置规则 hash = %q, want %q", builtinHash, wantBuiltin)
	}
	if !strings.HasPrefix(builtinDir, filepath.Join(dataDir, "cache", "semgrep")+string(os.PathSeparator)) {
		t.Fatalf("内置规则应释放到数据目录缓存，实际 %q", builtinDir)
	}
	if got, herr := s.semgrepRulesHash(cfg); herr != nil || got != wantBuiltin {
		t.Fatalf("复用判断用 hash = %q (%v), want %q", got, herr, wantBuiltin)
	}

	rulesDir := t.TempDir()
	ruleFile := filepath.Join(rulesDir, "custom.yml")
	if err := os.WriteFile(ruleFile, []byte("rules:\n  - id: audit.custom.one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", rulesDir)
	cfg = s.semgrepSettings()
	rawAbsRules, aerr := filepath.Abs(rulesDir)
	if aerr != nil {
		t.Fatal(aerr)
	}
	if cfg.RulesDir != filepath.Clean(rawAbsRules) {
		t.Fatalf("自定义规则目录应解析为绝对路径 %q，得到 %q", rawAbsRules, cfg.RulesDir)
	}
	absRules := rawAbsRules
	if real, rerr := filepath.EvalSymlinks(absRules); rerr == nil {
		absRules = real
	}
	customDir, customHash, err := s.semgrepRulesFor(cfg)
	if err != nil {
		t.Fatalf("自定义规则目录应可用: %v", err)
	}
	if customDir != absRules {
		t.Fatalf("自定义规则应直接使用用户目录 %q，得到 %q", absRules, customDir)
	}
	if customHash == "" || customHash == builtinHash {
		t.Fatalf("自定义规则 hash 异常: %q（内置 %q）", customHash, builtinHash)
	}
	if got, herr := s.semgrepRulesHash(cfg); herr != nil || got != customHash {
		t.Fatalf("复用判断应使用自定义规则 hash %q，得到 %q (%v)", customHash, got, herr)
	}

	// Editing the rule file changes the hash on the next resolution: existing tasks
	// will no longer reuse leads produced by the old content.
	if err := os.WriteFile(ruleFile, []byte("rules:\n  - id: audit.custom.one\n    severity: ERROR\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, editedHash, err := s.semgrepRulesFor(s.semgrepSettings())
	if err != nil {
		t.Fatalf("编辑后规则目录应仍可用: %v", err)
	}
	if editedHash == customHash {
		t.Fatal("编辑规则文件后 hash 未变化，下次扫描会错误复用旧线索")
	}

	// A configured-but-broken directory must fail loudly, not quietly scan with the
	// built-in rules the user intended to replace.
	missing := filepath.Join(t.TempDir(), "removed-rules")
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", missing)
	cfg = s.semgrepSettings()
	if _, _, err := s.semgrepRulesFor(cfg); err == nil {
		t.Fatal("配置的规则目录不存在时应报错，而不是回退内置规则")
	}
	if _, err := s.semgrepRulesHash(cfg); err == nil {
		t.Fatal("规则目录不可用时复用判断应视为不可复用（返回错误）")
	}

	// Removing the override falls back to the embedded built-in packs.
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", "")
	cfg = s.semgrepSettings()
	fallbackDir, fallbackHash, err := s.semgrepRulesFor(cfg)
	if err != nil || fallbackHash != wantBuiltin || fallbackDir != builtinDir {
		t.Fatalf("清空配置后应回退内置规则: dir=%q hash=%q err=%v", fallbackDir, fallbackHash, err)
	}
}

// TestNormalizeSemgrepRulesDir pins the settings-page validation for the rules dir.
func TestNormalizeSemgrepRulesDir(t *testing.T) {
	if got, err := normalizeSemgrepRulesDir("  "); err != nil || got != "" {
		t.Fatalf("空值应清除覆盖: got=%q err=%v", got, err)
	}
	if _, err := normalizeSemgrepRulesDir(t.TempDir()); err == nil {
		t.Fatal("没有规则文件的目录应被拒绝")
	}
	file := filepath.Join(t.TempDir(), "rules.yml")
	if err := os.WriteFile(file, []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeSemgrepRulesDir(file); err == nil {
		t.Fatal("文件路径（非目录）应被拒绝")
	}
	if _, err := normalizeSemgrepRulesDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("不存在的目录应被拒绝")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "custom.yaml"), []byte("rules: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := normalizeSemgrepRulesDir("  " + dir + "  ")
	if err != nil {
		t.Fatalf("合法规则目录应通过: %v", err)
	}
	want, _ := filepath.Abs(dir)
	if real, rerr := filepath.EvalSymlinks(want); rerr == nil {
		want = real
	}
	if got != want {
		t.Fatalf("规范化路径 = %q, want %q", got, want)
	}
}

// TestSemgrepRunStale pins the second line of defence against a row stuck on 'running'.
// Startup recovery rewrites those rows, but a process that never restarts (scan goroutine
// killed by a panic recovered elsewhere, clock skew, an older binary) would still show
// "扫描中" forever — and disable the only button that can fix it.
func TestSemgrepRunStale(t *testing.T) {
	started := func(d time.Duration) *time.Time {
		v := time.Now().Add(d)
		return &v
	}
	cases := []struct {
		name    string
		run     *pgdb.SemgrepRun
		timeout int
		want    bool
	}{
		{"nil run", nil, 600, false},
		{"no started_at", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning}, 600, false},
		{"just started", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-time.Minute)}, 600, false},
		{"queued behind the gate", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-20 * time.Minute)}, 600, false},
		{"far past the budget", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-time.Hour)}, 600, true},
		{"zero timeout falls back to the default", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-time.Hour)}, 0, true},
	}
	for _, c := range cases {
		if got := semgrepRunStale(c.run, c.timeout); got != c.want {
			t.Errorf("%s: stale=%v want %v", c.name, got, c.want)
		}
	}
}
