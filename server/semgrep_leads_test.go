package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/semgrep"
)

// leadsServer builds the smallest Server that can answer GET /api/tasks/{id}/leads:
// a Manager rooted at dir carrying one in-memory task, and no DB. The handler skips the
// run record when the id is not numeric, which is exactly what the mock fixtures use.
// validSemgrepRuleYAML is a minimal rule file accepted by InspectRulesDir (id plus the
// metadata columns leads.txt depends on).
const validSemgrepRuleYAML = "rules:\n" +
	"  - id: audit.custom.one\n" +
	"    languages: [generic]\n" +
	"    severity: ERROR\n" +
	"    message: test rule\n" +
	"    metadata:\n" +
	"      category: security\n" +
	"      subcategory: test\n" +
	"      confidence: HIGH\n" +
	"      audit-hint: test hint\n" +
	"    pattern: $X\n"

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
	if err := os.WriteFile(ruleFile, []byte(validSemgrepRuleYAML), 0o644); err != nil {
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
	if err := os.WriteFile(ruleFile, []byte(strings.Replace(validSemgrepRuleYAML, "message: test rule", "message: edited", 1)), 0o644); err != nil {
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
	if err := os.WriteFile(filepath.Join(dir, "nested", "custom.yaml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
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
		active  bool
		want    bool
	}{
		{"nil run", nil, 600, false, false},
		{"no started_at", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning}, 600, false, false},
		{"just started", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-time.Minute)}, 600, false, false},
		{"queued behind the gate", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-20 * time.Minute)}, 600, false, false},
		{"far past the budget", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-time.Hour)}, 600, false, true},
		{"zero timeout falls back to the default", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-time.Hour)}, 0, false, true},
		// A live scan goroutine (running or queued on the gate) must never be marked
		// stale, even if started_at is ancient: the UI would offer a rescan POST that
		// can only 409.
		{"active scan is never stale", &pgdb.SemgrepRun{Status: pgdb.ScanStatusRunning, StartedAt: started(-2 * time.Hour)}, 600, true, false},
	}
	for _, c := range cases {
		if got := semgrepRunStale(c.run, c.timeout, c.active); got != c.want {
			t.Errorf("%s: stale=%v want %v", c.name, got, c.want)
		}
	}
}

// TestTaskLeadsMissingFileReportsLeadsError pins P0-8: a run record saying "ok, 3 hits"
// while leads.txt is gone must not render as "没有命中任何规则". The error is a fixed
// user-facing phrase, never a host path or raw OS error.
func TestTaskLeadsMissingFileReportsLeadsError(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "tasks", "t1", "source")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	okRun := &pgdb.SemgrepRun{Status: pgdb.ScanStatusOK, Total: 3, Leads: 3}

	leads, path, errMsg := s.readTaskLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"}, okRun)
	if len(leads) != 0 || path != "" {
		t.Fatalf("missing leads file: leads=%v path=%q", leads, path)
	}
	if errMsg != "线索文件缺失" {
		t.Fatalf("leads_error=%q, want 线索文件缺失", errMsg)
	}

	// Any run record that claims hits (ok, or failed/unavailable carrying the previous
	// counts) must not be rendered as "没有命中任何规则" when leads.txt is gone.
	for _, run := range []*pgdb.SemgrepRun{
		{Status: pgdb.ScanStatusFailed, Total: 3},
		{Status: pgdb.ScanStatusUnavailable, Total: 2},
	} {
		_, _, msg := s.readTaskLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"}, run)
		if msg != "线索文件缺失" {
			t.Fatalf("run=%+v should set leads_error, got %q", run, msg)
		}
	}
	// No run / zero hits is a legitimate empty state.
	for _, run := range []*pgdb.SemgrepRun{
		nil,
		{Status: pgdb.ScanStatusOK, Total: 0},
		{Status: pgdb.ScanStatusFailed, Total: 0},
	} {
		_, _, msg := s.readTaskLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"}, run)
		if msg != "" {
			t.Fatalf("run=%+v should not set leads_error, got %q", run, msg)
		}
	}

	// The DTO carries the phrase under leads_error (omitempty when empty).
	b, err := json.Marshal(taskLeadsDTO{Engine: "semgrep", Leads: []taskLeadDTO{}, LeadsError: "线索文件缺失"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"leads_error":"线索文件缺失"`) {
		t.Fatalf("DTO JSON missing leads_error: %s", b)
	}
	b, _ = json.Marshal(taskLeadsDTO{Engine: "semgrep", Leads: []taskLeadDTO{}})
	if strings.Contains(string(b), "leads_error") {
		t.Fatalf("empty leads_error should be omitted: %s", b)
	}
}

// TestTaskLeadsReadFailureReportsLeadsError: an unreadable leads file (here: a line over
// the 1MiB scanner limit) must surface 读取线索文件失败 instead of an empty list.
func TestTaskLeadsReadFailureReportsLeadsError(t *testing.T) {
	dir := t.TempDir()
	out := writeLeads(t, dir, "tasks/t1/source", nil)
	huge := strings.Repeat("x", (1<<20)+1024)
	if err := os.WriteFile(filepath.Join(out, semgrep.DirName, semgrep.LeadsFile), []byte(huge+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	_, path, msg := s.readTaskLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"}, nil)
	if msg != "读取线索文件失败" {
		t.Fatalf("leads_error=%q, want 读取线索文件失败", msg)
	}
	if path != "" {
		t.Fatalf("failed read should not advertise leads_path, got %q", path)
	}
}

// TestTaskLeadsHandlerNoLeadsErrorWhenNeverScanned keeps the never-scanned empty state
// free of leads_error.
func TestTaskLeadsHandlerNoLeadsErrorWhenNeverScanned(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "t2", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, dto := getLeads(t, leadsServer(t, dir, "t-acme", "tasks/t2/source"), "t-acme")
	if code != http.StatusOK {
		t.Fatalf("status=%d", code)
	}
	if dto.LeadsError != "" {
		t.Fatalf("never scanned should not set leads_error: %q", dto.LeadsError)
	}
}

// TestSemgrepLeadsOnDiskRequiresIndexBlock pins P0-5: leads.txt alone is not reusable
// when INDEX.md lost its semgrep block — the agent reads INDEX.md, not the file.
func TestSemgrepLeadsOnDiskRequiresIndexBlock(t *testing.T) {
	out := t.TempDir()
	leadsDir := filepath.Join(out, semgrep.DirName)
	if err := os.MkdirAll(leadsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leadsDir, semgrep.LeadsFile), []byte("ERROR\tr\tA.java:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(out, semgrep.IndexFile)
	if err := os.WriteFile(indexPath, []byte("# 源码索引\n\n无块\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if semgrepLeadsOnDisk(out) {
		t.Fatal("leads.txt without INDEX.md block must not be reusable")
	}
	if err := semgrep.PatchIndexMD(out, &semgrep.Result{Total: 1, Files: 1}); err != nil {
		t.Fatal(err)
	}
	if !semgrepLeadsOnDisk(out) {
		t.Fatal("leads.txt + block should be reusable")
	}
	// Missing leads.txt is never reusable even with a block.
	if err := os.Remove(filepath.Join(leadsDir, semgrep.LeadsFile)); err != nil {
		t.Fatal(err)
	}
	if semgrepLeadsOnDisk(out) {
		t.Fatal("missing leads.txt must not be reusable")
	}
}

// TestRescanTaskLeadsRejectsWhenDeleting pins P0-4: a task inside the delete barrier
// must not start a new scan.
func TestRescanTaskLeadsRejectsWhenDeleting(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", nil)
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	s.engine = NewEngine(nil)
	if !s.engine.BeginDelete("t-acme") {
		t.Fatal("BeginDelete should succeed")
	}
	defer s.engine.AbortDelete("t-acme", false)

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/t-acme/leads/rescan", nil)
	req.SetPathValue("id", "t-acme")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d want 409 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "删除") && !strings.Contains(rec.Body.String(), "归档") {
		t.Fatalf("应说明任务正在删除/归档: %s", rec.Body.String())
	}
	if _, busy := semgrepInflight.Load("t-acme"); busy {
		t.Fatal("deleting task must not leave inflight marker")
	}
}

// TestWaitTaskQuiescentCancelsSemgrepScan verifies the delete/archive barrier cancels
// an in-flight scan and does not report quiescent until the scan goroutine exits.
func TestWaitTaskQuiescentCancelsSemgrepScan(t *testing.T) {
	s := &Server{
		engine:     NewEngine(nil),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	semgrepScansMu.Lock()
	semgrepScans["scan-task"] = &semgrepScanHandle{cancel: cancel, done: done}
	semgrepScansMu.Unlock()
	defer func() {
		semgrepScansMu.Lock()
		delete(semgrepScans, "scan-task")
		semgrepScansMu.Unlock()
	}()
	released := make(chan struct{})
	go func() {
		<-ctx.Done()
		<-released
		close(done)
	}()

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer waitCancel()
	if err := s.waitTaskQuiescent(waitCtx, "scan-task"); err == nil {
		t.Fatal("waitTaskQuiescent returned before the scan goroutine exited")
	}
	select {
	case <-ctx.Done():
	default:
		t.Fatal("waitTaskQuiescent did not cancel the in-flight scan")
	}
	close(released)
	doneCtx, doneCancel := context.WithTimeout(context.Background(), time.Second)
	defer doneCancel()
	if err := s.waitTaskQuiescent(doneCtx, "scan-task"); err != nil {
		t.Fatalf("wait after scan exit: %v", err)
	}
}

// TestCancelAllSemgrepScans cancels every registered scan and waits for all of them.
func TestCancelAllSemgrepScans(t *testing.T) {
	s := &Server{}
	type entry struct {
		id     string
		cancel context.CancelFunc
		done   chan struct{}
	}
	entries := []entry{}
	for _, id := range []string{"all-a", "all-b"} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		entries = append(entries, entry{id: id, cancel: cancel, done: done})
		go func(c context.Context, d chan struct{}) {
			<-c.Done()
			close(d)
		}(ctx, done)
		semgrepScansMu.Lock()
		semgrepScans[id] = &semgrepScanHandle{cancel: cancel, done: done}
		semgrepScansMu.Unlock()
	}
	defer func() {
		semgrepScansMu.Lock()
		for _, e := range entries {
			delete(semgrepScans, e.id)
		}
		semgrepScansMu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.CancelAllSemgrepScans(ctx); err != nil {
		t.Fatalf("CancelAllSemgrepScans: %v", err)
	}
	for _, e := range entries {
		select {
		case <-e.done:
		default:
			t.Fatalf("scan %s not waited", e.id)
		}
	}
}

// TestSemgrepRulesDirRejectsTaskSourceTree: data/tasks holds uploaded audited source;
// pointing rules_dir at it would feed user source into semgrep as rule YAML. Reject it
// in the settings validator and in the resolved effective settings (including symlinks).
func TestSemgrepRulesDirRejectsTaskSourceTree(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	taskRules := filepath.Join(dataDir, "tasks", "t1", "source")
	if err := os.MkdirAll(taskRules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskRules, "evil.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dataDir, "t-acme", "tasks/t1/source")

	if _, err := s.normalizeSemgrepRulesDir(taskRules); err == nil {
		t.Fatal("rules_dir under data/tasks must be rejected")
	}
	if err := validateSemgrepRulesDir(taskRules, dataDir); err == nil {
		t.Fatal("validateSemgrepRulesDir must reject data/tasks")
	}
	// The shape-only package helper still accepts it; only the server-aware path knows dataDir.
	if _, err := normalizeSemgrepRulesDir(taskRules); err != nil {
		t.Fatalf("shape validation should pass for a valid rule dir: %v", err)
	}
	// A normal rules directory outside data/tasks is accepted.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "custom.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := s.normalizeSemgrepRulesDir(outside); err != nil || got == "" {
		t.Fatalf("outside rules dir should be accepted: %q, %v", got, err)
	}

	t.Setenv("ARTEX_SEMGREP_RULES_DIR", taskRules)
	if _, err := s.semgrepSettingsE(); err == nil {
		t.Fatal("semgrepSettingsE must reject configured rules_dir under data/tasks")
	}
	if _, err := s.semgrepSettingsViewE(); err == nil {
		t.Fatal("semgrepSettingsViewE must reject configured rules_dir under data/tasks")
	}
	// Background wrapper must NOT drop the invalid rules dir or fall back to built-in
	// rules: the scan fails explicitly at rule preparation instead.
	if cfg := s.semgrepSettings(); cfg.RulesDir == "" {
		t.Fatal("background settings must preserve invalid rules dir instead of falling back to built-in rules")
	} else if _, _, rerr := s.semgrepRulesFor(cfg); rerr == nil {
		t.Fatal("preserved invalid rules dir must fail rule preparation")
	}
	// A symlink pointing into data/tasks is resolved and rejected as well.
	link := filepath.Join(t.TempDir(), "rules-link")
	if err := os.Symlink(taskRules, link); err == nil {
		if _, err := s.normalizeSemgrepRulesDir(link); err == nil {
			t.Fatal("symlink into data/tasks must be rejected")
		}
	}
	// The whole data directory, its uploads subtree and its ancestors are rejected too:
	// pointing rules_dir at data/ (or above it) would feed task source into semgrep.
	if err := validateSemgrepRulesDir(dataDir, dataDir); err == nil {
		t.Fatal("data dir itself must be rejected as rules_dir")
	}
	uploads := filepath.Join(dataDir, "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uploads, "r.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateSemgrepRulesDir(uploads, dataDir); err == nil {
		t.Fatal("data/uploads must be rejected as rules_dir")
	}
	if err := validateSemgrepRulesDir(filepath.Dir(dataDir), dataDir); err == nil {
		t.Fatal("ancestor of data dir must be rejected as rules_dir")
	}
	if err := validateSemgrepRulesDir(filepath.Join(dataDir, "tasks", "t1", "source"), dataDir); err == nil {
		t.Fatal("data/tasks subtree must be rejected as rules_dir")
	}
}

func TestSemgrepSettingsViewAvailability(t *testing.T) {
	isolateSemgrepEnv(t)
	dir := t.TempDir()
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")

	view, err := s.semgrepSettingsViewE()
	if err != nil {
		t.Fatalf("view E: %v", err)
	}
	if view.Available {
		t.Fatal("unconfigured engine must report available=false")
	}
	bin := writeFakeSemgrep(t, "fake")
	t.Setenv("ARTEX_SEMGREP_BIN", bin)
	view, err = s.semgrepSettingsViewE()
	if err != nil {
		t.Fatalf("view E with bin: %v", err)
	}
	if !view.Available || view.Effective == "" {
		t.Fatalf("configured executable should be available: %+v", view)
	}
	t.Setenv("ARTEX_SEMGREP", "off")
	view, err = s.semgrepSettingsViewE()
	if err != nil {
		t.Fatalf("view E disabled: %v", err)
	}
	if view.Available || !view.Disabled || view.Effective != "" {
		t.Fatalf("disabled engine must report available=false/effective empty: %+v", view)
	}
}

func TestNormalizeSemgrepSettingsUpdateIsAtomic(t *testing.T) {
	bin := writeFakeSemgrep(t, "fake")
	badRules := t.TempDir() // no rule files -> invalid
	b := "  " + bin + "  "
	r := badRules
	binSet, binVal, rulesSet, rulesVal, err := normalizeSemgrepSettingsUpdate(&b, &r, "")
	if err == nil {
		t.Fatal("invalid rules dir should fail validation")
	}
	if binSet || rulesSet || binVal != "" || rulesVal != "" {
		t.Fatalf("failed validation must not return a partial update: binSet=%v rulesSet=%v", binSet, rulesSet)
	}

	goodRules := t.TempDir()
	if err := os.WriteFile(filepath.Join(goodRules, "custom.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	r2 := "  " + goodRules + "  "
	binSet, binVal, rulesSet, rulesVal, err = normalizeSemgrepSettingsUpdate(&b, &r2, "")
	if err != nil || !binSet || !rulesSet {
		t.Fatalf("valid update: binSet=%v rulesSet=%v err=%v", binSet, rulesSet, err)
	}
	if binVal != bin {
		t.Fatalf("bin = %q, want trimmed %q", binVal, bin)
	}
	if !filepath.IsAbs(rulesVal) {
		t.Fatalf("rules dir should be normalized absolute, got %q", rulesVal)
	}

	var keys []string
	err = applySemgrepSettingsPatch(binSet, binVal, rulesSet, rulesVal, func(_ string, args ...any) error {
		keys = append(keys, args[0].(string))
		return nil
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(keys) != 2 || keys[0] != settingSemgrepBin || keys[1] != settingSemgrepRulesDir {
		t.Fatalf("applied keys = %v", keys)
	}

	calls := 0
	err = applySemgrepSettingsPatch(true, "x", true, "y", func(_ string, args ...any) error {
		calls++
		if calls == 2 {
			return errors.New("db failure")
		}
		return nil
	})
	if err == nil || calls != 2 {
		t.Fatalf("second write failure should surface: calls=%d err=%v", calls, err)
	}
}

func TestRescanTaskLeadsCooldown(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", nil)
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")

	semgrepRescanMu.Lock()
	semgrepRescanAt["t-acme"] = time.Now()
	semgrepRescanMu.Unlock()
	t.Cleanup(func() {
		semgrepRescanMu.Lock()
		delete(semgrepRescanAt, "t-acme")
		semgrepRescanMu.Unlock()
	})

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/t-acme/leads/rescan", nil)
	req.SetPathValue("id", "t-acme")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d want 429 (%s)", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra == "" {
		t.Fatal("429 response should carry Retry-After seconds")
	} else if n, err := strconv.Atoi(ra); err != nil || n <= 0 {
		t.Fatalf("Retry-After = %q, want positive integer seconds", ra)
	}
	if !strings.Contains(rec.Body.String(), "频繁") {
		t.Fatalf("cooldown response should be Chinese and actionable: %s", rec.Body.String())
	}
	if _, busy := semgrepInflight.Load("t-acme"); busy {
		t.Fatal("cooldown rejection must not leave inflight marker")
	}
}

func TestSemgrepRescanCooldownHelpers(t *testing.T) {
	const id = "cool-test"
	semgrepRescanMu.Lock()
	delete(semgrepRescanAt, id)
	semgrepRescanMu.Unlock()
	t.Cleanup(func() {
		semgrepRescanMu.Lock()
		delete(semgrepRescanAt, id)
		semgrepRescanMu.Unlock()
	})
	if d := semgrepRescanRemaining(id); d != 0 {
		t.Fatalf("fresh id remaining = %v", d)
	}
	semgrepMarkRescan(id)
	if d := semgrepRescanRemaining(id); d <= 0 || d > semgrepRescanCooldown {
		t.Fatalf("marked id remaining = %v", d)
	}
	semgrepRescanMu.Lock()
	semgrepRescanAt[id] = time.Now().Add(-2 * semgrepRescanCooldown)
	semgrepRescanMu.Unlock()
	if d := semgrepRescanRemaining(id); d != 0 {
		t.Fatalf("expired id remaining = %v", d)
	}
	semgrepRescanMu.Lock()
	_, still := semgrepRescanAt[id]
	semgrepRescanMu.Unlock()
	if still {
		t.Fatal("expired cooldown entry should be pruned")
	}
}

func TestNewSemgrepSettingsFileUniqueAndCleaned(t *testing.T) {
	dir := t.TempDir()
	p1, clean1, err := newSemgrepSettingsFile(dir)
	if err != nil {
		t.Fatalf("create 1: %v", err)
	}
	p2, clean2, err := newSemgrepSettingsFile(dir)
	if err != nil {
		t.Fatalf("create 2: %v", err)
	}
	if p1 == p2 {
		t.Fatalf("two scans got the same settings file: %q", p1)
	}
	if filepath.Dir(p1) != dir || !strings.HasSuffix(p1, ".yml") {
		t.Fatalf("settings path shape wrong: %q", p1)
	}
	if _, err := os.Stat(p1); err != nil {
		t.Fatalf("settings file not created: %v", err)
	}
	clean1()
	clean2()
	for _, p := range []string{p1, p2} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("settings file not removed after cleanup: %q (%v)", p, err)
		}
	}
}

func TestSemgrepFailureDetailClassification(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"exit code", &semgrep.ExitCodeError{Code: 2, Stderr: "/host/path secret"}, "扫描器退出码 2"},
		{"timeout", semgrep.ErrTimeout, "扫描超时"},
		{"deadline", context.DeadlineExceeded, "扫描超时"},
		{"canceled", context.Canceled, "扫描已取消"},
		{"parse", semgrep.ErrParseOutput, "解析扫描输出失败"},
		{"empty", semgrep.ErrEmptyOutput, "扫描器未产生输出"},
		{"unavailable", semgrep.ErrNotAvailable, "扫描器不可用"},
		{"unknown hides raw error", errors.New("open C:\\secret\\path: permission denied"), "扫描失败"},
	}
	for _, c := range cases {
		got := semgrepFailureDetail(c.err)
		if got != c.want {
			t.Errorf("%s: detail = %q, want %q", c.name, got, c.want)
		}
		if strings.Contains(got, "secret") || strings.Contains(got, "C:\\") {
			t.Errorf("%s: detail leaked raw error/path: %q", c.name, got)
		}
	}
}

func TestNotifyLeadsAppendsTrigger(t *testing.T) {
	tsk := &Task{ID: "1", notify: make(chan struct{}, 1)}
	tsk.NotifyLeads("共 2 条线索（ERROR 1 / WARNING 1 / INFO 0）")
	select {
	case <-tsk.notify:
	default:
		t.Fatal("NotifyLeads did not signal the planner channel")
	}
	tsk.trigMu.Lock()
	evs := append([]agent.TriggerEvent(nil), tsk.pendingTriggers...)
	tsk.trigMu.Unlock()
	if len(evs) != 1 || evs[0].Kind != "leads" || !strings.Contains(evs[0].Detail, "共 2 条线索") {
		t.Fatalf("pendingTriggers = %+v", evs)
	}
	// Empty summary is ignored.
	tsk.NotifyLeads("   ")
	tsk.trigMu.Lock()
	n := len(tsk.pendingTriggers)
	tsk.trigMu.Unlock()
	if n != 1 {
		t.Fatalf("empty summary appended a trigger: %d", n)
	}
}

func TestNotifyLeadsIfRunningSkipsInactiveTask(t *testing.T) {
	dir := t.TempDir()
	tsk := &Task{ID: "1", notify: make(chan struct{}, 1)}
	m := &Manager{dir: dir, tasks: map[string]*Task{"1": tsk}}
	s := &Server{m: m, engine: NewEngine(nil)}
	res := &semgrep.Result{Total: 3, BySeverity: map[string]int{semgrep.SeverityError: 1, semgrep.SeverityWarning: 2}}
	s.notifyLeadsIfRunning("1", res)
	s.notifyLeadsIfRunning("missing", res)
	select {
	case <-tsk.notify:
		t.Fatal("inactive/created task must not be woken by a scan")
	default:
	}
	tsk.trigMu.Lock()
	if len(tsk.pendingTriggers) != 0 {
		tsk.trigMu.Unlock()
		t.Fatalf("inactive task got triggers: %+v", tsk.pendingTriggers)
	}
	tsk.trigMu.Unlock()

	// Once the engine loops are running for this task, a finished scan wakes the
	// planner with a Kind=="leads" trigger carrying the counts.
	s.engine.started.Store("1", true)
	s.notifyLeadsIfRunning("1", res)
	select {
	case <-tsk.notify:
	default:
		t.Fatal("running task was not woken")
	}
	tsk.trigMu.Lock()
	defer tsk.trigMu.Unlock()
	if len(tsk.pendingTriggers) != 1 || tsk.pendingTriggers[0].Kind != "leads" ||
		!strings.Contains(tsk.pendingTriggers[0].Detail, "共 3 条线索") ||
		!strings.Contains(tsk.pendingTriggers[0].Detail, "ERROR 1") {
		t.Fatalf("running task triggers = %+v", tsk.pendingTriggers)
	}
}

func TestPatchIndexSkippedReplacesOldSuccessBlock(t *testing.T) {
	dir := t.TempDir()
	outDir := writeLeads(t, dir, "tasks/t1/source", nil)
	indexPath := filepath.Join(outDir, semgrep.IndexFile)
	if err := os.WriteFile(indexPath, []byte("# 源码索引\n\n原有内容\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := &semgrep.Result{Total: 12, Files: 3, RulesHash: "h", Version: "v",
		BySeverity: map[string]int{semgrep.SeverityError: 12}, ScannedAt: time.Now()}
	if err := semgrep.PatchIndexMD(outDir, old); err != nil {
		t.Fatalf("patch old success: %v", err)
	}
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	s.patchIndexSkipped("t-acme", "tasks/t1/source", outDir, "扫描器不可用")
	doc := string(mustReadServer(t, indexPath))
	if !strings.Contains(doc, "原有内容") {
		t.Fatal("original INDEX.md content lost")
	}
	if strings.Contains(doc, "命中：共 12 条") {
		t.Fatalf("old success counts survived skipped patch:\n%s", doc)
	}
	if !strings.Contains(doc, "本次未扫描/不可用") || !strings.Contains(doc, "可能已过期") {
		t.Fatalf("skipped block wording missing:\n%s", doc)
	}
}

func mustReadServer(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// semgrepFailingDriver makes every database/sql connection attempt fail, letting the
// HTTP handlers be tested for their 503 behaviour without PostgreSQL.
type semgrepFailingDriver struct{}

func (semgrepFailingDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("simulated-db-failure-secret")
}

var semgrepFailingDriverOnce sync.Once

func failingPG(t *testing.T) *pgdb.DB {
	t.Helper()
	semgrepFailingDriverOnce.Do(func() {
		sql.Register("semgrep-failing-pg", semgrepFailingDriver{})
	})
	sqlDB, err := sql.Open("semgrep-failing-pg", "dsn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &pgdb.DB{DB: sqlDB}
}

func TestSemgrepHandlersReportDBUnavailable(t *testing.T) {
	isolateSemgrepEnv(t)
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", nil)
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	s.m.pg = failingPG(t)

	// GET leads -> 503 with a fixed Chinese message, never the raw DB error.
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/t-acme/leads", nil)
	req.SetPathValue("id", "t-acme")
	rec := httptest.NewRecorder()
	s.taskLeads(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("taskLeads status=%d want 503 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "读取静态扫描配置失败") || strings.Contains(rec.Body.String(), "simulated-db-failure") {
		t.Fatalf("taskLeads body leaks raw error or wrong text: %s", rec.Body.String())
	}

	// POST rescan -> 503, no inflight marker left behind.
	req = httptest.NewRequest(http.MethodPost, "/api/tasks/t-acme/leads/rescan", nil)
	req.SetPathValue("id", "t-acme")
	rec = httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("rescanTaskLeads status=%d want 503 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "读取静态扫描配置失败") || strings.Contains(rec.Body.String(), "simulated-db-failure") {
		t.Fatalf("rescanTaskLeads body leaks raw error or wrong text: %s", rec.Body.String())
	}
	if _, busy := semgrepInflight.Load("t-acme"); busy {
		t.Fatal("DB failure must not leave inflight marker")
	}

	// GET settings -> 503.
	rec = httptest.NewRecorder()
	s.getSettings(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("getSettings status=%d want 503 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "读取静态扫描配置失败") || strings.Contains(rec.Body.String(), "simulated-db-failure") {
		t.Fatalf("getSettings body leaks raw error or wrong text: %s", rec.Body.String())
	}

	if _, err := s.semgrepSettingsE(); err == nil {
		t.Fatal("semgrepSettingsE should surface DB failure")
	}
	if _, err := s.semgrepSettingsViewE(); err == nil {
		t.Fatal("semgrepSettingsViewE should surface DB failure")
	}
	// Background wrapper degrades to config/env instead of panicking or failing a task.
	if cfg := s.semgrepSettings(); cfg.Bin != "" || cfg.RulesDir != "" {
		t.Fatalf("fallback should use config/env (empty here), got %+v", cfg)
	}
	_ = s.semgrepSettingsView()
}

// TestLaunchSemgrepScanQueuedCancelCleansUp: a scan waiting for the global gate that
// gets cancelled must still release its inflight marker and scan handle and record a
// terminal state (here: no DB, so we assert cleanup).
func TestLaunchSemgrepScanQueuedCancelCleansUp(t *testing.T) {
	isolateSemgrepEnv(t)
	gate := semgrepGateFor(1)
	// Fill every slot so the scan is guaranteed to wait on the gate.
	for i := 0; i < cap(gate); i++ {
		gate <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(gate); i++ {
			<-gate
		}
	}()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "1", "tasks/1/source")
	s.ctx = context.Background()
	cfg := config.Semgrep{
		Bin: writeFakeSemgrep(t, "fake"), TimeoutSeconds: 5, MaxLeads: 10, Jobs: 1, Concurrency: 1,
	}
	semgrepInflight.Store("1", struct{}{})
	t.Cleanup(func() { semgrepInflight.Delete("1") })
	if err := s.launchSemgrepScan("1", "tasks/1/source", cfg); err != nil {
		t.Fatalf("launchSemgrepScan: %v", err)
	}
	if !s.cancelSemgrepScan("1") {
		t.Fatal("queued scan handle not found to cancel")
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.waitSemgrepScan(waitCtx, "1"); err != nil {
		t.Fatalf("queued scan did not exit after cancel: %v", err)
	}
	if _, busy := semgrepInflight.Load("1"); busy {
		t.Fatal("inflight marker left behind after queued cancel")
	}
	if s.semgrepScanActive("1") {
		t.Fatal("scan handle left registered after queued cancel")
	}
}

// TestRunSemgrepScanUnavailableRewritesOldIndex: when the engine is configured but
// missing, the old successful INDEX.md block must be replaced with a "not scanned"
// warning instead of letting the agent read stale counts as current.
func TestRunSemgrepScanUnavailableRewritesOldIndex(t *testing.T) {
	isolateSemgrepEnv(t)
	dir := t.TempDir()
	outDir := writeLeads(t, dir, "tasks/1/source", nil)
	indexPath := filepath.Join(outDir, semgrep.IndexFile)
	if err := os.WriteFile(indexPath, []byte("# 源码索引\n\n原有内容\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := &semgrep.Result{Total: 9, Files: 2, BySeverity: map[string]int{semgrep.SeverityError: 9}, ScannedAt: time.Now()}
	if err := semgrep.PatchIndexMD(outDir, old); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "1", "tasks/1/source")
	cfg := config.Semgrep{
		Bin: filepath.Join(t.TempDir(), "missing-semgrep"), TimeoutSeconds: 5, MaxLeads: 10, Jobs: 1,
	}
	s.runSemgrepScanCtx(context.Background(), "1", "tasks/1/source", cfg)
	doc := string(mustReadServer(t, indexPath))
	if strings.Contains(doc, "命中：共 9 条") {
		t.Fatalf("unavailable scan left old success counts in INDEX.md:\n%s", doc)
	}
	if !strings.Contains(doc, "本次未扫描/不可用") || !strings.Contains(doc, "可能已过期") {
		t.Fatalf("unavailable scan did not mark INDEX.md stale:\n%s", doc)
	}
}
