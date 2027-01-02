package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/semgrep"
)

// ------------------------- fake PostgreSQL driver -------------------------

type fakeSemgrepExec struct {
	query string
	args  []driver.Value
}

type fakeSemgrepDB struct {
	mu        sync.Mutex
	settings  map[string]string
	prev      *pgdb.SemgrepRun
	execs     []fakeSemgrepExec
	failBegin bool

	dispositions     []pgdb.LeadDisposition
	failDispositions bool
}

func (f *fakeSemgrepDB) recordExec(q string, args []driver.NamedValue) {
	vals := make([]driver.Value, len(args))
	for i, a := range args {
		vals[i] = a.Value
	}
	f.mu.Lock()
	f.execs = append(f.execs, fakeSemgrepExec{query: q, args: vals})
	f.mu.Unlock()
}

func (f *fakeSemgrepDB) lastExec(substr string) (fakeSemgrepExec, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.execs) - 1; i >= 0; i-- {
		if strings.Contains(f.execs[i].query, substr) {
			return f.execs[i], true
		}
	}
	return fakeSemgrepExec{}, false
}

func (f *fakeSemgrepDB) setPrev(r *pgdb.SemgrepRun) {
	f.mu.Lock()
	f.prev = r
	f.mu.Unlock()
}

func (f *fakeSemgrepDB) setDispositions(items ...pgdb.LeadDisposition) {
	f.mu.Lock()
	f.dispositions = items
	f.mu.Unlock()
}

func (f *fakeSemgrepDB) setFailDispositions(v bool) {
	f.mu.Lock()
	f.failDispositions = v
	f.mu.Unlock()
}

type fakeSemgrepConnector struct{ db *fakeSemgrepDB }

func (c fakeSemgrepConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeSemgrepConn{db: c.db}, nil
}
func (c fakeSemgrepConnector) Driver() driver.Driver { return fakeSemgrepDriver{} }

type fakeSemgrepDriver struct{}

func (fakeSemgrepDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("fake driver: use connector")
}

type fakeSemgrepConn struct{ db *fakeSemgrepDB }

func (c *fakeSemgrepConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("fake driver: prepare unsupported")
}
func (c *fakeSemgrepConn) Close() error { return nil }
func (c *fakeSemgrepConn) Begin() (driver.Tx, error) {
	return nil, errors.New("fake driver: tx unsupported")
}

func (c *fakeSemgrepConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.db.failBegin && strings.Contains(query, "INSERT INTO task_semgrep_runs") {
		return nil, errors.New("simulated-begin-failure-secret")
	}
	c.db.recordExec(query, args)
	return driver.RowsAffected(0), nil
}

func (c *fakeSemgrepConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.db.recordExec(query, args)
	switch {
	case strings.Contains(query, "FROM settings"):
		key := ""
		if len(args) > 0 {
			key, _ = args[0].Value.(string)
		}
		c.db.mu.Lock()
		val, ok := c.db.settings[key]
		c.db.mu.Unlock()
		if ok {
			return &fakeSemgrepRows{cols: []string{"value"}, rows: [][]driver.Value{{val}}}, nil
		}
		return &fakeSemgrepRows{cols: []string{"value"}}, nil
	case strings.Contains(query, "FROM task_lead_dispositions"):
		c.db.mu.Lock()
		if c.db.failDispositions {
			c.db.mu.Unlock()
			return nil, errors.New("simulated-disposition-failure-secret")
		}
		disps := append([]pgdb.LeadDisposition(nil), c.db.dispositions...)
		c.db.mu.Unlock()
		rows := make([][]driver.Value, 0, len(disps))
		for _, d := range disps {
			rows = append(rows, []driver.Value{
				d.TaskID, d.LeadKey, d.Status, d.Detail, int64(d.FindingID), d.UpdatedAt,
			})
		}
		return &fakeSemgrepRows{
			cols: []string{"task_id", "lead_key", "status", "detail", "finding_id", "updated_at"},
			rows: rows,
		}, nil
	case strings.Contains(query, "FROM task_semgrep_runs"):
		c.db.mu.Lock()
		prev := c.db.prev
		c.db.mu.Unlock()
		if prev == nil {
			return &fakeSemgrepRows{cols: semgrepRunCols()}, nil
		}
		row := []driver.Value{
			prev.TaskID, prev.Engine, prev.Status,
			int64(prev.Leads), int64(prev.Total), int64(prev.Files), int64(prev.Errors),
			prev.EngineVer, prev.RulesHash, prev.Detail,
		}
		var started, finished any
		if prev.StartedAt != nil {
			started = *prev.StartedAt
		}
		if prev.FinishedAt != nil {
			finished = *prev.FinishedAt
		}
		row = append(row, started, finished, prev.UpdatedAt)
		return &fakeSemgrepRows{cols: semgrepRunCols(), rows: [][]driver.Value{row}}, nil
	default:
		return &fakeSemgrepRows{}, nil
	}
}

func semgrepRunCols() []string {
	return []string{"task_id", "engine", "status", "leads", "total", "files", "errors",
		"engine_version", "rules_hash", "detail", "started_at", "finished_at", "updated_at"}
}

type fakeSemgrepRows struct {
	cols []string
	rows [][]driver.Value
	i    int
}

func (r *fakeSemgrepRows) Columns() []string { return r.cols }
func (r *fakeSemgrepRows) Close() error      { return nil }
func (r *fakeSemgrepRows) Next(dest []driver.Value) error {
	if r.i >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.i])
	r.i++
	return nil
}

func newFakeSemgrepDB(t *testing.T) (*fakeSemgrepDB, *pgdb.DB) {
	t.Helper()
	f := &fakeSemgrepDB{settings: map[string]string{}}
	sqlDB := sql.OpenDB(fakeSemgrepConnector{db: f})
	t.Cleanup(func() { _ = sqlDB.Close() })
	return f, &pgdb.DB{DB: sqlDB}
}

func execStr(t *testing.T, e fakeSemgrepExec, i int) string {
	t.Helper()
	s, ok := e.args[i].(string)
	if !ok {
		t.Fatalf("arg %d = %#v, want string", i, e.args[i])
	}
	return s
}

func execInt(t *testing.T, e fakeSemgrepExec, i int) int64 {
	t.Helper()
	switch v := e.args[i].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	default:
		t.Fatalf("arg %d = %#v, want int64", i, e.args[i])
		return 0
	}
}

// finishArgs extracts (status, leads, total, files, errs, engineVer, rulesHash, detail)
// from a FinishSemgrepRun exec.
func finishArgs(t *testing.T, e fakeSemgrepExec) (string, int64, int64, int64, int64, string, string, string) {
	t.Helper()
	if len(e.args) != 9 {
		t.Fatalf("Finish args = %#v, want 9", e.args)
	}
	return execStr(t, e, 1), execInt(t, e, 2), execInt(t, e, 3), execInt(t, e, 4),
		execInt(t, e, 5), execStr(t, e, 6), execStr(t, e, 7), execStr(t, e, 8)
}

func writeIndexSuccess(t *testing.T, outDir string) {
	t.Helper()
	indexPath := filepath.Join(outDir, semgrep.IndexFile)
	if err := os.WriteFile(indexPath, []byte("# 源码索引\n\n原有内容\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := &semgrep.Result{Total: 9, Files: 2, Version: "1.157.0", RulesHash: "old",
		BySeverity: map[string]int{semgrep.SeverityError: 9}, ScannedAt: time.Now()}
	if err := semgrep.PatchIndexMD(outDir, old); err != nil {
		t.Fatal(err)
	}
}

func readIndex(t *testing.T, outDir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(outDir, semgrep.IndexFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ------------------------------- tests ------------------------------------

func TestTaskLeadsConfigInvalidReturns200WithDTO(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	taskRules := filepath.Join(dataDir, "tasks", "t1", "source")
	if err := os.MkdirAll(taskRules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskRules, "evil.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", taskRules)
	writeLeads(t, dataDir, "tasks/t1/source", []string{
		"ERROR\tr\tA.java:1\ts\tHIGH\tm\th",
	})
	s := leadsServer(t, dataDir, "t-acme", "tasks/t1/source")

	code, dto := getLeads(t, s, "t-acme")
	if code != http.StatusOK {
		t.Fatalf("status=%d want 200 with config_error (%+v)", code, dto)
	}
	if dto.ConfigError != semgrepConfigInvalidMsg {
		t.Fatalf("config_error=%q, want %q", dto.ConfigError, semgrepConfigInvalidMsg)
	}
	if !dto.Configured || dto.Available {
		t.Fatalf("configured=%v available=%v, want true/false", dto.Configured, dto.Available)
	}
	if len(dto.Leads) != 1 {
		t.Fatalf("leads still served from disk, got %d", len(dto.Leads))
	}

	// rescan must return an actionable 409 (not "retry later" 503) and leave no inflight.
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/t-acme/leads/rescan", nil)
	req.SetPathValue("id", "t-acme")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("rescan status=%d want 409 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "规则目录配置无效") || strings.Contains(rec.Body.String(), "请稍后重试") {
		t.Fatalf("rescan body not actionable: %s", rec.Body.String())
	}
	if _, busy := semgrepInflight.Load("t-acme"); busy {
		t.Fatal("config error must not leave inflight marker")
	}
}

func TestSemgrepSettingsViewDegradedKeepsStoredFields(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	taskRules := filepath.Join(dataDir, "tasks", "t1", "source")
	if err := os.MkdirAll(taskRules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taskRules, "evil.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := writeFakeSemgrep(t, "fake")
	fdb, pg := newFakeSemgrepDB(t)
	fdb.settings[settingSemgrepBin] = bin
	fdb.settings[settingSemgrepRulesDir] = taskRules
	s := leadsServer(t, dataDir, "t-acme", "tasks/t1/source")
	s.m.pg = pg

	if _, err := s.semgrepSettingsViewE(); err == nil {
		t.Fatal("semgrepSettingsViewE must reject invalid rules_dir")
	}
	view := s.semgrepSettingsView()
	if view.Stored != bin {
		t.Fatalf("Stored = %q, want %q", view.Stored, bin)
	}
	if view.RulesStored != taskRules {
		t.Fatalf("RulesStored = %q, want %q", view.RulesStored, taskRules)
	}
	if view.Effective == "" || !view.Available {
		t.Fatalf("effective bin should still be shown/available: %+v", view)
	}
	if view.RulesEffective == "" {
		t.Fatalf("invalid rules dir should remain visible for the admin to fix: %+v", view)
	}
}

func TestSemgrepReuseDecision(t *testing.T) {
	okRun := &pgdb.SemgrepRun{Status: pgdb.ScanStatusOK, RulesHash: "h1", EngineVer: "1.157.0"}
	cases := []struct {
		name   string
		run    *pgdb.SemgrepRun
		want   string
		cached string
		disk   bool
		expect bool
	}{
		// A cache miss (engine upgrade/switch or server restart) is not proof of a
		// version match: the recorded run must not be reused.
		{"cache miss with recorded version does not reuse", okRun, "h1", "", true, false},
		{"version matches", okRun, "h1", "1.157.0", true, true},
		{"version mismatch", okRun, "h1", "1.158.0", true, false},
		{"unknown recorded version tolerated with cached probe", &pgdb.SemgrepRun{Status: pgdb.ScanStatusOK, RulesHash: "h1"}, "h1", "1.158.0", true, true},
		{"unknown recorded version tolerated on cache miss", &pgdb.SemgrepRun{Status: pgdb.ScanStatusOK, RulesHash: "h1"}, "h1", "", true, true},
		{"nil run", nil, "h1", "", true, false},
		{"not on disk", okRun, "h1", "", false, false},
		{"empty want hash", okRun, "", "", true, false},
		{"failed status", &pgdb.SemgrepRun{Status: pgdb.ScanStatusFailed, RulesHash: "h1"}, "h1", "", true, false},
		{"hash mismatch", okRun, "h2", "", true, false},
	}
	for _, c := range cases {
		if got := semgrepReuseDecision(c.run, c.want, c.cached, c.disk); got != c.expect {
			t.Errorf("%s: reuse=%v want %v", c.name, got, c.expect)
		}
	}
}

func TestSemgrepLeadsOnDiskRejectsFailureAndSkippedBlocks(t *testing.T) {
	out := writeLeads(t, t.TempDir(), "tasks/t1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	if err := os.WriteFile(filepath.Join(out, semgrep.IndexFile), []byte("# 索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if semgrepLeadsOnDisk(out) {
		t.Fatal("no block must not be reusable")
	}
	if err := semgrep.PatchIndexMDFailed(out, "失败"); err != nil {
		t.Fatal(err)
	}
	if semgrepLeadsOnDisk(out) {
		t.Fatal("failure block must not be reusable")
	}
	if err := semgrep.PatchIndexMDSkipped(out, "未扫描"); err != nil {
		t.Fatal(err)
	}
	if semgrepLeadsOnDisk(out) {
		t.Fatal("skipped block must not be reusable")
	}
	if err := semgrep.PatchIndexMD(out, &semgrep.Result{Total: 1, Files: 1, BySeverity: map[string]int{semgrep.SeverityError: 1}, ScannedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if !semgrepLeadsOnDisk(out) {
		t.Fatal("success block + leads.txt should be reusable")
	}
}

func TestEnsureSemgrepLeadsDisabledMarksOldBlock(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP", "off")
	dir := t.TempDir()
	outDir := writeLeads(t, dir, "tasks/t1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	writeIndexSuccess(t, outDir)
	s := leadsServer(t, dir, "t-acme", "tasks/t1/source")
	s.EnsureSemgrepLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"})
	doc := readIndex(t, outDir)
	if strings.Contains(doc, "命中：共 9 条") {
		t.Fatalf("disabled feature left old success counts in INDEX:\n%s", doc)
	}
	if !strings.Contains(doc, "本次未扫描/不可用") || !strings.Contains(doc, "已关闭") {
		t.Fatalf("disabled feature should mark old block stale:\n%s", doc)
	}

	// Unconfigured (not disabled) behaves the same when an old block exists.
	isolateSemgrepEnv(t)
	dir2 := t.TempDir()
	outDir2 := writeLeads(t, dir2, "tasks/t1/source", nil)
	writeIndexSuccess(t, outDir2)
	s2 := leadsServer(t, dir2, "t-acme", "tasks/t1/source")
	s2.EnsureSemgrepLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"})
	doc2 := readIndex(t, outDir2)
	if !strings.Contains(doc2, "本次未扫描/不可用") || !strings.Contains(doc2, "未配置") {
		t.Fatalf("unconfigured feature should mark old block stale:\n%s", doc2)
	}

	// Never enabled: no INDEX.md is created and nothing is written.
	dir3 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir3, "tasks", "t1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	s3 := leadsServer(t, dir3, "t-acme", "tasks/t1/source")
	s3.EnsureSemgrepLeads(&Task{ID: "t-acme", SourcePath: "tasks/t1/source"})
	if _, err := os.Stat(filepath.Join(dir3, "tasks", "t1", "sourceref", semgrep.IndexFile)); !os.IsNotExist(err) {
		t.Fatalf("never-enabled task should not get an INDEX file: %v", err)
	}
}

func TestRecordSemgrepRunUnavailableRetainsPreviousMetadata(t *testing.T) {
	fdb, pg := newFakeSemgrepDB(t)
	prev := &pgdb.SemgrepRun{
		TaskID: 1, Engine: "semgrep", Status: pgdb.ScanStatusOK,
		Leads: 12, Total: 15, Files: 3, Errors: 1,
		EngineVer: "1.157.0", RulesHash: "rules-abc",
	}
	fdb.setPrev(prev)
	s := leadsServer(t, t.TempDir(), "1", "tasks/1/source")
	s.m.pg = pg
	for _, status := range []string{pgdb.ScanStatusUnavailable, pgdb.ScanStatusSkipped} {
		s.recordSemgrepRun(1, "1", status, "本次未扫描", nil, true)
		exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
		if !ok {
			t.Fatal("FinishSemgrepRun exec not recorded")
		}
		gotStatus, leads, total, files, errs, ver, hash, detail := finishArgs(t, exec)
		if gotStatus != status || leads != 12 || total != 15 || files != 3 || errs != 1 ||
			ver != "1.157.0" || hash != "rules-abc" || detail != "本次未扫描" {
			t.Fatalf("%s: finish args = %s/%d/%d/%d/%d/%s/%s/%s", status, gotStatus, leads, total, files, errs, ver, hash, detail)
		}
	}
}

func TestRunSemgrepScanSuccessFlow(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dataDir, "tasks", "1", "sourceref")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, semgrep.IndexFile), []byte("# 源码索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, dataDir, "1", "tasks/1/source")
	s.m.pg = pg

	oldRun := semgrepRun
	t.Cleanup(func() { semgrepRun = oldRun })
	var gotOpt semgrep.Options
	semgrepRun = func(_ context.Context, _ string, opt semgrep.Options) (*semgrep.Result, error) {
		gotOpt = opt
		return &semgrep.Result{
			Leads:      []semgrep.Lead{{Severity: semgrep.SeverityError, RuleID: "r", RelPath: "a.php", Line: 1}},
			Total:      1,
			Files:      1,
			Errors:     1,
			Version:    "1.157.0",
			RulesHash:  "h",
			BySeverity: map[string]int{semgrep.SeverityError: 1},
			Warnings:   []string{"覆盖面告警"},
			ScannedAt:  time.Now(),
		}, nil
	}
	cfg := config.Semgrep{Bin: writeFakeSemgrep(t, "fake"), TimeoutSeconds: 5, MaxLeads: 10, Jobs: 1}
	s.runSemgrepScanCtx(context.Background(), "1", "tasks/1/source", cfg)

	leads, err := semgrep.ReadLeads(outDir)
	if err != nil || len(leads) != 1 {
		t.Fatalf("leads.txt = %v (%v)", leads, err)
	}
	if !semgrep.HasIndexSuccessBlock(filepath.Join(outDir, semgrep.IndexFile)) {
		t.Fatalf("INDEX success block missing:\n%s", readIndex(t, outDir))
	}
	exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
	if !ok {
		t.Fatal("FinishSemgrepRun not recorded")
	}
	status, l, total, files, errs, ver, hash, detail := finishArgs(t, exec)
	if status != pgdb.ScanStatusOK || l != 1 || total != 1 || files != 1 || errs != 1 ||
		ver != "1.157.0" || hash != "h" {
		t.Fatalf("finish args = %s/%d/%d/%d/%d/%s/%s", status, l, total, files, errs, ver, hash)
	}
	if !strings.Contains(detail, "覆盖面告警") || !strings.Contains(detail, "解析错误 1") {
		t.Fatalf("detail = %q, want warnings + 解析错误 1", detail)
	}
	if gotOpt.Timeout != 5*time.Second {
		t.Fatalf("Timeout passed to semgrep.Run = %v, want 5s", gotOpt.Timeout)
	}
}

func TestRunSemgrepScanTimeoutClampAndFilesMissing(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dataDir, "tasks", "1", "sourceref")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, semgrep.IndexFile), []byte("# 源码索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, dataDir, "1", "tasks/1/source")
	s.m.pg = pg
	oldRun := semgrepRun
	t.Cleanup(func() { semgrepRun = oldRun })
	var gotTimeout time.Duration
	semgrepRun = func(_ context.Context, _ string, opt semgrep.Options) (*semgrep.Result, error) {
		gotTimeout = opt.Timeout
		return &semgrep.Result{Files: -1, BySeverity: map[string]int{}, ScannedAt: time.Now()}, nil
	}
	cfg := config.Semgrep{Bin: writeFakeSemgrep(t, "fake"), TimeoutSeconds: 0, MaxLeads: 10, Jobs: 1}
	s.runSemgrepScanCtx(context.Background(), "1", "tasks/1/source", cfg)
	if gotTimeout != 600*time.Second {
		t.Fatalf("zero TimeoutSeconds clamp = %v, want 600s", gotTimeout)
	}
	exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
	if !ok {
		t.Fatal("Finish not recorded")
	}
	_, _, _, files, _, _, _, _ := finishArgs(t, exec)
	if files != -1 {
		t.Fatalf("missing paths.scanned recorded files=%d, want -1 preserved in DB", files)
	}
	doc := readIndex(t, outDir)
	if !strings.Contains(doc, "解析文件：未提供") {
		t.Fatalf("INDEX should say 未提供 for missing paths.scanned:\n%s", doc)
	}
}

func TestRunSemgrepScanWriteSuccessThenCancelRecordsOK(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dataDir, "tasks", "1", "sourceref")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeIndexSuccess(t, outDir)
	fdb, pg := newFakeSemgrepDB(t)
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, Leads: 99, Total: 100, Files: 50})
	s := leadsServer(t, dataDir, "1", "tasks/1/source")
	s.m.pg = pg

	oldRun := semgrepRun
	oldWrite := semgrepWriteLeadsIfExists
	t.Cleanup(func() {
		semgrepRun = oldRun
		semgrepWriteLeadsIfExists = oldWrite
	})
	semgrepRun = func(context.Context, string, semgrep.Options) (*semgrep.Result, error) {
		return &semgrep.Result{
			Leads:      []semgrep.Lead{{Severity: semgrep.SeverityError, RuleID: "new", RelPath: "b.php", Line: 2}},
			Total:      1,
			Files:      1,
			Version:    "1.157.0",
			RulesHash:  "newhash",
			BySeverity: map[string]int{semgrep.SeverityError: 1},
			ScannedAt:  time.Now(),
		}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	semgrepWriteLeadsIfExists = func(out string, res *semgrep.Result) (string, error) {
		p, err := oldWrite(out, res)
		cancel() // cancel right after leads.txt landed on disk
		return p, err
	}
	cfg := config.Semgrep{Bin: writeFakeSemgrep(t, "fake"), TimeoutSeconds: 5, MaxLeads: 10, Jobs: 1}
	s.runSemgrepScanCtx(ctx, "1", "tasks/1/source", cfg)

	leads, err := semgrep.ReadLeads(outDir)
	if err != nil || len(leads) != 1 || leads[0].RuleID != "new" {
		t.Fatalf("new leads not on disk: %v (%v)", leads, err)
	}
	exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
	if !ok {
		t.Fatal("Finish not recorded")
	}
	status, l, total, files, _, _, hash, detail := finishArgs(t, exec)
	if status != pgdb.ScanStatusOK || l != 1 || total != 1 || files != 1 || hash != "newhash" {
		t.Fatalf("post-write cancel recorded %s/%d/%d/%d/%s (%q), want new ok counts", status, l, total, files, hash, detail)
	}
	if strings.Contains(detail, "未成功") || strings.Contains(detail, "未写入") {
		t.Fatalf("detail should not claim failure: %q", detail)
	}
	// INDEX.md was not rewritten with a failure block.
	if strings.Contains(readIndex(t, outDir), "本次扫描未成功") {
		t.Fatalf("failure block written after leads success:\n%s", readIndex(t, outDir))
	}
	// Even though scanCtx was canceled right after leads.txt landed, the independent
	// short-timeout patch must still refresh the INDEX.md pointer to the new result.
	doc := readIndex(t, outDir)
	if !semgrep.HasIndexSuccessBlock(filepath.Join(outDir, semgrep.IndexFile)) {
		t.Fatalf("INDEX success block missing after post-write cancel:\n%s", doc)
	}
	if strings.Contains(doc, "命中：共 9 条") || !strings.Contains(doc, "命中：共 1 条") {
		t.Fatalf("INDEX not updated to new leads after post-write cancel:\n%s", doc)
	}
}

func TestRunSemgrepScanErrNotAvailableMarksUnavailable(t *testing.T) {
	isolateSemgrepEnv(t)
	dataDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "tasks", "1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dataDir, "tasks", "1", "sourceref")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeIndexSuccess(t, outDir)
	fdb, pg := newFakeSemgrepDB(t)
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, Leads: 7, Total: 7, Files: 2, EngineVer: "1.157.0", RulesHash: "r"})
	s := leadsServer(t, dataDir, "1", "tasks/1/source")
	s.m.pg = pg
	oldRun := semgrepRun
	t.Cleanup(func() { semgrepRun = oldRun })
	semgrepRun = func(context.Context, string, semgrep.Options) (*semgrep.Result, error) {
		return nil, semgrep.ErrNotAvailable
	}
	cfg := config.Semgrep{Bin: writeFakeSemgrep(t, "fake"), TimeoutSeconds: 5, MaxLeads: 10, Jobs: 1}
	s.runSemgrepScanCtx(context.Background(), "1", "tasks/1/source", cfg)

	exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
	if !ok {
		t.Fatal("Finish not recorded")
	}
	status, leads, total, files, _, ver, hash, _ := finishArgs(t, exec)
	if status != pgdb.ScanStatusUnavailable || leads != 7 || total != 7 || files != 2 || ver != "1.157.0" || hash != "r" {
		t.Fatalf("ErrNotAvailable recorded %s/%d/%d/%d/%s/%s, want unavailable with previous metadata", status, leads, total, files, ver, hash)
	}
	doc := readIndex(t, outDir)
	if strings.Contains(doc, "命中：共 9 条") || !strings.Contains(doc, "本次未扫描/不可用") {
		t.Fatalf("INDEX should be marked skipped:\n%s", doc)
	}
}

func TestLaunchSemgrepScanDisabledDoesNotLeaveRunning(t *testing.T) {
	isolateSemgrepEnv(t)
	fdb, pg := newFakeSemgrepDB(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "1", "source"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := leadsServer(t, dir, "1", "tasks/1/source")
	s.m.pg = pg
	if err := s.launchSemgrepScan("1", "tasks/1/source", config.Semgrep{Disabled: true}); err == nil {
		t.Fatal("launch with disabled config must fail")
	}
	if err := s.launchSemgrepScan("1", "tasks/1/source", config.Semgrep{}); err == nil {
		t.Fatal("launch with empty bin must fail")
	}
	if _, ok := fdb.lastExec("task_semgrep_runs"); ok {
		t.Fatal("disabled launch must not write a running row")
	}
	if s.semgrepScanActive("1") {
		t.Fatal("disabled launch must not register a scan handle")
	}
	// Direct run with disabled config writes a terminal skipped state instead of returning silently.
	s.runSemgrepScanCtx(context.Background(), "1", "tasks/1/source", config.Semgrep{Disabled: true})
	exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
	if !ok {
		t.Fatal("disabled runSemgrepScanCtx should record terminal state")
	}
	status, _, _, _, _, _, _, detail := finishArgs(t, exec)
	if status != pgdb.ScanStatusSkipped || !strings.Contains(detail, "未启用") {
		t.Fatalf("disabled run recorded %s/%q, want skipped/未启用", status, detail)
	}
}

func TestRescanBeginFailureReturns500AndCleansInflight(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/1/source", nil)
	fdb, pg := newFakeSemgrepDB(t)
	fdb.failBegin = true
	s := leadsServer(t, dir, "1", "tasks/1/source")
	s.m.pg = pg
	t.Cleanup(func() {
		semgrepInflight.Delete("1")
		semgrepRescanMu.Lock()
		delete(semgrepRescanAt, "1")
		semgrepRescanMu.Unlock()
	})

	req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/leads/rescan", nil)
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want 500 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "启动静态扫描失败") || strings.Contains(rec.Body.String(), "simulated-begin-failure") {
		t.Fatalf("500 body wrong/leaky: %s", rec.Body.String())
	}
	if _, busy := semgrepInflight.Load("1"); busy {
		t.Fatal("Begin failure must release inflight marker")
	}
	if d := semgrepRescanRemaining("1"); d != 0 {
		t.Fatalf("Begin failure must not set rescan cooldown, remaining=%v", d)
	}
	// Background EnsureSemgrepLeads logs and releases inflight instead of blocking.
	s.EnsureSemgrepLeads(&Task{ID: "1", SourcePath: "tasks/1/source"})
	if _, busy := semgrepInflight.Load("1"); busy {
		t.Fatal("EnsureSemgrepLeads must release inflight when launch fails")
	}
	if s.semgrepScanActive("1") {
		t.Fatal("EnsureSemgrepLeads must not leave a scan handle after launch failure")
	}
}

func TestTaskLeadsRulesStale(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	semgrepRulesHashCache.mu.Lock()
	semgrepRulesHashCache.key, semgrepRulesHashCache.hash, semgrepRulesHashCache.at = "", "", time.Time{}
	semgrepRulesHashCache.mu.Unlock()
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	outDir := filepath.Join(dir, "tasks", "t1", "sourceref")
	if err := os.WriteFile(filepath.Join(outDir, semgrep.IndexFile), []byte("# 索引\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, dir, "1", "tasks/t1/source")
	s.m.pg = pg
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, RulesHash: "old-hash", Total: 1, Leads: 1})
	_, dto := getLeads(t, s, "1")
	if !dto.RulesStale {
		t.Fatalf("rules_stale should be true for mismatched hash: %+v", dto)
	}
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, RulesHash: semgrep.RulesHash(), Total: 1, Leads: 1})
	_, dto = getLeads(t, s, "1")
	if dto.RulesStale {
		t.Fatalf("rules_stale should be false for matching hash: %+v", dto)
	}
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusFailed, RulesHash: "old-hash", Total: 1, Leads: 1})
	_, dto = getLeads(t, s, "1")
	if dto.RulesStale {
		t.Fatalf("rules_stale only applies to status=ok: %+v", dto)
	}
}

func TestSemgrepBinRelativeResolvedAbsolute(t *testing.T) {
	isolateSemgrepEnv(t)
	base := t.TempDir()
	relDir := filepath.Join(base, "bin")
	if err := os.MkdirAll(relDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binName := "fake-semgrep-bin"
	if err := os.WriteFile(filepath.Join(relDir, binName), []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	rel := filepath.Join("bin", binName)
	if err := validateSemgrepBin(rel); err != nil {
		t.Fatalf("relative explicit bin should validate: %v", err)
	}
	b := rel
	binSet, binVal, _, _, err := normalizeSemgrepSettingsUpdate(&b, nil, "")
	if err != nil || !binSet {
		t.Fatalf("normalize update: set=%v err=%v", binSet, err)
	}
	if !filepath.IsAbs(binVal) {
		t.Fatalf("stored bin should be absolute, got %q", binVal)
	}
	t.Setenv("ARTEX_SEMGREP_BIN", rel)
	s := leadsServer(t, base, "t-acme", "tasks/t1/source")
	cfg, err := s.semgrepSettingsE()
	if err != nil {
		t.Fatalf("semgrepSettingsE: %v", err)
	}
	if !filepath.IsAbs(cfg.Bin) {
		t.Fatalf("resolved relative bin should be absolute, got %q", cfg.Bin)
	}
}

func TestRecordSemgrepRunFilesNegativePreserved(t *testing.T) {
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, t.TempDir(), "1", "tasks/1/source")
	s.m.pg = pg
	s.recordSemgrepRun(1, "1", pgdb.ScanStatusOK, "", &semgrep.Result{Files: -1}, false)
	exec, ok := fdb.lastExec("INSERT INTO task_semgrep_runs")
	if !ok {
		t.Fatal("Finish not recorded")
	}
	_, _, _, files, _, _, _, _ := finishArgs(t, exec)
	if files != -1 {
		t.Fatalf("files=-1 should be preserved as -1, got %d", files)
	}
}
