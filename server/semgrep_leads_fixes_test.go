package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/semgrep"
)

func clearSemgrepRulesHashCache() {
	semgrepRulesHashCache.mu.Lock()
	semgrepRulesHashCache.key, semgrepRulesHashCache.hash, semgrepRulesHashCache.at = "", "", time.Time{}
	semgrepRulesHashCache.mu.Unlock()
}

func getLeadsRaw(t *testing.T, s *Server, taskID string) (int, string, taskLeadsDTO) {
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
	return rec.Code, rec.Body.String(), dto
}

// TestEnsureSemgrepLeadsDBFailureDoesNotRewriteIndex pins M5: when the DB read of the
// settings fails, the background wrapper degrades to config/env — but that fallback
// must NOT be interpreted as "not configured" and rewrite a still-valid success block
// in INDEX.md. It only logs and skips.
func TestEnsureSemgrepLeadsDBFailureDoesNotRewriteIndex(t *testing.T) {
	isolateSemgrepEnv(t)
	// Even with a valid fallback bin in config/env, the DB failure means the stored
	// override is unknown; Ensure must not launch or touch INDEX.md.
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	outDir := writeLeads(t, dir, "tasks/1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	writeIndexSuccess(t, outDir)
	s := leadsServer(t, dir, "1", "tasks/1/source")
	s.m.pg = failingPG(t)

	s.EnsureSemgrepLeads(&Task{ID: "1", SourcePath: "tasks/1/source"})
	doc := readIndex(t, outDir)
	if !strings.Contains(doc, "命中：共 9 条") {
		t.Fatalf("DB failure rewrote the old success INDEX block:\n%s", doc)
	}
	if strings.Contains(doc, "本次未扫描") {
		t.Fatalf("DB failure marked INDEX as not scanned:\n%s", doc)
	}
	if _, busy := semgrepInflight.Load("1"); busy {
		t.Fatal("DB failure must not leave an inflight marker")
	}
	if s.semgrepScanActive("1") {
		t.Fatal("DB failure must not register a scan handle")
	}
}

// TestSemgrepLeadsReusableDBFailureReturnsFalse: the reuse decision must not be based
// on the config/env fallback when the DB read failed.
func TestSemgrepLeadsReusableDBFailureReturnsFalse(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	outDir := writeLeads(t, dir, "tasks/1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	writeIndexSuccess(t, outDir)
	s := leadsServer(t, dir, "1", "tasks/1/source")
	s.m.pg = failingPG(t)
	if s.semgrepLeadsReusable(&Task{ID: "1", SourcePath: "tasks/1/source"}) {
		t.Fatal("degraded DB settings must not reuse leads")
	}
}

// TestSemgrepLeadsReusableCacheMissDoesNotReuse pins M3 at the integration level: a
// cached-version miss (fresh process / upgraded engine) must not be treated as a
// version match; a run recorded without an engine version is still tolerated.
func TestSemgrepLeadsReusableCacheMissDoesNotReuse(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	outDir := writeLeads(t, dir, "tasks/1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	writeIndexSuccess(t, outDir)
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, dir, "1", "tasks/1/source")
	s.m.pg = pg
	task := &Task{ID: "1", SourcePath: "tasks/1/source"}
	want := semgrep.RulesHash()

	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, RulesHash: want, EngineVer: "1.157.0"})
	if s.semgrepLeadsReusable(task) {
		t.Fatal("cache miss with a recorded engine version must not reuse leads")
	}
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, RulesHash: want})
	if !s.semgrepLeadsReusable(task) {
		t.Fatal("recorded run without engine version should still be reusable")
	}
}

// TestResolveSemgrepConfigRejectsUnusableRulesDir pins M1 content-level validation:
// missing dir, empty dir and invalid YAML are configuration errors, not "configured".
func TestResolveSemgrepConfigRejectsUnusableRulesDir(t *testing.T) {
	isolateSemgrepEnv(t)
	bin := writeFakeSemgrep(t, "fake")

	invalidYAML := t.TempDir()
	if err := os.WriteFile(filepath.Join(invalidYAML, "bad.yml"), []byte("rules:\n  - id: x\n    pattern: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	missingMeta := t.TempDir()
	if err := os.WriteFile(filepath.Join(missingMeta, "bad.yml"), []byte("rules:\n  - id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "gone")

	for _, tc := range []struct {
		name string
		dir  string
	}{
		{"missing dir", missingDir},
		{"empty dir", emptyDir},
		{"invalid YAML", invalidYAML},
		{"missing metadata", missingMeta},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := leadsServer(t, t.TempDir(), "1", "tasks/1/source")
			cfg, err := s.resolveSemgrepConfig(config.Semgrep{Bin: bin, RulesDir: tc.dir})
			if err == nil {
				t.Fatalf("rules_dir %q should be rejected", tc.dir)
			}
			if !isSemgrepConfigValidationError(err) {
				t.Fatalf("error should be a config validation error, got %T: %v", err, err)
			}
			if cfg.RulesDir == "" {
				t.Fatal("partially resolved cfg must preserve RulesDir for background paths")
			}
		})
	}
}

// TestTaskLeadsConfigErrorForRulesDirVariants: GET /leads returns 200 + fixed
// config_error (no host path) and the DTO's Configured mirrors !disabled && bin != ""
// for every invalid rules_dir shape; rescan returns an actionable 409.
func TestTaskLeadsConfigErrorForRulesDirVariants(t *testing.T) {
	isolateSemgrepEnv(t)
	invalidYAML := t.TempDir()
	if err := os.WriteFile(filepath.Join(invalidYAML, "bad.yml"), []byte("rules:\n  - id: x\n    pattern: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	emptyDir := t.TempDir()
	missingDir := filepath.Join(t.TempDir(), "gone")

	for _, tc := range []struct {
		name    string
		bin     string
		rules   string
		wantCfg bool
	}{
		{"missing dir", writeFakeSemgrep(t, "fake"), missingDir, true},
		{"empty dir", writeFakeSemgrep(t, "fake"), emptyDir, true},
		{"invalid YAML", writeFakeSemgrep(t, "fake"), invalidYAML, true},
		{"no bin with invalid rules", "", missingDir, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateSemgrepEnv(t)
			if tc.bin != "" {
				t.Setenv("ARTEX_SEMGREP_BIN", tc.bin)
			}
			t.Setenv("ARTEX_SEMGREP_RULES_DIR", tc.rules)
			dir := t.TempDir()
			writeLeads(t, dir, "tasks/1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
			s := leadsServer(t, dir, "1", "tasks/1/source")

			code, body, dto := getLeadsRaw(t, s, "1")
			if code != http.StatusOK {
				t.Fatalf("status=%d want 200 (%s)", code, body)
			}
			if dto.ConfigError != semgrepConfigInvalidMsg {
				t.Fatalf("config_error=%q, want %q", dto.ConfigError, semgrepConfigInvalidMsg)
			}
			if strings.Contains(body, tc.rules) {
				t.Fatalf("response leaked host path %q: %s", tc.rules, body)
			}
			if dto.Configured != tc.wantCfg {
				t.Fatalf("configured=%v want %v", dto.Configured, tc.wantCfg)
			}
			if dto.Available {
				t.Fatal("available must be false on config_error")
			}
			if len(dto.Leads) != 1 {
				t.Fatalf("leads still served from disk, got %d", len(dto.Leads))
			}

			req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/leads/rescan", nil)
			req.SetPathValue("id", "1")
			rec := httptest.NewRecorder()
			s.rescanTaskLeads(rec, req)
			if rec.Code != http.StatusConflict {
				t.Fatalf("rescan status=%d want 409 (%s)", rec.Code, rec.Body.String())
			}
			if tc.bin == "" {
				if !strings.Contains(rec.Body.String(), "未启用") {
					t.Fatalf("rescan without bin should report 未启用: %s", rec.Body.String())
				}
			} else if !strings.Contains(rec.Body.String(), "规则目录配置无效") {
				t.Fatalf("rescan body not actionable: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), tc.rules) {
				t.Fatalf("rescan response leaked host path: %s", rec.Body.String())
			}
		})
	}
}

// TestRescanChecksDisabledAndBinBeforeRulesDir pins M1 ordering: a broken rules_dir
// must not mask a disabled feature or an unconfigured executable.
func TestRescanChecksDisabledAndBinBeforeRulesDir(t *testing.T) {
	isolateSemgrepEnv(t)
	missingDir := filepath.Join(t.TempDir(), "gone")
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/1/source", nil)
	s := leadsServer(t, dir, "1", "tasks/1/source")

	// Disabled + invalid rules_dir -> disabled message.
	t.Setenv("ARTEX_SEMGREP", "off")
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", missingDir)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/leads/rescan", nil)
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "关闭") {
		t.Fatalf("disabled should win: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Unconfigured bin + invalid rules_dir -> not enabled message.
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", missingDir)
	req = httptest.NewRequest(http.MethodPost, "/api/tasks/1/leads/rescan", nil)
	req.SetPathValue("id", "1")
	rec = httptest.NewRecorder()
	s.rescanTaskLeads(rec, req)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "未启用") {
		t.Fatalf("unconfigured bin should win: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// TestTaskLeadsRulesState: rules_stale is only computed when configured && !disabled;
// a hash computation failure becomes config_error rather than silently "not stale".
func TestTaskLeadsRulesState(t *testing.T) {
	isolateSemgrepEnv(t)
	s := leadsServer(t, t.TempDir(), "1", "tasks/1/source")
	okRun := &pgdb.SemgrepRun{Status: pgdb.ScanStatusOK, RulesHash: "h1"}

	if stale, cfgErr := s.taskLeadsRulesState(config.Semgrep{Bin: "x", Disabled: true}, okRun, false, false); stale || cfgErr {
		t.Fatalf("disabled: stale=%v cfgErr=%v, want false/false", stale, cfgErr)
	}
	if stale, cfgErr := s.taskLeadsRulesState(config.Semgrep{Bin: "x"}, okRun, false, false); stale || cfgErr {
		t.Fatalf("unconfigured: stale=%v cfgErr=%v, want false/false", stale, cfgErr)
	}
	if stale, cfgErr := s.taskLeadsRulesState(config.Semgrep{Bin: "x"}, okRun, true, true); stale || cfgErr {
		t.Fatalf("config invalid: stale=%v cfgErr=%v, want false/false", stale, cfgErr)
	}
	// Rules dir invalid -> hash error -> config error.
	badDir := filepath.Join(t.TempDir(), "gone")
	clearSemgrepRulesHashCache()
	if stale, cfgErr := s.taskLeadsRulesState(config.Semgrep{Bin: "x", RulesDir: badDir}, okRun, true, false); stale || !cfgErr {
		t.Fatalf("hash error: stale=%v cfgErr=%v, want false/true", stale, cfgErr)
	}
	// Matching builtin hash -> not stale.
	clearSemgrepRulesHashCache()
	if stale, cfgErr := s.taskLeadsRulesState(config.Semgrep{Bin: "x"}, &pgdb.SemgrepRun{Status: pgdb.ScanStatusOK, RulesHash: semgrep.RulesHash()}, true, false); stale || cfgErr {
		t.Fatalf("matching hash: stale=%v cfgErr=%v, want false/false", stale, cfgErr)
	}
	// Different hash -> stale.
	clearSemgrepRulesHashCache()
	if stale, cfgErr := s.taskLeadsRulesState(config.Semgrep{Bin: "x"}, okRun, true, false); !stale || cfgErr {
		t.Fatalf("mismatched hash: stale=%v cfgErr=%v, want true/false", stale, cfgErr)
	}
}

// TestTaskLeadsRulesHashErrorBecomesConfigError: a rules-hash computation failure at
// the handler level is surfaced as the fixed config_error (never as raw error text),
// with available=false and rules_stale unset.
func TestTaskLeadsRulesHashErrorBecomesConfigError(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, dir, "1", "tasks/t1/source")
	s.m.pg = pg
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, RulesHash: "old-hash", Total: 1, Leads: 1})

	old := semgrepTaskLeadsRulesHash
	t.Cleanup(func() { semgrepTaskLeadsRulesHash = old })
	semgrepTaskLeadsRulesHash = func(*Server, config.Semgrep) (string, error) {
		return "", errors.New("simulated-hash-failure-secret")
	}
	code, body, dto := getLeadsRaw(t, s, "1")
	if code != http.StatusOK {
		t.Fatalf("status=%d want 200 (%s)", code, body)
	}
	if dto.ConfigError != semgrepConfigInvalidMsg {
		t.Fatalf("config_error=%q want %q", dto.ConfigError, semgrepConfigInvalidMsg)
	}
	if dto.RulesStale {
		t.Fatal("hash failure must not also set rules_stale")
	}
	if dto.Available || !dto.Configured {
		t.Fatalf("available=%v configured=%v, want false/true", dto.Available, dto.Configured)
	}
	if strings.Contains(body, "simulated-hash-failure-secret") {
		t.Fatalf("response leaked raw error: %s", body)
	}
}

// TestTaskLeadsRulesStaleDisabled: disabled scanning never reports rules_stale even
// when the stored hash differs from the current (builtin) hash.
func TestTaskLeadsRulesStaleDisabled(t *testing.T) {
	isolateSemgrepEnv(t)
	t.Setenv("ARTEX_SEMGREP", "off")
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", []string{"ERROR\tr\tA.java:1\ts\tHIGH\tm\th"})
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, dir, "1", "tasks/t1/source")
	s.m.pg = pg
	fdb.setPrev(&pgdb.SemgrepRun{TaskID: 1, Status: pgdb.ScanStatusOK, RulesHash: "old-hash", Total: 1, Leads: 1})
	_, _, dto := getLeadsRaw(t, s, "1")
	if dto.RulesStale {
		t.Fatalf("disabled must not compute rules_stale: %+v", dto)
	}
	if !dto.Disabled || dto.Configured {
		t.Fatalf("disabled state: disabled=%v configured=%v", dto.Disabled, dto.Configured)
	}
}

// TestSemgrepRulesHashCacheInvalidatedOnRuleChange pins M8: the cache key includes the
// rules directory metadata, so editing a rule file is reflected immediately rather than
// reporting a stale hash for up to the TTL.
func TestSemgrepRulesHashCacheInvalidatedOnRuleChange(t *testing.T) {
	isolateSemgrepEnv(t)
	clearSemgrepRulesHashCache()
	t.Cleanup(clearSemgrepRulesHashCache)
	rulesDir := t.TempDir()
	ruleFile := filepath.Join(rulesDir, "custom.yml")
	if err := os.WriteFile(ruleFile, []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", rulesDir)
	s := leadsServer(t, t.TempDir(), "1", "tasks/1/source")
	cfg, err := s.semgrepSettingsE()
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
	h1, err := s.semgrepRulesHashCached(cfg)
	if err != nil || h1 == "" {
		t.Fatalf("initial hash: %q %v", h1, err)
	}
	edited := strings.Replace(validSemgrepRuleYAML, "message: test rule", "message: edited rule with a much longer message", 1)
	if err := os.WriteFile(ruleFile, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	h2, err := s.semgrepRulesHashCached(cfg)
	if err != nil || h2 == "" {
		t.Fatalf("edited hash: %q %v", h2, err)
	}
	if h2 == h1 {
		t.Fatalf("hash cache returned stale hash %q after rule edit", h1)
	}
}

// TestSemgrepRulesHashCacheUpdatedAfterSuccessfulScan pins the other half of M8: a
// successful scan refreshes the cache so the freshly written run is not reported as
// rules_stale while the old cached hash is still within TTL.
func TestSemgrepRulesHashCacheUpdatedAfterSuccessfulScan(t *testing.T) {
	isolateSemgrepEnv(t)
	clearSemgrepRulesHashCache()
	t.Cleanup(clearSemgrepRulesHashCache)
	rulesDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(rulesDir, "custom.yml"), []byte(validSemgrepRuleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SEMGREP_BIN", writeFakeSemgrep(t, "fake"))
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", rulesDir)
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
	cfg, err := s.semgrepSettingsE()
	if err != nil {
		t.Fatalf("settings: %v", err)
	}
	actualHash, err := s.semgrepRulesHash(cfg)
	if err != nil || actualHash == "" {
		t.Fatalf("actual rules hash: %q %v", actualHash, err)
	}
	// Seed the cache with a stale hash under the current key.
	s.storeSemgrepRulesHashCacheKey(s.semgrepRulesHashCacheKey(cfg), "stale-hash")

	oldRun := semgrepRun
	t.Cleanup(func() { semgrepRun = oldRun })
	semgrepRun = func(context.Context, string, semgrep.Options) (*semgrep.Result, error) {
		return &semgrep.Result{
			Total: 0, Files: 1, Version: "1.157.0", RulesHash: actualHash,
			BySeverity: map[string]int{}, ScannedAt: time.Now(),
		}, nil
	}
	s.runSemgrepScanCtx(context.Background(), "1", "tasks/1/source", cfg)
	if _, ok := fdb.lastExec("INSERT INTO task_semgrep_runs"); !ok {
		t.Fatal("FinishSemgrepRun not recorded")
	}
	got, err := s.semgrepRulesHashCached(cfg)
	if err != nil || got != actualHash {
		t.Fatalf("cache after successful scan = %q (%v), want %q", got, err, actualHash)
	}
}

// TestSettingsPayloadSemgrepConfigError pins #5: the settings payload exposes a fixed
// semgrep_config_error phrase only when the rules dir/config is invalid.
func TestSettingsPayloadSemgrepConfigError(t *testing.T) {
	isolateSemgrepEnv(t)
	_, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, t.TempDir(), "t-acme", "tasks/t1/source")
	s.m.pg = pg

	payload := s.settingsPayload()
	if v, ok := payload["semgrep_config_error"]; !ok || v != "" {
		t.Fatalf("valid config semgrep_config_error = %#v (present=%v), want empty string", v, ok)
	}

	badDir := t.TempDir() // empty -> invalid
	t.Setenv("ARTEX_SEMGREP_RULES_DIR", badDir)
	payload = s.settingsPayload()
	if got := payload["semgrep_config_error"]; got != semgrepConfigInvalidMsg {
		t.Fatalf("semgrep_config_error = %#v, want %q", got, semgrepConfigInvalidMsg)
	}

	rec := httptest.NewRecorder()
	s.getSettings(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("getSettings status=%d want 200 (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), semgrepConfigInvalidMsg) {
		t.Fatalf("settings response missing config error: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), badDir) {
		t.Fatalf("settings response leaked rules dir path: %s", rec.Body.String())
	}
}

// TestTaskLeadsDispositionDTO pins #6: leads carry canonical keys, dispositions are
// normalized, stats join leads with dispositions, and DB failures use a fixed phrase.
func TestTaskLeadsDispositionDTO(t *testing.T) {
	isolateSemgrepEnv(t)
	dir := t.TempDir()
	writeLeads(t, dir, "tasks/t1/source", []string{
		"ERROR\trule1\tA.java:1\tsql\tHIGH\tmsg\thint",
		"WARNING\trule2\tB.java:2\tsecret\tMEDIUM\tmsg\thint",
		"INFO\trule3\tC.java:3\tmisconfig\tHIGH\tmsg\thint",
	})
	fdb, pg := newFakeSemgrepDB(t)
	fdb.setDispositions(
		pgdb.LeadDisposition{TaskID: 1, LeadKey: "rule1@./A.java:1", Status: pgdb.LeadDispositionConfirmed, FindingID: 42},
		pgdb.LeadDisposition{TaskID: 1, LeadKey: "rule2@B.java:2", Status: pgdb.LeadDispositionRefuted},
		pgdb.LeadDisposition{TaskID: 1, LeadKey: "rule9@X.java:9", Status: pgdb.LeadDispositionConfirmed},
	)
	s := leadsServer(t, dir, "1", "tasks/t1/source")
	s.m.pg = pg

	code, body, dto := getLeadsRaw(t, s, "1")
	if code != http.StatusOK {
		t.Fatalf("status=%d (%s)", code, body)
	}
	if len(dto.Leads) != 3 {
		t.Fatalf("leads=%d want 3", len(dto.Leads))
	}
	wantKeys := []string{"rule1@A.java:1", "rule2@B.java:2", "rule3@C.java:3"}
	for i, want := range wantKeys {
		if dto.Leads[i].Key != want {
			t.Fatalf("lead[%d].key=%q want %q", i, dto.Leads[i].Key, want)
		}
	}
	if len(dto.Dispositions) != 3 {
		t.Fatalf("dispositions=%d want 3 (%+v)", len(dto.Dispositions), dto.Dispositions)
	}
	byKey := map[string]leadDispositionDTO{}
	for _, d := range dto.Dispositions {
		byKey[d.Key] = d
	}
	if d := byKey["rule1@A.java:1"]; d.Status != "confirmed" || d.FindingID != 42 {
		t.Fatalf("normalized disposition wrong: %+v", d)
	}
	if d := byKey["rule2@B.java:2"]; d.Status != "refuted" || d.FindingID != 0 {
		t.Fatalf("refuted disposition wrong: %+v", d)
	}
	if got := dto.Stats; got.Disposed != 2 || got.UnseenError != 0 || got.UnseenWarning != 0 || got.UnseenInfo != 1 {
		t.Fatalf("stats=%+v, want disposed=2 unseen_info=1", got)
	}
	for _, want := range []string{
		`"key":"rule1@A.java:1"`,
		`"dispositions":[`,
		`"stats":{"disposed":2,"unseen_error":0,"unseen_warning":0,"unseen_info":1}`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("JSON missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "dispositions_error") {
		t.Fatalf("empty dispositions_error should be omitted: %s", body)
	}

	// DB read failure: fixed phrase, no raw error, array still present.
	fdb.setFailDispositions(true)
	code, body, dto = getLeadsRaw(t, s, "1")
	if code != http.StatusOK {
		t.Fatalf("disposition DB failure status=%d (%s)", code, body)
	}
	if dto.DispositionsError != "读取线索处置状态失败" {
		t.Fatalf("dispositions_error=%q", dto.DispositionsError)
	}
	if strings.Contains(body, "simulated-disposition-failure-secret") {
		t.Fatalf("response leaked raw DB error: %s", body)
	}
	if dto.Dispositions == nil || len(dto.Dispositions) != 0 {
		t.Fatalf("dispositions should be an empty array on failure: %#v", dto.Dispositions)
	}
	if dto.Stats.Disposed != 0 || dto.Stats.UnseenError != 1 || dto.Stats.UnseenWarning != 1 || dto.Stats.UnseenInfo != 1 {
		t.Fatalf("stats on disposition failure = %+v, want all unseen", dto.Stats)
	}
}
