package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
