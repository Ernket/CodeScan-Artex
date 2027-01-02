package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/semgrep"
)

// TestBaselineSourceLeadsPath: retest snapshot only exposes source_leads when the
// baseline task's sourceref/index/leads.txt exists as a regular file AND the
// INDEX block still looks like a successful scan (no stale/failed leads).
func TestBaselineSourceLeadsPath(t *testing.T) {
	root := t.TempDir()
	taskDir := filepath.Join(root, "tasks", "7")
	srcDir := filepath.Join(taskDir, "source")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, ok := baselineSourceLeadsPath(srcDir); ok || got != "" {
		t.Fatalf("missing leads.txt should not resolve: %q %t", got, ok)
	}
	leadsDir := filepath.Join(taskDir, "sourceref", "index")
	if err := os.MkdirAll(leadsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leadsPath := filepath.Join(leadsDir, "leads.txt")
	if err := os.WriteFile(leadsPath, []byte("ERROR\trule\tsrc/A.java:1\tsink\tHIGH\tmsg\thint\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(taskDir, "sourceref", "INDEX.md")
	okIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n- 扫描完成：2026-12-31 10:00:00\n- 解析文件：3　扫描自身报错：0\n- 命中：共 1 条（ERROR 1 / WARNING 0 / INFO 0）\n<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(indexPath, []byte(okIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	got, ok := baselineSourceLeadsPath(srcDir)
	if !ok || got != leadsPath {
		t.Fatalf("leads path = %q ok=%t, want %q", got, ok, leadsPath)
	}
	if got, ok, reason := baselineSourceLeadsStatus(nil, 0, srcDir, ""); !ok || got != leadsPath || reason != "" {
		t.Fatalf("status fallback success = %q ok=%t reason=%q", got, ok, reason)
	}

	// A failed scan block means the old leads.txt is stale: must not be exposed.
	failedIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n- ⚠️ 本次扫描未成功：semgrep crashed\n<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(indexPath, []byte(failedIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok := baselineSourceLeadsPath(srcDir); ok || got != "" {
		t.Fatalf("failed scan index should not resolve: %q %t", got, ok)
	}
	if got, ok, reason := baselineSourceLeadsStatus(nil, 0, srcDir, ""); ok || got != "" || !strings.Contains(reason, "过期/不可用") {
		t.Fatalf("failed scan status should explain staleness: %q ok=%t reason=%q", got, ok, reason)
	}

	// A directory named leads.txt is not a readable file.
	if err := os.Remove(leadsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(leadsPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if got, ok := baselineSourceLeadsPath(srcDir); ok || got != "" {
		t.Fatalf("directory leads.txt should not resolve: %q %t", got, ok)
	}
}

// TestRecordFindingToDTOIncludesSourceFields covers the report_finding →
// RecordFindingTx → DTO path end-to-end against PostgreSQL (skips without DSN):
// source_rule_id/source_lead survive both the findings row and the graph node
// payload and reach the API DTOs.
func TestRecordFindingToDTOIncludesSourceFields(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("test postgres not configured (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("finding source dto", "dto", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	const rule = "audit.java.sql-concat-taint"
	const lead = rule + "@src/main/java/UserController.java:88"
	rec, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, VulnClass: "SQL注入", Name: "SQL 注入", Severity: "high",
		Summary: "拼接 SQL", Evidence: "src/main/java/UserController.java:88", Worker: "worker-1",
		SourceRuleID: rule, SourceLead: lead, DedupeKey: "dto-src-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	row, err := d.GetFinding(rec.FindingID)
	if err != nil || row == nil {
		t.Fatalf("GetFinding: %+v err=%v", row, err)
	}
	fromRow := findingFromDB(row, nil)
	if fromRow.SourceRuleID != rule || fromRow.SourceLead != lead {
		t.Fatalf("row DTO source fields = %q / %q", fromRow.SourceRuleID, fromRow.SourceLead)
	}
	node, err := d.Exploration(task.ExplorationID).GetNode(rec.NodeID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: %+v err=%v", node, err)
	}
	fromNode := findingDTO(node)
	if fromNode.SourceRuleID != rule || fromNode.SourceLead != lead {
		t.Fatalf("node DTO source fields = %q / %q", fromNode.SourceRuleID, fromNode.SourceLead)
	}
}

// TestFindingDTOIncludesSourceFields: source_rule_id/source_lead flow from both the
// exploration node payload and the standalone findings row into the DTO.
func TestFindingDTOIncludesSourceFields(t *testing.T) {
	const rule, lead = "audit.java.sql-concat-taint", "audit.java.sql-concat-taint@src/main/java/UserController.java:88"
	node := &db.Node{ID: 9, Payload: []byte(`{"vulnclass":"SQL注入","severity":"high","summary":"s","source_rule_id":"` + rule + `","source_lead":"` + lead + `"}`)}
	fromNode := findingDTO(node)
	if fromNode.SourceRuleID != rule || fromNode.SourceLead != lead {
		t.Fatalf("node DTO source fields = %q / %q", fromNode.SourceRuleID, fromNode.SourceLead)
	}
	fromRow := findingFromDB(&db.DBFinding{
		ID: 3, VulnClass: "SQL注入", Severity: "high", Status: db.FindingConfirmed,
		SourceRuleID: rule, SourceLead: lead,
	}, nil)
	if fromRow.SourceRuleID != rule || fromRow.SourceLead != lead {
		t.Fatalf("DB DTO source fields = %q / %q", fromRow.SourceRuleID, fromRow.SourceLead)
	}
}

func TestBaselineLeadsRulesStaleReason(t *testing.T) {
	if got := baselineLeadsRulesStaleReason("", ""); got != "" {
		t.Fatalf("empty recorded hash should be tolerated, got %q", got)
	}
	if got := baselineLeadsRulesStaleReason("", "h1"); got != "" {
		t.Fatalf("empty recorded hash with current hash should be tolerated, got %q", got)
	}
	if got := baselineLeadsRulesStaleReason("h1", "h1"); got != "" {
		t.Fatalf("matching hash should not be stale, got %q", got)
	}
	for _, tc := range []struct{ recorded, current string }{
		{"h1", "h2"},
		{"h1", ""},
	} {
		if got := baselineLeadsRulesStaleReason(tc.recorded, tc.current); !strings.Contains(got, "过期/不可用") {
			t.Fatalf("recorded=%q current=%q: reason=%q, want stale phrase", tc.recorded, tc.current, got)
		}
	}
}

// TestBaselineSourceLeadsStatusDBBranch: the DB branch only exposes source_leads when
// the recorded run is ok, INDEX.md still shows a success block, and the recorded rules
// hash matches the rules currently in effect. Rules changes (rules_stale) disqualify
// the old leads instead of presenting them as current.
func TestBaselineSourceLeadsStatusDBBranch(t *testing.T) {
	isolateSemgrepEnv(t)
	root := t.TempDir()
	outDir := writeLeads(t, root, "tasks/1/source", []string{
		"ERROR\tr\tsrc/A.java:1\ts\tHIGH\tm\th",
	})
	srcAbs := filepath.Join(root, "tasks", "1", "source")
	leadsPath := filepath.Join(outDir, semgrep.DirName, semgrep.LeadsFile)
	indexPath := filepath.Join(outDir, semgrep.IndexFile)
	okIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n- 扫描完成：2026-12-31 10:00:00\n- 命中：共 1 条（ERROR 1 / WARNING 0 / INFO 0）\n<!-- semgrep-leads:end -->\n"
	failedIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n- ⚠️ 本次扫描未成功：crashed\n<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(indexPath, []byte(okIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	fdb, pg := newFakeSemgrepDB(t)
	s := leadsServer(t, root, "1", "tasks/1/source")
	s.m.pg = pg
	currentHash := semgrep.RulesHash()
	if currentHash == "" {
		t.Fatal("embedded rules hash is empty")
	}
	okRun := &db.SemgrepRun{TaskID: 1, Status: db.ScanStatusOK, RulesHash: currentHash, Total: 1, Leads: 1}

	fdb.setPrev(okRun)
	if got, ok, reason := s.baselineSourceLeadsStatus(pg, 1, srcAbs); !ok || got != leadsPath || reason != "" {
		t.Fatalf("current ok run: path=%q ok=%t reason=%q, want %q", got, ok, reason, leadsPath)
	}

	// Rules changed since the scan: not current source_leads.
	fdb.setPrev(&db.SemgrepRun{TaskID: 1, Status: db.ScanStatusOK, RulesHash: "old-rules", Total: 1, Leads: 1})
	if got, ok, reason := s.baselineSourceLeadsStatus(pg, 1, srcAbs); ok || got != "" || !strings.Contains(reason, "规则") || !strings.Contains(reason, "过期/不可用") {
		t.Fatalf("rules stale should be rejected: path=%q ok=%t reason=%q", got, ok, reason)
	}

	// Recorded ok run but INDEX.md now carries a failure/skipped block.
	fdb.setPrev(okRun)
	if err := os.WriteFile(indexPath, []byte(failedIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok, reason := s.baselineSourceLeadsStatus(pg, 1, srcAbs); ok || got != "" || !strings.Contains(reason, "过期/不可用") {
		t.Fatalf("failed INDEX block should be rejected: path=%q ok=%t reason=%q", got, ok, reason)
	}
	if err := os.Remove(indexPath); err != nil {
		t.Fatal(err)
	}
	if got, ok, reason := s.baselineSourceLeadsStatus(pg, 1, srcAbs); ok || got != "" || !strings.Contains(reason, "过期/不可用") {
		t.Fatalf("missing INDEX block should be rejected: path=%q ok=%t reason=%q", got, ok, reason)
	}

	// Non-ok run record is still rejected even with a success-looking INDEX.
	if err := os.WriteFile(indexPath, []byte(okIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	fdb.setPrev(&db.SemgrepRun{TaskID: 1, Status: db.ScanStatusFailed, RulesHash: currentHash, Detail: "扫描失败"})
	if got, ok, reason := s.baselineSourceLeadsStatus(pg, 1, srcAbs); ok || got != "" || !strings.Contains(reason, "过期/不可用") {
		t.Fatalf("failed run should be rejected: path=%q ok=%t reason=%q", got, ok, reason)
	}
}
