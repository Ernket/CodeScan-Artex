package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestLeadsIndexErrorsAndBareSubstring(t *testing.T) {
	root := t.TempDir()
	idxDir := filepath.Join(root, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leads := "ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint\n"
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}
	// 正常扫描块含「扫描自身报错：0」：不能被误判成报错/警告。
	okIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- 扫描完成：2026-12-31 10:00:00\n" +
		"- 解析文件：10　扫描自身报错：0　耗时：50 ms\n" +
		"- 命中：共 1 条（ERROR 1 / WARNING 0 / INFO 0）\n" +
		"<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(filepath.Join(root, "sourceref", "INDEX.md"), []byte(okIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	s := readLeadsSummary(root)
	if !s.IndexHasBlock || s.IndexWarn || s.IndexErrors != 0 {
		t.Fatalf("healthy scan block misclassified: %+v", s)
	}

	// 扫描器自身报错：解析 errors 计数并提示线索可能不全。
	errIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- 解析文件：10　扫描自身报错：3　耗时：50 ms\n" +
		"- 命中：共 1 条（ERROR 1 / WARNING 0 / INFO 0）\n" +
		"> 扫描器自身报错（解析失败等）：\n> - `src/Bad.java`\n" +
		"<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(filepath.Join(root, "sourceref", "INDEX.md"), []byte(errIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	s = readLeadsSummary(root)
	if !s.IndexHasBlock || !s.IndexWarn || s.IndexErrors != 3 {
		t.Fatalf("error block not detected: %+v", s)
	}
	out := renderLeadsSummary(root)
	if !strings.Contains(out, "扫描器自身报错 3 次") || !strings.Contains(out, "线索可能不全") {
		t.Fatalf("renderLeadsSummary missing error hint: %q", out)
	}

	// E13: 裸子串不再被当成线索块。
	if block, ok := leadsIndexBlock("正文里只是提到静态扫描线索，并没有标题或起止标记。"); ok || block != "" {
		t.Fatalf("bare substring must not count as leads block: %q ok=%t", block, ok)
	}
	// 标题行仍可识别。
	if _, ok := leadsIndexBlock("## 静态扫描线索\n\n- 命中：共 0 条\n"); !ok {
		t.Fatal("heading block should still be recognized")
	}
}

func TestComputeLeadStatsAndGate(t *testing.T) {
	entries := []leadEntry{
		{Severity: "ERROR", RuleID: "r1", Path: "src/A.java", Line: 10, Key: "r1@src/A.java:10"},
		{Severity: "ERROR", RuleID: "r2", Path: "src/B.java", Line: 20, Key: "r2@src/B.java:20"},
		{Severity: "WARNING", RuleID: "r3", Path: "src/C.java", Line: 30, Key: "r3@src/C.java:30"},
		{Severity: "INFO", RuleID: "r4", Path: "src/D.java", Line: 40, Key: "r4@src/D.java:40"},
	}
	disps := map[string]string{
		"r1@src/A.java:10": "confirmed",
		"r3@src/C.java:30": "refuted",
	}
	st := computeLeadStats(entries, disps)
	if st.Total != 4 || st.Error != 2 || st.Warning != 1 || st.Info != 1 {
		t.Fatalf("counts wrong: %+v", st)
	}
	if st.Disposed != 2 || st.UnseenError != 1 || st.UnseenWarning != 0 || st.UnseenInfo != 1 {
		t.Fatalf("disposition join wrong: %+v", st)
	}
	msg, blocked := evaluateLeadGate(st, true)
	if !blocked || !strings.Contains(msg, "1 条未处置的 ERROR") ||
		!strings.Contains(msg, "report_finding") || !strings.Contains(msg, "source_lead") ||
		!strings.Contains(msg, "record_fact") || !strings.Contains(msg, "lead_ref") {
		t.Fatalf("gate refusal wrong: blocked=%v msg=%q", blocked, msg)
	}
	if _, blocked := evaluateLeadGate(st, false); blocked {
		t.Fatal("disabled gate must not block")
	}
	// WARNING-only unseen never blocks, but produces a warning note.
	warnOnly := computeLeadStats(entries[2:], nil)
	if msg, blocked := evaluateLeadGate(warnOnly, true); blocked || msg != "" {
		t.Fatalf("warning must not block: blocked=%v msg=%q", blocked, msg)
	}
	if note := leadWarningNote(warnOnly); !strings.Contains(note, "未处置 WARNING") {
		t.Fatalf("warning note missing: %q", note)
	}
	// No leads → no block.
	if _, blocked := evaluateLeadGate(leadDispositionStats{}, true); blocked {
		t.Fatal("empty stats must not block")
	}

	t.Setenv("ARTEX_LEAD_GATE", "off")
	if leadGateEnabled() {
		t.Fatal("ARTEX_LEAD_GATE=off should disable the gate")
	}
	t.Setenv("ARTEX_LEAD_GATE", "")
	if !leadGateEnabled() {
		t.Fatal("gate should default on")
	}
}

func TestCanonicalLeadKeyNormalization(t *testing.T) {
	cases := []struct{ in, want string }{
		{"audit.java.sql-concat-taint@./src\\main\\UserController.java:88", "audit.java.sql-concat-taint@src/main/UserController.java:88"},
		{"audit.java.sql-concat-taint@source/src/main/UserController.java:88", "audit.java.sql-concat-taint@src/main/UserController.java:88"},
		{"src/main/UserController.java:88", "src/main/UserController.java:88"},
		{"not-a-lead", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := canonicalLeadKey(c.in); got != c.want {
			t.Errorf("canonicalLeadKey(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestLeadDispositionToolSchemasAndPrompts(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	schemas := map[string]map[string]any{}
	for _, tool := range []interface {
		Name() string
		InputSchema() map[string]any
		Description() string
	}{
		ts.recordFact(), ts.addIntent(), ts.proveGoal(), ts.addFinding(), ts.listFindings(),
	} {
		schemas[tool.Name()] = tool.InputSchema()
	}
	hasProp := func(tool, prop string) {
		t.Helper()
		props, _ := schemas[tool]["properties"].(map[string]any)
		if _, ok := props[prop]; !ok {
			t.Fatalf("%s schema missing %q: %#v", tool, prop, props)
		}
	}
	hasProp("record_fact", "lead_ref")
	hasProp("add_intent", "lead_ref")
	hasProp("add_intent", "lead_refs")
	hasProp("prove_goal", "lead_ref")
	hasProp("prove_goal", "lead_refs")
	hasProp("list_findings", "q")
	hasProp("list_findings", "source_lead")
	hasProp("list_findings", "source_rule_id")

	rf := ts.recordFact().Description()
	if !strings.Contains(rf, "lead_ref") || !strings.Contains(rf, "refuted") {
		t.Fatalf("record_fact description should explain lead_ref: %s", rf)
	}
	rfSchema, _ := ts.recordFact().InputSchema()["properties"].(map[string]any)
	if leadRef, _ := rfSchema["lead_ref"].(map[string]any); leadRef == nil || leadRef["type"] != "string" {
		t.Fatalf("record_fact lead_ref should be optional string: %#v", rfSchema["lead_ref"])
	}
	reportDesc := ts.addFinding().Description()
	if strings.Contains(reportDesc, "audit.java.sqli") || !strings.Contains(reportDesc, "audit.java.sql-concat-taint") {
		t.Fatalf("report_finding description must use a real rule id: %s", reportDesc)
	}
	reportProps, _ := ts.addFinding().InputSchema()["properties"].(map[string]any)
	for _, name := range []string{"source_rule_id", "source_lead"} {
		if p, _ := reportProps[name].(map[string]any); p == nil || !strings.Contains(p["description"].(string), "audit.java.sql-concat-taint") {
			t.Fatalf("report_finding %s description should use real rule id: %#v", name, reportProps[name])
		}
	}
}

func TestPromptsCarryLeadBudgetScopeAndGateHints(t *testing.T) {
	for name, tmpl := range map[string]string{
		"planner": plannerDefaultTmpl,
		"worker":  workerDefaultTmpl,
	} {
		for _, want := range []string{"head_limit=50", "只覆盖 head 快照", "lead_ref", "未处置"} {
			if !strings.Contains(tmpl, want) {
				t.Fatalf("%s prompt missing %q", name, want)
			}
		}
	}
	for name, tmpl := range map[string]string{
		"retester":         RetesterDefaultPrompt,
		"finding_reviewer": FindingReviewerDefaultPrompt,
		"interrogator":     InterrogatorDefaultTmpl,
	} {
		if !strings.Contains(tmpl, "基线") && !strings.Contains(tmpl, "head 快照") {
			t.Fatalf("%s prompt missing baseline/head snapshot scope note", name)
		}
	}
	if !strings.Contains(RetesterDefaultPrompt, "只覆盖基线版本") || !strings.Contains(RetesterDefaultPrompt, "目标版本") {
		t.Fatal("retester prompt must state source_leads only covers baseline, not target version")
	}
	if !strings.Contains(InterrogatorDefaultTmpl, "unseen_error") || !strings.Contains(InterrogatorDefaultTmpl, "lead_ref") {
		t.Fatal("interrogator prompt should mention unseen_error/lead_ref checks")
	}
}

// TestReportFindingDispositionAndProveGoalGate exercises the DB-backed E1 loop:
// report_finding confirms a lead, record_fact refutes one, and prove_goal stays
// blocked while any ERROR lead is undisposed. Skips without a test DSN.
func TestParseLeadLineSevenColumns(t *testing.T) {
	// Real 7-column leads.txt row (writer: severity, rule, path:line, sink,
	// confidence, message, hint). The trailing columns must never leak into Key.
	line := "ERROR\taudit.java.sql-concat-taint\tsrc/main/A.java:88\tquery\tHIGH\tmsg: with colon\thint: more"
	e, ok := parseLeadLine(line)
	if !ok {
		t.Fatal("valid 7-column row rejected")
	}
	if e.Severity != "ERROR" || e.RuleID != "audit.java.sql-concat-taint" ||
		e.Path != "src/main/A.java" || e.Line != 88 ||
		e.Key != "audit.java.sql-concat-taint@src/main/A.java:88" {
		t.Fatalf("7-column parse wrong: %+v", e)
	}

	// Rule column "-" is the writer's empty placeholder: normalize to empty and
	// build a bare path:line key.
	e, ok = parseLeadLine("WARNING\t-\t./src/B.java:12\t-\t-\t-\t-")
	if !ok || e.RuleID != "" || e.Key != "src/B.java:12" || e.Path != "src/B.java" || e.Line != 12 {
		t.Fatalf("dash rule/location wrong: ok=%v %+v", ok, e)
	}

	// Invalid path:line must skip the row, never build a pseudo key from the rest.
	for _, bad := range []string{
		"ERROR\trule\tsrc/C.java\tquery\tHIGH\tmsg\thint",
		"ERROR\trule\t\tquery\tHIGH\tmsg\thint",
		"ERROR\trule\tsrc/C.java:0\tquery\tHIGH\tmsg\thint",
		"ERROR\trule",
	} {
		if got, ok := parseLeadLine(bad); ok || got.Key != "" {
			t.Fatalf("malformed row must be skipped: %q -> %+v ok=%v", bad, got, ok)
		}
	}

	// Legacy 3-column rows remain accepted.
	if e, ok := parseLeadLine("INFO\taudit.secret\tsrc/D.java:4"); !ok || e.Key != "audit.secret@src/D.java:4" {
		t.Fatalf("legacy 3-column row wrong: ok=%v %+v", ok, e)
	}
}

func TestComputeLeadStatsFromSevenColumnFile(t *testing.T) {
	root := t.TempDir()
	idxDir := filepath.Join(root, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leads := strings.Join([]string{
		"ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint",
		"ERROR\taudit.java.command-taint\tsrc/B.java:20\tcmd\tHIGH\tmsg\thint",
		"WARNING\taudit.java.xss\tsrc/C.java:30\tsink\tMEDIUM\tmsg\thint",
		"INFO\taudit.secret\tsrc/D.java:40\tsecret\tLOW\tmsg\thint",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}
	okIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- 扫描完成：2026-12-31 10:00:00\n" +
		"- 解析文件：10　扫描自身报错：0　耗时：50 ms\n" +
		"- 命中：共 4 条（ERROR 2 / WARNING 1 / INFO 1）\n" +
		"<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(filepath.Join(root, "sourceref", "INDEX.md"), []byte(okIndex), 0o644); err != nil {
		t.Fatal(err)
	}
	ls, entries := readLeadsDetails(root)
	if !ls.Exists || ls.IndexStale || ls.IndexWarn || len(entries) != 4 {
		t.Fatalf("summary/entries wrong: summary=%+v entries=%+v", ls, entries)
	}
	wantKeys := []string{
		"audit.java.sql-concat-taint@src/A.java:10",
		"audit.java.command-taint@src/B.java:20",
		"audit.java.xss@src/C.java:30",
		"audit.secret@src/D.java:40",
	}
	for i, want := range wantKeys {
		if entries[i].Key != want {
			t.Fatalf("entry %d key=%q want %q", i, entries[i].Key, want)
		}
	}
	disps := map[string]string{
		"audit.java.sql-concat-taint@src/A.java:10": "confirmed",
		"audit.java.xss@src/C.java:30":              "refuted",
	}
	st := computeLeadStats(entries, disps)
	if st.Total != 4 || st.Error != 2 || st.Warning != 1 || st.Info != 1 {
		t.Fatalf("severity counts wrong: %+v", st)
	}
	if st.Disposed != 2 || st.UnseenError != 1 || st.UnseenWarning != 0 || st.UnseenInfo != 1 {
		t.Fatalf("disposition join wrong: %+v", st)
	}
}

func TestCanonicalLeadKeyScopedAtPath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"audit.js.rule@src/@scope/a.ts:10", "audit.js.rule@src/@scope/a.ts:10"},
		{"src/@scope/a.js:10", "src/@scope/a.js:10"},
		{"rule@a.ts:10", "rule@a.ts:10"},
		{"audit.js.rule@./src/@scope/a.ts:10", "audit.js.rule@src/@scope/a.ts:10"},
		{"@scope/a.js:10", "@scope/a.js:10"},
		{"src/a@b.ts:10", "src/a@b.ts:10"},
	}
	for _, c := range cases {
		if got := canonicalLeadKey(c.in); got != c.want {
			t.Errorf("canonicalLeadKey(%q)=%q want %q", c.in, got, c.want)
		}
	}
	if canonical, rule, ok := normalizeLeadRef("audit.js.rule@src/@scope/a.ts:10"); !ok || canonical != "audit.js.rule@src/@scope/a.ts:10" || rule != "audit.js.rule" {
		t.Fatalf("normalizeLeadRef with scoped path wrong: canonical=%q rule=%q ok=%v", canonical, rule, ok)
	}
	if canonical, rule, ok := normalizeLeadRef("src/@scope/a.js:10"); !ok || canonical != "src/@scope/a.js:10" || rule != "" {
		t.Fatalf("normalizeLeadRef bare scoped path wrong: canonical=%q rule=%q ok=%v", canonical, rule, ok)
	}
}

func TestLeadGateStaleAndFreshIndex(t *testing.T) {
	root := t.TempDir()
	idxDir := filepath.Join(root, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leads := "ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint\n"
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}
	writeIndex := func(block string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "sourceref", "INDEX.md"), []byte(block), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Fresh successful block: ERROR lead blocks.
	writeIndex("<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- 扫描完成：2026-12-31 10:00:00\n" +
		"- 解析文件：10　扫描自身报错：0　耗时：50 ms\n" +
		"- 命中：共 1 条（ERROR 1 / WARNING 0 / INFO 0）\n" +
		"<!-- semgrep-leads:end -->\n")
	ls, entries := readLeadsDetails(root)
	if ls.IndexStale || ls.IndexWarn {
		t.Fatalf("fresh success block misclassified: %+v", ls)
	}
	stats := computeLeadStats(entries, nil)
	if msg, blocked := evaluateLeadGate(stats, true); !blocked || !strings.Contains(msg, "1 条未处置的 ERROR") {
		t.Fatalf("fresh ERROR lead must block: blocked=%v msg=%q", blocked, msg)
	}

	// Skipped / closed block: old leads.txt is stale and no longer blocks.
	writeIndex("<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- ⚠️ 本次未扫描/不可用：静态扫描已关闭，本次未扫描（旧线索可能已过期）\n" +
		"- 时间：2026-12-31 10:05:00\n" +
		"- `index/leads.txt`（如果存在）是**上一次**成功扫描的结果，可能已过期；不要把它当作本次扫描的产出。\n" +
		"<!-- semgrep-leads:end -->\n")
	ls, entries = readLeadsDetails(root)
	if !ls.IndexStale || ls.IndexStaleReason != "本次未扫描" {
		t.Fatalf("skipped block not detected as stale: %+v", ls)
	}
	if out := renderLeadsSummary(root); !strings.Contains(out, "已过期") || !strings.Contains(out, "重新扫描") {
		t.Fatalf("stale render missing rescan hint: %q", out)
	}
	stats = computeLeadStats(entries, nil)
	stats.Stale, stats.StaleReason = ls.IndexStale, ls.IndexStaleReason
	if msg, blocked := evaluateLeadGate(stats, true); blocked || msg != "" {
		t.Fatalf("stale leads must not block: blocked=%v msg=%q", blocked, msg)
	}
	if note := leadGateNote(stats); !strings.Contains(note, "过期") || !strings.Contains(note, "重新扫描") {
		t.Fatalf("stale note missing hint: %q", note)
	}

	// ToolSet.leadStats picks up the INDEX stale flag without a DB.
	ts := NewToolSet(&db.ExplorationStore{}, "planner")
	ts.SetTaskID(1)
	ts.historyTaskDir = root
	toolStats, _, err := ts.leadStats()
	if err != nil {
		t.Fatalf("leadStats: %v", err)
	}
	if !toolStats.Stale || toolStats.StaleReason != "本次未扫描" {
		t.Fatalf("leadStats did not propagate stale: %+v", toolStats)
	}
	if msg, block := leadGateDecision(toolStats, err, true); block || msg != "" {
		t.Fatalf("stale toolStats must not block: %q", msg)
	}

	// Failure block also marks stale.
	writeIndex("<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- ⚠️ 本次扫描未成功：扫描超时\n" +
		"- 时间：2026-12-31 10:10:00\n" +
		"<!-- semgrep-leads:end -->\n")
	ls, _ = readLeadsDetails(root)
	if !ls.IndexStale || ls.IndexStaleReason != "本次扫描未成功" {
		t.Fatalf("failure block not detected as stale: %+v", ls)
	}
}

func TestLeadGateFailClosedOnReadError(t *testing.T) {
	root := t.TempDir()
	idxDir := filepath.Join(root, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leads := "ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint\n"
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(&db.ExplorationStore{}, "planner")
	ts.SetTaskID(1)
	ts.historyTaskDir = root
	boom := errors.New("ledger unavailable")
	ts.leadDispositionReader = func(int64) ([]db.LeadDisposition, error) { return nil, boom }

	stats, _, err := ts.leadStats()
	if err == nil || !strings.Contains(err.Error(), "ledger unavailable") {
		t.Fatalf("leadStats must surface ledger read failure, got err=%v stats=%+v", err, stats)
	}
	msg, block := leadGateDecision(stats, err, true)
	if !block || !strings.Contains(msg, "fail-closed") || !strings.Contains(msg, "重试") {
		t.Fatalf("read error must fail closed with retry hint: block=%v msg=%q", block, msg)
	}
	// No leads / no error → allowed (distinct from a read failure).
	if msg, block := leadGateDecision(leadDispositionStats{}, nil, true); block || msg != "" {
		t.Fatalf("empty stats must pass: block=%v msg=%q", block, msg)
	}
	// Explicitly disabled gate is not fail-closed.
	if msg, block := leadGateDecision(leadDispositionStats{}, boom, false); block || msg != "" {
		t.Fatalf("disabled gate must not block on read errors: block=%v msg=%q", block, msg)
	}

	// INDEX read failure (non-NotExist) also fails closed.
	root2 := t.TempDir()
	idxDir2 := filepath.Join(root2, "sourceref", "index")
	if err := os.MkdirAll(idxDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(idxDir2, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root2, "sourceref", "INDEX.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	ts2 := NewToolSet(&db.ExplorationStore{}, "planner")
	ts2.SetTaskID(1)
	ts2.historyTaskDir = root2
	if _, _, err := ts2.leadStats(); err == nil || !strings.Contains(err.Error(), "INDEX.md") {
		t.Fatalf("INDEX read failure must fail closed, got err=%v", err)
	}
}

func TestRecordFactLeadRefRequiresObserved(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"observed", true},
		{" Observed ", true},
		{"OBSERVED", true},
		{"inferred", false},
		{"", false},
		{"verified", false},
	} {
		if got := leadRefConfidenceObserved(c.in); got != c.want {
			t.Errorf("leadRefConfidenceObserved(%q)=%v want %v", c.in, got, c.want)
		}
	}
	ts := NewToolSet(nil, "worker")
	desc := ts.recordFact().Description()
	if !strings.Contains(desc, "observed") || !strings.Contains(desc, "lead_ref") || !strings.Contains(desc, "refuted") {
		t.Fatalf("record_fact description must explain observed requirement: %s", desc)
	}
	props, _ := ts.recordFact().InputSchema()["properties"].(map[string]any)
	leadDesc, _ := props["lead_ref"].(map[string]any)["description"].(string)
	if !strings.Contains(leadDesc, "observed") || !strings.Contains(leadDesc, "refuted") {
		t.Fatalf("lead_ref schema must state observed requirement: %q", leadDesc)
	}
	confDesc, _ := props["confidence"].(map[string]any)["description"].(string)
	if !strings.Contains(confDesc, "observed") {
		t.Fatalf("confidence schema should mention observed requirement: %q", confDesc)
	}
	if pd := ts.proveGoal().Description(); !strings.Contains(pd, "observed") {
		t.Fatalf("prove_goal description should mention observed requirement: %s", pd)
	}
}

func TestReportFindingDispositionAndProveGoalGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("lead gate db", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	taskDir := t.TempDir()
	idxDir := filepath.Join(taskDir, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leads := strings.Join([]string{
		"ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tsql\tHIGH\tmsg\thint",
		"ERROR\taudit.java.command-taint\tsrc/B.java:20\tcmd\tHIGH\tmsg\thint",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "审完 A/B 两处线索"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "已核对源码"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.historyTaskDir = taskDir

	prove := func() (bool, string) {
		in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "已审完"})
		res, err := ts.proveGoal().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("prove_goal: %v", err)
		}
		return res.IsError, res.Flatten()
	}
	if isErr, text := prove(); !isErr || !strings.Contains(text, "2 条未处置的 ERROR") {
		t.Fatalf("prove_goal should block on 2 undisposed ERROR leads, got isErr=%v %q", isErr, text)
	}

	// report_finding confirms the first lead (path normalized, rule backfilled).
	reportIn, _ := json.Marshal(map[string]any{
		"vulnclass": "SQL注入", "severity": "high", "summary": "拼接 SQL",
		"evidence":    "src/A.java:10 处拼接 SQL",
		"source_lead": "audit.java.sql-concat-taint@./src/A.java:10",
	})
	res, err := ts.addFinding().Call(context.Background(), reportIn, nil)
	if err != nil || res.IsError {
		t.Fatalf("report_finding failed: err=%v res=%q", err, res.Flatten())
	}
	out := reportFindingResult(t, res.Flatten())
	fid := findingIDFrom(t, out)
	var ruleID, lead string
	if err := d.QueryRow(`SELECT source_rule_id, source_lead FROM findings WHERE id=$1`, fid).Scan(&ruleID, &lead); err != nil {
		t.Fatal(err)
	}
	if ruleID != "audit.java.sql-concat-taint" || lead != "audit.java.sql-concat-taint@src/A.java:10" {
		t.Fatalf("source fields not normalized/backfilled: rule=%q lead=%q", ruleID, lead)
	}
	disps, err := d.Exploration(task.ExplorationID).ListLeadDispositions(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	dispMap := map[string]db.LeadDisposition{}
	for _, it := range disps {
		dispMap[it.LeadKey] = it
	}
	if got := dispMap["audit.java.sql-concat-taint@src/A.java:10"]; got.Status != db.LeadDispositionConfirmed || got.FindingID != fid {
		t.Fatalf("confirmed disposition wrong: %+v (all=%v)", got, dispMap)
	}

	// Still one undisposed ERROR → still blocked.
	if isErr, text := prove(); !isErr || !strings.Contains(text, "1 条未处置的 ERROR") {
		t.Fatalf("prove_goal should block on 1 remaining ERROR lead, got isErr=%v %q", isErr, text)
	}

	// inferred (weak evidence) with lead_ref must NOT write a refuted disposition
	// or clear the gate; the tool result explains that observed is required.
	inferredIn, _ := json.Marshal(map[string]any{
		"summary": "B.java:20 命令参数疑似来自常量", "detail": "仅从命名推断，未穷尽手段",
		"evidence": "src/B.java:20 exec(...)", "confidence": "inferred",
		"lead_ref": "audit.java.command-taint@src/B.java:20",
	})
	ires, err := ts.recordFact().Call(context.Background(), inferredIn, nil)
	if err != nil || ires.IsError {
		t.Fatalf("record_fact(inferred) failed: err=%v res=%q", err, ires.Flatten())
	}
	if !strings.Contains(ires.Flatten(), "observed") || !strings.Contains(ires.Flatten(), "lead_ref") {
		t.Fatalf("inferred record_fact should explain observed requirement: %q", ires.Flatten())
	}
	disps, _ = d.Exploration(task.ExplorationID).ListLeadDispositions(task.ID)
	for _, it := range disps {
		if it.LeadKey == "audit.java.command-taint@src/B.java:20" {
			t.Fatalf("inferred fact must not write a disposition: %+v", it)
		}
	}
	if isErr, text := prove(); !isErr || !strings.Contains(text, "1 条未处置的 ERROR") {
		t.Fatalf("inferred lead_ref must not clear the gate, got isErr=%v %q", isErr, text)
	}

	// record_fact with confidence=observed refutes the second lead.
	factIn, _ := json.Marshal(map[string]any{
		"summary": "B.java:20 命令参数来自常量", "detail": "调用点使用固定参数",
		"evidence": "src/B.java:20 exec(\"ls\")", "confidence": "observed",
		"lead_ref": "audit.java.command-taint@src/B.java:20",
	})
	fres, err := ts.recordFact().Call(context.Background(), factIn, nil)
	if err != nil || fres.IsError {
		t.Fatalf("record_fact failed: err=%v res=%q", err, fres.Flatten())
	}
	foundRefuted := false
	disps, _ = d.Exploration(task.ExplorationID).ListLeadDispositions(task.ID)
	for _, it := range disps {
		if it.LeadKey == "audit.java.command-taint@src/B.java:20" {
			foundRefuted = true
			if it.Status != db.LeadDispositionRefuted {
				t.Fatalf("refuted disposition wrong: %+v", it)
			}
		}
	}
	if !foundRefuted {
		t.Fatalf("observed record_fact did not write refuted disposition: %+v", disps)
	}
	if isErr, text := prove(); isErr {
		t.Fatalf("prove_goal should pass after all ERROR leads disposed: %s", text)
	}
}

// TestProveGoalStaleLeadsIndexAllowsSeal: when INDEX.md says this run skipped
// the scan (closed/unconfigured/failed), the old leads.txt is stale and its
// undisposed ERROR leads must not block prove_goal; the success text explains
// that the leads expired and can be rescanned.
func TestProveGoalStaleLeadsIndexAllowsSeal(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("stale leads gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	taskDir := t.TempDir()
	idxDir := filepath.Join(taskDir, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"),
		[]byte("ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skippedIndex := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n" +
		"- ⚠️ 本次未扫描/不可用：静态扫描已关闭，本次未扫描（旧线索可能已过期）\n" +
		"- 时间：2026-12-31 10:05:00\n" +
		"<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(filepath.Join(taskDir, "sourceref", "INDEX.md"), []byte(skippedIndex), 0o644); err != nil {
		t.Fatal(err)
	}

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "审完线索"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "已核对源码"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.historyTaskDir = taskDir
	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "已审完"})
	res, err := ts.proveGoal().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("prove_goal: %v", err)
	}
	if res.IsError {
		t.Fatalf("stale leads must not block prove_goal: %q", res.Flatten())
	}
	if text := res.Flatten(); !strings.Contains(text, "过期") || !strings.Contains(text, "重新扫描") {
		t.Fatalf("stale prove_goal result should explain expiration/rescan: %q", text)
	}
}

// TestProveGoalStaleScanRunAllowsSeal: even when INDEX.md is missing, a
// failed/skipped task_semgrep_runs row makes old leads stale via the store.
func TestProveGoalStaleScanRunAllowsSeal(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("stale scan run gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.FinishSemgrepRun(task.ID, db.ScanStatusSkipped, 0, 0, 0, 0, "", "", "本次未扫描"); err != nil {
		t.Fatal(err)
	}

	taskDir := t.TempDir()
	idxDir := filepath.Join(taskDir, "sourceref", "index")
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(idxDir, "leads.txt"),
		[]byte("ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "审完线索"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "已核对源码"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.historyTaskDir = taskDir
	stats, _, err := ts.leadStats()
	if err != nil {
		t.Fatalf("leadStats: %v", err)
	}
	if !stats.Stale || stats.StaleReason != "本次未扫描/跳过" {
		t.Fatalf("skipped scan run should mark leads stale: %+v", stats)
	}
	in, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "已审完"})
	res, err := ts.proveGoal().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("prove_goal: %v", err)
	}
	if res.IsError {
		t.Fatalf("stale scan run must not block prove_goal: %q", res.Flatten())
	}
}
