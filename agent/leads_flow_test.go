package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestRenderTriggersLeadsKind: leads 就绪事件必须告诉 planner 线索在哪、怎么 Grep
// （显式 output_mode="content"），以及线索只是候选、必须回源码确认可控性。
func TestRenderTriggersLeadsKind(t *testing.T) {
	out := renderTriggers(&db.ExplorationStore{}, []TriggerEvent{{
		Kind:   "leads",
		Detail: "共 12 条（ERROR 3 / WARNING 7 / INFO 2）",
	}})
	for _, want := range []string{
		"静态扫描线索已就绪",
		"共 12 条（ERROR 3 / WARNING 7 / INFO 2）",
		"sourceref/INDEX.md",
		"静态扫描线索",
		`sourceref/index/leads.txt`,
		`output_mode="content"`,
		"候选",
		"回源码确认可控性",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("leads trigger missing %q:\n%s", want, out)
		}
	}
	// 空摘要也要能渲染出可读说明。
	if got := renderTriggers(&db.ExplorationStore{}, []TriggerEvent{{Kind: "leads"}}); !strings.Contains(got, "静态扫描线索已就绪") {
		t.Fatalf("empty leads trigger rendered poorly: %q", got)
	}
}

// TestReportFindingSchemaExposesSourceFields: report_finding 的可选溯源参数必须
// 出现在 schema 里（模型才看得见），且不是必填（保持旧调用兼容）。
func TestReportFindingSchemaExposesSourceFields(t *testing.T) {
	tool := NewToolSet(nil, "worker").addFinding()
	schema := tool.InputSchema()
	props, _ := schema["properties"].(map[string]any)
	for _, name := range []string{"source_rule_id", "source_lead"} {
		p, ok := props[name].(map[string]any)
		if !ok {
			t.Fatalf("report_finding schema missing %q: %#v", name, props)
		}
		if p["type"] != "string" {
			t.Fatalf("%s should be string: %#v", name, p)
		}
	}
	if req, ok := schema["required"].([]any); ok {
		for _, r := range req {
			if r == "source_rule_id" || r == "source_lead" {
				t.Fatalf("%v must stay optional", r)
			}
		}
	}
	if !strings.Contains(tool.Description(), "source_rule_id") || !strings.Contains(tool.Description(), "source_lead") {
		t.Fatalf("report_finding description should mention source fields: %s", tool.Description())
	}
}

// TestPromptsGrepLeadsWithContentMode: planner/worker 提示词里所有 Grep leads.txt
// 的指引必须显式写明 output_mode="content"（默认 files_with_matches 只返回路径），
// 并且要求 INDEX 线索块带 ⚠️ 时按不全/过期处理。
func TestPromptsGrepLeadsWithContentMode(t *testing.T) {
	for name, tmpl := range map[string]string{
		"planner": plannerDefaultTmpl,
		"worker":  workerDefaultTmpl,
	} {
		if !strings.Contains(tmpl, `output_mode="content"`) {
			t.Fatalf("%s prompt missing output_mode=\"content\" guidance", name)
		}
		if !strings.Contains(tmpl, "⚠️") || !strings.Contains(tmpl, "线索不全或可能过期") {
			t.Fatalf("%s prompt missing truncated/stale warning handling", name)
		}
		if !strings.Contains(tmpl, "leads.txt") {
			t.Fatalf("%s prompt missing leads.txt", name)
		}
	}
	if !strings.Contains(workerDefaultTmpl, "list_findings") || !strings.Contains(workerDefaultTmpl, "source_lead") {
		t.Fatal("worker prompt should ask to dedupe leads with list_findings and fill source_lead")
	}
}

// TestReviewPromptsReferenceLeads: 复核/自动复核提示词应说明可用 source_leads 与
// source_rule_id/source_lead 辅助核对，同时明确 leads 只是候选、不可信。
func TestReviewPromptsReferenceLeads(t *testing.T) {
	for name, tmpl := range map[string]string{
		"retester":         RetesterDefaultPrompt,
		"finding_reviewer": FindingReviewerDefaultPrompt,
	} {
		for _, want := range []string{"source_leads", "source_rule_id", "source_lead", "output_mode=\"content\"", "候选", "不可信"} {
			if !strings.Contains(tmpl, want) {
				t.Fatalf("%s prompt missing %q", name, want)
			}
		}
	}
	if !strings.Contains(InterrogatorDefaultTmpl, "leads") || !strings.Contains(InterrogatorDefaultTmpl, "未验证") {
		t.Fatal("interrogator prompt should mention unverified leads in coverage checks")
	}
}

// TestReadLeadsSummary: 统计 leads.txt 总数与 ERROR/WARNING/INFO，识别 INDEX 线索块
// 缺失/⚠️ 状态；文件缺失且 INDEX 提到线索块时给出提醒而不是静默为空。
func TestReadLeadsSummary(t *testing.T) {
	root := t.TempDir()
	indexDir := filepath.Join(root, "sourceref", "index")
	if err := os.MkdirAll(indexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	leads := strings.Join([]string{
		"ERROR\taudit.java.sql-concat-taint\tsrc/A.java:10\tquery\tHIGH\tmsg\thint",
		"WARNING\taudit.java.xss\tsrc/B.java:20\tsink\tMEDIUM\tmsg\thint",
		"WARNING\taudit.java.xss\tsrc/C.java:30\tsink\tMEDIUM\tmsg\thint",
		"INFO\taudit.secret\tsrc/D.java:40\tsecret\tLOW\tmsg\thint",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(indexDir, "leads.txt"), []byte(leads), 0o644); err != nil {
		t.Fatal(err)
	}
	s := readLeadsSummary(root)
	if !s.Exists || s.Total != 4 || s.Error != 1 || s.Warning != 2 || s.Info != 1 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if s.IndexHasBlock || s.IndexWarn {
		t.Fatalf("missing INDEX should not report block: %+v", s)
	}
	out := renderLeadsSummary(root)
	if !strings.Contains(out, "共 4 条（ERROR 1 / WARNING 2 / INFO 1）") || !strings.Contains(out, `output_mode="content"`) {
		t.Fatalf("renderLeadsSummary wrong: %q", out)
	}

	// INDEX 带 ⚠️ 截断说明 → 必须提示线索不全/可能过期。
	index := "<!-- semgrep-leads:start -->\n## 静态扫描线索（Semgrep）\n\n- ⚠️ `index/leads.txt` 只保留了前 400 条：**清单不全**。\n<!-- semgrep-leads:end -->\n"
	if err := os.WriteFile(filepath.Join(root, "sourceref", "INDEX.md"), []byte(index), 0o644); err != nil {
		t.Fatal(err)
	}
	s = readLeadsSummary(root)
	if !s.IndexHasBlock || !s.IndexWarn {
		t.Fatalf("expected warned index block: %+v", s)
	}
	if out := renderLeadsSummary(root); !strings.Contains(out, "线索不全或可能过期") {
		t.Fatalf("missing stale warning: %q", out)
	}

	// leads.txt 缺失但 INDEX 仍提到线索块 → 提醒，不静默为空。
	if err := os.Remove(filepath.Join(indexDir, "leads.txt")); err != nil {
		t.Fatal(err)
	}
	s = readLeadsSummary(root)
	if s.Exists || !s.IndexHasBlock {
		t.Fatalf("expected missing file + index block: %+v", s)
	}
	out = renderLeadsSummary(root)
	if !strings.Contains(out, "leads.txt 不存在") {
		t.Fatalf("missing leads warning absent: %q", out)
	}

	// 两者都没有 → 空串。
	empty := t.TempDir()
	if got := renderLeadsSummary(empty); got != "" {
		t.Fatalf("expected empty render, got %q", got)
	}
}
