package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sourcehistory"
)

// TestNormalizeInterrogation 固定「拷打结论」的收敛规则：这三条规则决定了这个功能是
// 把关还是摆设——pass 必须带 100% 完成度、reject 必须给得出缺口、未知档位不能放行。
const testInterrogationEvidence = "抽检 src/routes.ts:12 与 src/auth.ts:88，均存在真实权限判定"

func TestNormalizeInterrogation(t *testing.T) {
	cases := []struct {
		name      string
		in        InterrogationResult
		toolCalls int
		want      string
	}{
		{
			name:      "pass with full completion and evidence stays pass",
			in:        InterrogationResult{Verdict: "pass", Completion: 100, Summary: "全部接口有权限判定", Evidence: testInterrogationEvidence},
			toolCalls: 3,
			want:      "pass",
		},
		{
			// 自相矛盾的结论不能关任务：说通过却只到 90%，按打回处理。
			name:      "pass under 100 is downgraded to reject",
			in:        InterrogationResult{Verdict: "PASS", Completion: 90, Summary: "基本完成", Evidence: testInterrogationEvidence},
			toolCalls: 3,
			want:      "reject",
		},
		{
			// 机械门槛：一句话 pass（没有查证过程）不能放行。
			name:      "pass without evidence is downgraded to insufficient",
			in:        InterrogationResult{Verdict: "pass", Completion: 100, Summary: "看过了没问题"},
			toolCalls: 3,
			want:      "insufficient",
		},
		{
			// 字数门槛：敷衍一句不算查证过程。
			name:      "pass with too-short evidence is downgraded to insufficient",
			in:        InterrogationResult{Verdict: "pass", Completion: 100, Summary: "ok", Evidence: "看过了"},
			toolCalls: 3,
			want:      "insufficient",
		},
		{
			// 整场没调任何工具（即没有实际查证）就判通过，不能放行。
			name:      "pass without any tool call is downgraded to insufficient",
			in:        InterrogationResult{Verdict: "pass", Completion: 100, Summary: "ok", Evidence: testInterrogationEvidence},
			toolCalls: 0,
			want:      "insufficient",
		},
		{
			name: "reject without gaps becomes insufficient",
			in:   InterrogationResult{Verdict: "reject", Completion: 60, Summary: "没做完"},
			want: "insufficient",
		},
		{
			name: "unknown verdict never passes",
			in:   InterrogationResult{Verdict: "partial", Completion: 80, Summary: "做了一半"},
			want: "insufficient",
		},
		{
			name:      "completion is clamped",
			in:        InterrogationResult{Verdict: "pass", Completion: 130, Summary: "超额", Evidence: testInterrogationEvidence},
			toolCalls: 2,
			want:      "pass",
		},
		{
			// 拷打模式：列了缺口（含更深审计方向）就不许 pass——否则缺口变成没人执行的建议。
			name: "pass with gaps is downgraded to reject",
			in: InterrogationResult{Verdict: "pass", Completion: 100, Summary: "验收项齐了",
				Evidence: testInterrogationEvidence, Gaps: []string{"权限链只到 Controller，未追到 Service 的校验逻辑"}},
			toolCalls: 3,
			want:      "reject",
		},
		{
			// 只有空白 gaps 不算缺口，不能误伤真正的 pass。
			name: "pass with blank gaps stays pass",
			in: InterrogationResult{Verdict: "pass", Completion: 100, Summary: "无更深方向",
				Evidence: testInterrogationEvidence, Gaps: []string{"  ", ""}},
			toolCalls: 3,
			want:      "pass",
		},
	}
	for _, c := range cases {
		got := normalizeInterrogation(c.in, c.toolCalls)
		if got.Verdict != c.want {
			t.Fatalf("%s: verdict = %q, want %q (res=%+v)", c.name, got.Verdict, c.want, got)
		}
		if got.Completion < 0 || got.Completion > 100 {
			t.Fatalf("%s: completion %d out of range", c.name, got.Completion)
		}
		if c.want == "reject" && len(got.Gaps) == 0 {
			t.Fatalf("%s: reject must carry at least one gap", c.name)
		}
		if strings.TrimSpace(got.Summary) == "" {
			t.Fatalf("%s: summary must never be empty", c.name)
		}
	}
}

// TestInterrogatorPromptRequiresFindingFault 钉住拷打模式的口径：即使目标字面达成、
// 指标都对得上，拷打者也必须继续找茬（Q4）并判 reject 把目标打回去，pass 只是例外。
// 没有这一段，拷打就会退化成"验收项齐了就放行"的普通复核。
func TestInterrogatorPromptRequiresFindingFault(t *testing.T) {
	for _, want := range []string{
		"找茬",
		"即使目标字面已全部达成、量化指标也都对得上，你也**不得就此放行**",
		"「已经完成、指标对上了」不是 pass 的理由",
		"pass 是例外，不是默认",
		"还差哪一层没审到底",
		"链条深度",
		"否定结论深度",
	} {
		if !strings.Contains(InterrogatorDefaultTmpl, want) {
			t.Fatalf("拷打提示词缺少拷打模式口径 %q", want)
		}
	}
}

// TestRenderInterrogationInputClearingStillChallenges 钉住补验轮也不能变成"只验上次缺口、
// 补上就放行"：补上只是及格，仍要继续按 Q4 往更深一层找茬。
func TestRenderInterrogationInputClearingStillChallenges(t *testing.T) {
	in := renderInterrogationInput(InterrogationRequest{
		GoalID: 7, GoalText: "梳理 order 模块全部接口", Round: 2, Budget: 1,
		Clearing: true, PriorRuns: 1, PriorNote: "权限链只到 Controller",
	})
	for _, want := range []string{"补验轮", "补上只是及格", "更深一层找茬"} {
		if !strings.Contains(in, want) {
			t.Fatalf("补验轮输入缺少 %q:\n%s", want, in)
		}
	}
}

// TestRangeModeInterrogatorKeepsConclusionAndReadTools 钉住「区间任务的拷打能交卷」。
//
// 修复前：AugmentTools 的区间分支按 planner/worker 白名单裁剪，把
// record_interrogation_result 和 Read/Grep/Glob/LS 一并裁掉——每轮拷打必然以
// 「没有调用 record_interrogation_result」失败，目标永远标未经复核，还白烧一次会话。
func TestRangeModeInterrogatorKeepsConclusionAndReadTools(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tasks", "42", sourcehistory.Dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(sourcehistory.Manifest{Mode: sourcehistory.RangeMode, RangeCoverage: &sourcehistory.RangeCoverage{}})
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	oldResolve := ToolResolve
	ToolResolve = nil
	t.Cleanup(func() { ToolResolve = oldResolve })

	ts := NewToolSet(nil, db.InterrogatorAgentKey)
	ts.SetTaskID(42)
	base := append(ts.InterrogatorTools(), readOnlyFileTools()...)
	mode := ts.prepareSourceHistory(root)
	if mode != sourceHistoryModeRange {
		t.Fatalf("模式 = %q，期望区间模式", mode)
	}
	guidance := interrogatorHistoryGuidance(mode, ts.historyTaskDir)
	if !strings.Contains(guidance, "只读复核") || !strings.Contains(guidance, "history_range_scope") {
		t.Fatalf("拷打区间引导语不对：%q", guidance)
	}
	if strings.Contains(guidance, "经静态源码核对的发现通过 report_finding 写回") {
		t.Fatal("拷打不应拿到 planner/worker 的写回工作流引导")
	}
	ctx := withSourceHistory(t.Context(), guidance, ts)
	tools, _, cleanup := AugmentTools(ctx, db.InterrogatorAgentKey, base)
	defer cleanup()
	got := map[string]bool{}
	for _, name := range toolNames(tools) {
		got[name] = true
	}
	for _, want := range []string{"record_interrogation_result", "Read", "Grep", "Glob", "LS", "graph_overview", "history_range_scope"} {
		if !got[want] {
			t.Fatalf("区间拷打工具面缺少 %q: %v", want, toolNames(tools))
		}
	}
	for _, forbidden := range []string{"prove_goal", "report_finding", "add_intent", "record_fact", "Write", "Edit"} {
		if got[forbidden] {
			t.Fatalf("区间拷打不应拿到写回工具 %q: %v", forbidden, toolNames(tools))
		}
	}
}

// TestRenderInterrogationInput 保证拷打拿得到三样必需输入：目标原文、它这是第几轮/共几轮、
// 以及规划者声称的证据 id。少一样，拷打就退化成"再读一遍摘要"。
func TestRenderInterrogationInput(t *testing.T) {
	in := renderInterrogationInput(InterrogationRequest{
		GoalID:     12,
		GoalText:   "梳理 order 模块全部接口及权限",
		Round:      2,
		Budget:     2,
		PriorRuns:  1,
		PriorNote:  "接口清单只覆盖 12/37 条路由",
		EvidenceID: []int64{31, 32},
		SourceRoot: "/data/tasks/7/source",
	})
	for _, want := range []string{
		"目标 #12", "梳理 order 模块全部接口及权限", "第 2/2 轮", "最后一轮",
		"上一轮结论：接口清单只覆盖 12/37 条路由", "#31", "#32", "/data/tasks/7/source",
	} {
		if !strings.Contains(in, want) {
			t.Fatalf("input missing %q:\n%s", want, in)
		}
	}
	// 没有源码根时必须明说"不可读"，否则模型会假装自己抽检过源码。
	noSource := renderInterrogationInput(InterrogationRequest{GoalID: 3, GoalText: "x", Round: 1, Budget: 1})
	if !strings.Contains(noSource, "没有可读的源码目录") {
		t.Fatalf("missing no-source warning:\n%s", noSource)
	}
	// 完全没有证据节点的盖章本身就是疑点，必须写出来。
	if !strings.Contains(noSource, "没有给出任何证据节点") {
		t.Fatalf("missing no-evidence warning:\n%s", noSource)
	}
}

// TestCountsAsInterrogationCheckWhitelistsEvidenceTools 钉住「整场没调用查证工具就
// pass → insufficient」这道机械门槛不是死代码，且不会被 Skill 等调度工具白送。
//
// 修复前：Interrogate 对每条非结论工具的 tool_use 都累加 toolCalls，而提示词强制
// 开局调 Skill(name=pua)——只要照做 toolCalls 就必然 >= 1（调一次 list_goals 也算），
// 门槛恒为真；模型只调 Skill、编一段 >=12 字的 evidence 就能拿 pass。现在只认真正
// 读图/证据/源码/材料的工具。
func TestCountsAsInterrogationCheckWhitelistsEvidenceTools(t *testing.T) {
	// 结论工具、Skill 与其它非查证工具都不能白送一次查证
	for _, name := range []string{"record_interrogation_result", "Skill", "TodoWrite", "set_goals", "unknown_tool", ""} {
		if countsAsInterrogationCheck(db.Activity{Kind: "tool_use", Tool: name}) {
			t.Fatalf("%q 不能被算作查证工具调用", name)
		}
	}
	// 读/查工具算（含裸文件工具、图/轨迹工具与区间材料工具）
	for _, name := range []string{
		"Read", "Grep", "Glob", "LS",
		"graph_overview", "list_findings", "list_facts", "node_detail", "expand_digest",
		"list_goals", "list_assets", "list_companies", "list_untested_assets",
		"get_worker_output", "get_worker_trace", "search_all_worker_traces",
		"history_range_scope", "history_range_changes", "history_range_context",
	} {
		if !countsAsInterrogationCheck(db.Activity{Kind: "tool_use", Tool: name}) {
			t.Fatalf("%s 应算一次查证工具调用", name)
		}
	}
	// 非工具事件不算
	for _, kind := range []string{"text", "thinking", "tool_result", "result", "round", "usage"} {
		if countsAsInterrogationCheck(db.Activity{Kind: kind, Tool: "Read"}) {
			t.Fatalf("kind=%s 不应算查证工具调用", kind)
		}
	}
}

// TestInterrogationResultRecorded 覆盖结论工具的最小契约：写进 ToolSet 后能被宿主读出。
func TestInterrogationResultRecorded(t *testing.T) {
	ts := NewToolSet(nil, "interrogator")
	if _, ok := ts.InterrogationResult(); ok {
		t.Fatal("no verdict should be recorded before the tool runs")
	}
	// 没有探索图时工具应当拒绝（而不是写进一个没有任务上下文的 ToolSet）。
	res, err := ts.InterrogationResultTool().Call(t.Context(), []byte(`{"verdict":"pass","completion":100,"summary":"ok","evidence":"抽检了真实文件"}`), nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.IsError {
		t.Fatalf("record_interrogation_result should refuse without a task store, got %+v", res)
	}
	if _, ok := ts.InterrogationResult(); ok {
		t.Fatal("a refused call must not leave a verdict behind")
	}
}

// TestInterrogationResultOnlyFirstAccepted 钉住「一次拷打只认第一份结论」：后写的不能
// 覆盖已经提交的（否则落地结论会与模型最后一句对不上）。
func TestInterrogationResultOnlyFirstAccepted(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("itg-once", "拷打结论只认首次")
	if err != nil {
		t.Fatalf("create exploration: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	ts := NewToolSet(d.Exploration(expID), db.InterrogatorAgentKey)
	first, err := ts.InterrogationResultTool().Call(t.Context(), []byte(`{"verdict":"reject","completion":40,"summary":"缺 9 条权限判定","gaps":["补 order 模块权限判定"],"evidence":"抽检了 order.go:88"}`), nil)
	if err != nil || first.IsError {
		t.Fatalf("首次提交应成功: err=%v res=%+v", err, first)
	}
	second, err := ts.InterrogationResultTool().Call(t.Context(), []byte(`{"verdict":"pass","completion":100,"summary":"改主意了","evidence":"抽检了 order.go:88 且都补齐了"}`), nil)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if !second.IsError {
		t.Fatalf("重复提交应被拒绝，实际接受: %+v", second)
	}
	got, ok := ts.InterrogationResult()
	if !ok || got.Verdict != "reject" || got.Completion != 40 {
		t.Fatalf("先写入的结论被覆盖了: %+v (ok=%v)", got, ok)
	}
}
