package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sourcehistory"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	historyTaskDir  string
	rangeHistory    bool
	findingRecorder FindingRecorder
	// leadDispositionReader is an optional test seam: when nil, lead dispositions
	// are read through t.ts.ListLeadDispositions. Tests inject an error here to
	// exercise the gate's fail-closed path without a database.
	leadDispositionReader func(taskID int64) ([]db.LeadDisposition, error)
	as                    *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs                    *db.CompanyStore // company store (optional)
	ts                    *db.ExplorationStore
	worker                string
	taskID                int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	// GoalMetDirect 标记这次 GoalMet 来自 goal_met（整体收官，目标不置 met），而不是
	// prove_goal 把所有目标逐个标 met——引擎拿它区分「met 声明是否可能被拷打退回过期」：
	// 只有 prove_goal 逐个盖章这条路，收尾时看到 open 目标才说明盖章之后被拷打退回了。
	GoalMet       bool
	GoalMetDirect bool
	Reason        string
	writes        WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// interroGoal, if set, is called when a goal transitions to met (planner only).
	// 它把「目标被判定完成」这件事交给服务端后台的拷打者复核；ToolSet 自己不等待
	// 结果——拷打是独立会话，跑完按结论把目标退回或放行，不能阻塞本轮规划。
	// 回调返回后 prove_goal 仍照常判「是否所有目标都已 met」（首次盖章与拷打并行）。
	// retry=true 表示目标本来就是 met，只是上一轮没跑出结论（标了未经复核），这次
	// 重复盖章是请求再验收一次；服务端按预算决定是否真的再入队。
	interroGoal func(goalID int64, retry bool)
	// interro 是本轮拷打（worker="interrogator"）提交的结论。只在 TorturerToolSet
	// 那一侧被写入；planner/worker 的 ToolSet 里恒为 nil。
	interro   *InterrogationResult
	interroMu sync.Mutex // 并行 tool_use 下保护 interro 的检查与首次写入
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// SetInterrogateGoal wires the「目标被标记完成 → 后台拷打」callback (see ToolSet.interroGoal).
// 只由 planner 接线：worker 没有 prove_goal，其它 agent 也不该盖章。
func (t *ToolSet) SetInterrogateGoal(fn func(goalID int64, retry bool)) { t.interroGoal = fn }

// InterrogationResult 返回本轮拷打提交的结论；ok=false 表示 Agent 跑完却没交结论
// （步数耗尽/直接放弃）——调用方必须把它当「这轮拷打没结果」处理，不能默认放行。
func (t *ToolSet) InterrogationResult() (InterrogationResult, bool) {
	if t == nil {
		return InterrogationResult{}, false
	}
	t.interroMu.Lock()
	defer t.interroMu.Unlock()
	if t.interro == nil {
		return InterrogationResult{}, false
	}
	return *t.interro, true
}

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, name := range required {
			req[i] = name
		}
		m["required"] = req
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

// strMax 同 str，但额外声明 maxLength。
//
// 口径要说清：SDK 的 tool.ValidateInput 只校验 object/required/primitive type，**不认
// maxLength**（norma/tool/schema.go），所以这不是"校验闸门"，而是给模型看的体量提示：
// 各家服务端/推理引擎（含 constrained decoding）会按 schema 约束生成长度，从而显著降低
// "字段写太长 → 本次参数被 max_tokens 截断 → 整次调用丢失"的概率。正文体量的真正硬
// 约束在 capInlinePackets（报文）与拆工具（报文走 attach_retest_packet）上。
func strMax(desc string, maxLen int) map[string]any {
	return map[string]any{"type": "string", "description": desc, "maxLength": maxLen}
}
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// leadsSummary 是静态扫描线索文件 sourceref/index/leads.txt 的轻量统计。
// 只用于给 planner/worker/拷打者一个可见的线索规模与严重度分布；它不是覆盖度
// 分母，也不代表这些线索已被验证。
type leadsSummary struct {
	Exists        bool
	Total         int
	Error         int
	Warning       int
	Info          int
	IndexHasBlock bool
	IndexWarn     bool // INDEX 的线索块含 ⚠️/失败/扫描器报错/解析失败说明
	IndexErrors   int  // 从 INDEX 块解析出的「扫描自身报错：N」计数
	// IndexStale 表示 INDEX 线索块明确声明本次未扫描/扫描未成功/跳过/不可用/
	// 已关闭/未配置：旧 leads.txt 是上一次扫描的过期结果，不再阻塞 prove_goal。
	IndexStale       bool
	IndexStaleReason string
	// ReadErr / IndexReadErr 记录读取失败（不存在不算失败）。leadStats 遇到读取
	// 失败时 fail-closed 拒绝盖章，而不是当成「没有线索」放行。
	ReadErr      error
	IndexReadErr error
}

// leadEntry is one parsed leads.txt row. Key is the canonical "rule@path:line"
// reference (or "path:line" when the rule column is empty) used to match rows
// against task_lead_dispositions.
type leadEntry struct {
	Severity string
	RuleID   string
	Path     string
	Line     int
	Key      string
}

// leadDispositionStats is the pure join result between leads.txt entries and the
// task's disposition ledger. Unseen* counts leads with no disposition row.
type leadDispositionStats struct {
	Total         int
	Error         int
	Warning       int
	Info          int
	Disposed      int
	UnseenError   int
	UnseenWarning int
	UnseenInfo    int
	// Stale 表示 leads.txt 来自上一次扫描、本次未扫描/失败：这些 ERROR 线索不再
	// 阻塞 prove_goal/goal_met（但会在文案里说明线索已过期可重新扫描）。
	Stale       bool
	StaleReason string
}

var reLeadsIndexErrors = regexp.MustCompile(`(?:扫描自身报错|扫描器自身报错|Errors)\s*[：:=]\s*(\d+)`)

// parseLeadLine parses one tab-separated leads.txt row:
//
//	severity <TAB> rule <TAB> path:line <TAB> sink <TAB> confidence <TAB> message <TAB> hint
//
// Only the first three columns participate in the lead key; older 3-column rows
// are still accepted. A rule column of "-" (the writer's empty placeholder) is
// normalized to empty. Rows whose location column is not a valid path:line are
// skipped instead of turning the trailing columns into a pseudo key.
func parseLeadLine(line string) (leadEntry, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return leadEntry{}, false
	}
	parts := strings.Split(line, "\t")
	if len(parts) < 3 {
		return leadEntry{}, false
	}
	sev := strings.ToUpper(strings.TrimSpace(parts[0]))
	if sev == "-" {
		sev = ""
	}
	rule := strings.TrimSpace(parts[1])
	if rule == "-" {
		rule = ""
	}
	loc := strings.TrimSpace(parts[2])
	path, lineNo, ok := parsePathLine(loc)
	if !ok {
		return leadEntry{}, false
	}
	path = normalizeFindingPath(path)
	if path == "" || lineNo <= 0 {
		return leadEntry{}, false
	}
	key := fmt.Sprintf("%s:%d", path, lineNo)
	if rule != "" {
		key = rule + "@" + key
	}
	key = db.NormalizeLeadKey(key)
	if key == "" {
		return leadEntry{}, false
	}
	return leadEntry{Severity: sev, RuleID: rule, Path: path, Line: lineNo, Key: key}, true
}

// leadsBlockStaleReason inspects the INDEX.md leads block written by semgrep
// (see semgrep/write.go: renderSkippedBlock / renderFailureBlock / renderBlock).
// It returns a short fixed reason when the block says this run did not produce
// the current lead list, or "" for a successful scan block. Blockquote warning
// lines (`> - ...`) are ignored because they may legitimately mention skipped
// paths; only plain status bullets (`- ...`) count.
func leadsBlockStaleReason(block string) string {
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "- ") || strings.Contains(trimmed, "扫描完成") {
			continue
		}
		for _, marker := range []struct{ needle, reason string }{
			{"本次未扫描", "本次未扫描"},
			{"本次扫描未成功", "本次扫描未成功"},
			{"扫描未成功", "本次扫描未成功"},
			{"扫描中", "扫描中"},
			{"不可用", "不可用"},
			{"跳过", "跳过"},
			{"已关闭", "已关闭"},
			{"未配置", "未配置"},
			{"扫描失败", "扫描失败"},
		} {
			if strings.Contains(trimmed, marker.needle) {
				return marker.reason
			}
		}
	}
	return ""
}

// readLeadsDetails reads leads.txt (if present) and the INDEX leads block once,
// returning both the summary counts and the parsed coordinates.
func readLeadsDetails(taskDir string) (leadsSummary, []leadEntry) {
	var s leadsSummary
	var entries []leadEntry
	taskDir = strings.TrimSpace(taskDir)
	if taskDir == "" {
		return s, entries
	}
	leadsPath := filepath.Join(taskDir, "sourceref", "index", "leads.txt")
	if f, err := os.Open(leadsPath); err == nil {
		s.Exists = true
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" {
				continue
			}
			s.Total++
			sev := strings.ToUpper(strings.TrimSpace(strings.SplitN(line, "\t", 2)[0]))
			switch sev {
			case "ERROR":
				s.Error++
			case "WARNING":
				s.Warning++
			case "INFO":
				s.Info++
			}
			if entry, ok := parseLeadLine(line); ok {
				entries = append(entries, entry)
			}
		}
		if serr := sc.Err(); serr != nil {
			s.ReadErr = serr
		}
	} else if !os.IsNotExist(err) {
		s.ReadErr = err
	}
	if b, err := os.ReadFile(filepath.Join(taskDir, "sourceref", "INDEX.md")); err == nil {
		if block, ok := leadsIndexBlock(string(b)); ok {
			s.IndexHasBlock = true
			if m := reLeadsIndexErrors.FindStringSubmatch(block); len(m) == 2 {
				s.IndexErrors, _ = strconv.Atoi(m[1])
			}
			s.IndexStaleReason = leadsBlockStaleReason(block)
			s.IndexStale = s.IndexStaleReason != ""
			s.IndexWarn = s.IndexStale || s.IndexErrors > 0 ||
				strings.Contains(block, "⚠") ||
				strings.Contains(block, "本次扫描未成功") ||
				strings.Contains(block, "清单不全") ||
				strings.Contains(block, "扫描器自身报错") ||
				strings.Contains(block, "解析失败")
		}
	} else if !os.IsNotExist(err) {
		s.IndexReadErr = err
	}
	return s, entries
}

// readLeadsSummary reads the task's leads.txt and counts total/severity, plus
// INDEX block status. Missing file leaves Exists=false.
func readLeadsSummary(taskDir string) leadsSummary {
	s, _ := readLeadsDetails(taskDir)
	return s
}

// computeLeadStats joins parsed lead rows with disposition statuses (lead_key →
// status). It is pure so the gate/counting rules are testable without a DB.
func computeLeadStats(entries []leadEntry, dispositions map[string]string) leadDispositionStats {
	var st leadDispositionStats
	for _, e := range entries {
		st.Total++
		switch e.Severity {
		case "ERROR":
			st.Error++
		case "WARNING":
			st.Warning++
		case "INFO":
			st.Info++
		}
		if e.Key != "" {
			if status, ok := dispositions[e.Key]; ok && strings.TrimSpace(status) != "" {
				st.Disposed++
				continue
			}
		}
		switch e.Severity {
		case "ERROR":
			st.UnseenError++
		case "WARNING":
			st.UnseenWarning++
		case "INFO":
			st.UnseenInfo++
		}
	}
	return st
}

// leadGateEnabled reports whether the undisposed-ERROR prove_goal gate is on.
// It defaults ON; set ARTEX_LEAD_GATE=off/0/false/disabled to disable it (e.g.
// for custom workflows that deliberately leave static-scan leads unverified).
func leadGateEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_LEAD_GATE"))) {
	case "0", "off", "false", "disabled", "no":
		return false
	}
	return true
}

// evaluateLeadGate is the pure decision function behind the prove_goal/goal_met
// lead gate: undisposed ERROR leads block; WARNING leads only warn. Stale leads
// (INDEX/run says this scan did not run or failed) never block.
func evaluateLeadGate(stats leadDispositionStats, enabled bool) (string, bool) {
	if !enabled || stats.Stale || stats.UnseenError <= 0 {
		return "", false
	}
	msg := fmt.Sprintf(
		"还有 %d 条未处置的 ERROR 级静态扫描线索（leads.txt）。"+
			"线索只是候选，但必须逐条回源码核实并处置：确认成立用 report_finding 并填 source_lead（格式 rule_id@path:line，系统自动记为 confirmed）；"+
			"确认不成立用 record_fact 填 lead_ref（同格式，且 confidence=observed，系统才会自动记为 refuted）。",
		stats.UnseenError)
	if stats.UnseenWarning > 0 {
		msg += fmt.Sprintf("另有 %d 条未处置 WARNING 线索，建议一并核查（不阻塞盖章）。", stats.UnseenWarning)
	}
	return msg, true
}

// leadGateDecision adds the fail-closed read-error branch to the pure gate:
// when the leads/ledger could not be read we refuse the seal with a retry hint
// instead of silently treating the task as having no leads.
func leadGateDecision(stats leadDispositionStats, readErr error, enabled bool) (string, bool) {
	if !enabled {
		return "", false
	}
	if readErr != nil {
		return fmt.Sprintf(
			"读取静态扫描线索/处置台账失败，本次不能盖章（线索闸门 fail-closed，避免静默放行）：%v。请稍后重试；持续失败请报告。",
			readErr), true
	}
	return evaluateLeadGate(stats, true)
}

func leadWarningNote(stats leadDispositionStats) string {
	if stats.UnseenWarning <= 0 {
		return ""
	}
	return fmt.Sprintf("（注意：仍有 %d 条未处置 WARNING 级静态扫描线索，建议核查后 report_finding/record_fact 处置。）", stats.UnseenWarning)
}

// leadGateNote is the non-blocking note appended to a successful prove_goal /
// goal_met result. Stale leads get an explicit "expired, rescan" explanation;
// otherwise only unseen WARNINGs are surfaced.
func leadGateNote(stats leadDispositionStats) string {
	if stats.Stale {
		reason := strings.TrimSpace(stats.StaleReason)
		if reason == "" {
			reason = "本次未扫描/未成功"
		}
		return fmt.Sprintf("（注意：INDEX/扫描状态显示静态扫描%s，leads.txt 是上一次扫描的旧结果、已过期；过期 ERROR 线索不再阻塞盖章，可重新扫描后再核查。）", reason)
	}
	return leadWarningNote(stats)
}

// leadsIndexBlock 从 INDEX.md 里截出「静态扫描线索」块；只认 semgrep 写入的起止
// 标记或标题行（「## 静态扫描线索」）。不再接受“文档任意位置出现该短语”的兜底：
// 正文/提示词里提到静态扫描线索并不代表索引真的登记了线索块。
func leadsIndexBlock(doc string) (string, bool) {
	const start = "<!-- semgrep-leads:start -->"
	const end = "<!-- semgrep-leads:end -->"
	if i := strings.Index(doc, start); i >= 0 {
		rest := doc[i+len(start):]
		if j := strings.Index(rest, end); j >= 0 {
			return rest[:j], true
		}
		return rest, true
	}
	const heading = "## 静态扫描线索"
	if i := strings.Index(doc, heading); i >= 0 {
		block := doc[i:]
		if j := strings.Index(block[len(heading):], "\n## "); j >= 0 {
			block = block[:len(heading)+j]
		}
		return block, true
	}
	return "", false
}

// renderLeadsSummary renders the planner context line for static-scan leads.
// dispositions is lead_key → status; nil is treated as no dispositions recorded.
func renderLeadsSummaryWith(taskDir string, dispositions map[string]string) string {
	s, entries := readLeadsDetails(taskDir)
	if s.Exists {
		stats := computeLeadStats(entries, dispositions)
		stats.Stale = s.IndexStale
		stats.StaleReason = s.IndexStaleReason
		line := fmt.Sprintf("\n\n【静态扫描线索】静态扫描线索：共 %d 条（ERROR %d / WARNING %d / INFO %d）；已处置 %d 条，未处置 ERROR %d / WARNING %d。",
			s.Total, s.Error, s.Warning, s.Info, stats.Disposed, stats.UnseenError, stats.UnseenWarning)
		if s.IndexErrors > 0 {
			line += fmt.Sprintf("INDEX 显示扫描器自身报错 %d 次（解析失败等）：线索可能不全，按不全结果处理。", s.IndexErrors)
		}
		if s.IndexStale {
			reason := s.IndexStaleReason
			if reason == "" {
				reason = "本次未扫描/未成功"
			}
			line += fmt.Sprintf("INDEX 显示静态扫描%s：leads.txt 是上一次扫描的旧结果、已过期，未处置 ERROR 线索不再阻塞 prove_goal（可重新扫描后再核查）。", reason)
		} else if s.IndexWarn {
			line += "INDEX 的「静态扫描线索」块含 ⚠️ 截断/失败/过期说明：按“线索不全或可能过期”处理，不要当成全量或本次扫描结果。"
		}
		if !s.IndexHasBlock {
			line += "（INDEX.md 尚未登记线索块：可能扫描仍在进行或索引未生成，使用前先确认文件存在。）"
		}
		line += "用 Grep(pattern=..., path=\"sourceref/index/leads.txt\", output_mode=\"content\", head_limit=50) 按需筛选（不够用 offset 翻页）；线索只是候选，必须回源码确认可控性/可达性，处置时用 report_finding(source_lead=...) 或 record_fact(lead_ref=..., confidence=observed)。"
		return line
	}
	if s.IndexHasBlock {
		line := "\n\n【静态扫描线索】sourceref/INDEX.md 提到静态扫描线索，但 sourceref/index/leads.txt 不存在（可能本次扫描未成功、被清理或尚未写出）；不要把线索当成已就绪或全量结果。"
		if s.IndexErrors > 0 {
			line += fmt.Sprintf(" INDEX 显示扫描器自身报错 %d 次，线索可能不全。", s.IndexErrors)
		}
		if s.IndexStale {
			line += fmt.Sprintf(" INDEX 显示本次静态扫描%s，旧线索已过期，可重新扫描后再核查。", s.IndexStaleReason)
		}
		return line
	}
	return ""
}

// renderLeadsSummary renders without disposition data (all leads appear unseen).
func renderLeadsSummary(taskDir string) string {
	return renderLeadsSummaryWith(taskDir, nil)
}

// resolveTaskID returns the PG task id this ToolSet's ledger belongs to.
func (t *ToolSet) resolveTaskID() (int64, error) {
	if t == nil || t.ts == nil {
		return 0, errors.New("任务上下文不可用")
	}
	if t.taskID > 0 {
		return t.taskID, nil
	}
	id, err := t.ts.LeadTaskID()
	if err != nil {
		return 0, fmt.Errorf("无法确定任务 id：%w", err)
	}
	if id <= 0 {
		return 0, errors.New("无法确定任务 id")
	}
	return id, nil
}

// leadDispositionStatusMapForTask reads the task's disposition ledger as
// lead_key → status. Unlike the best-effort wrapper below, it returns the read
// error so the gate can fail closed.
func (t *ToolSet) leadDispositionStatusMapForTask(taskID int64) (map[string]string, error) {
	if t == nil || t.ts == nil {
		return nil, errors.New("任务上下文不可用")
	}
	var (
		items []db.LeadDisposition
		err   error
	)
	if t.leadDispositionReader != nil {
		items, err = t.leadDispositionReader(taskID)
	} else {
		items, err = t.ts.ListLeadDispositions(taskID)
	}
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		if key := db.NormalizeLeadKey(item.LeadKey); key != "" {
			out[key] = item.Status
		}
	}
	return out, nil
}

// leadDispositionStatusMap reads the task's disposition ledger as lead_key →
// status. ok=false means no task/store/DB available (callers must not block).
func (t *ToolSet) leadDispositionStatusMap() (map[string]string, bool) {
	if t == nil || t.ts == nil {
		return nil, false
	}
	taskID, err := t.resolveTaskID()
	if err != nil {
		log.Printf("[leads] %v", err)
		return nil, false
	}
	out, err := t.leadDispositionStatusMapForTask(taskID)
	if err != nil {
		log.Printf("[leads] 读取线索处置台账失败（task=%d）：%v", taskID, err)
		return nil, false
	}
	return out, true
}

// semgrepRunStaleReason maps task_semgrep_runs.status to a stale reason for the
// lead gate. An ok/running run (or unknown/empty) is not treated as stale here:
// while a rescan is in flight the old leads are still the best available list,
// and only a terminal non-ok result means this run did not produce them.
func semgrepRunStaleReason(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case db.ScanStatusFailed:
		return "本次扫描未成功"
	case db.ScanStatusUnavailable:
		return "扫描器不可用（本次未扫描）"
	case db.ScanStatusSkipped:
		return "本次未扫描/跳过"
	default:
		return ""
	}
}

// leadsFreshness combines the INDEX.md block with task_semgrep_runs (when the
// store can reach it). A non-ok terminal run makes an old leads.txt stale even
// when INDEX.md was never patched; a read error is returned to the caller.
func (t *ToolSet) leadsFreshness(ls leadsSummary) (bool, string, error) {
	if ls.IndexStale {
		return true, ls.IndexStaleReason, nil
	}
	if t == nil || t.ts == nil {
		return false, "", nil
	}
	taskID, err := t.resolveTaskID()
	if err != nil {
		return false, "", err
	}
	run, err := t.ts.SemgrepRun(taskID)
	if err != nil {
		return false, "", err
	}
	if run == nil {
		return false, "", nil
	}
	if reason := semgrepRunStaleReason(run.Status); reason != "" {
		return true, reason, nil
	}
	return false, "", nil
}

// leadStats returns this task's lead disposition stats. err != nil means the
// leads file or the disposition ledger could not be read; the gate must fail
// closed (refuse the seal) instead of treating the task as having no leads.
func (t *ToolSet) leadStats() (leadDispositionStats, leadsSummary, error) {
	if t == nil || t.ts == nil || strings.TrimSpace(t.historyTaskDir) == "" {
		return leadDispositionStats{}, leadsSummary{}, nil
	}
	ls, entries := readLeadsDetails(t.historyTaskDir)
	if ls.ReadErr != nil {
		return leadDispositionStats{}, ls, fmt.Errorf("读取 leads.txt 失败：%w", ls.ReadErr)
	}
	if ls.IndexReadErr != nil {
		return leadDispositionStats{}, ls, fmt.Errorf("读取 sourceref/INDEX.md 失败：%w", ls.IndexReadErr)
	}
	if !ls.Exists || len(entries) == 0 {
		return leadDispositionStats{}, ls, nil
	}
	taskID, err := t.resolveTaskID()
	if err != nil {
		return leadDispositionStats{}, ls, err
	}
	dispositions, err := t.leadDispositionStatusMapForTask(taskID)
	if err != nil {
		return leadDispositionStats{}, ls, fmt.Errorf("读取线索处置台账失败：%w", err)
	}
	stale, staleReason, err := t.leadsFreshness(ls)
	if err != nil {
		return leadDispositionStats{}, ls, fmt.Errorf("读取静态扫描状态失败：%w", err)
	}
	stats := computeLeadStats(entries, dispositions)
	stats.Stale = stale
	stats.StaleReason = staleReason
	return stats, ls, nil
}

// leadGateViolation checks the prove_goal/goal_met mechanical lead gate.
// Read failures fail closed (block=true with a retry message).
func (t *ToolSet) leadGateViolation() (string, bool) {
	stats, _, err := t.leadStats()
	return leadGateDecision(stats, err, leadGateEnabled())
}

func (t *ToolSet) leadWarningNote() string {
	stats, _, err := t.leadStats()
	if err != nil {
		return ""
	}
	return leadGateNote(stats)
}

// leadsSummaryLine renders the planner/interrogator lead summary with the task's
// disposition ledger (unseen ERROR/WARNING counts). Without a DB it degrades to
// the file-only summary (all leads shown as unseen).
func (t *ToolSet) leadsSummaryLine(taskDir string) string {
	dispositions, ok := t.leadDispositionStatusMap()
	if !ok {
		dispositions = nil
	}
	return renderLeadsSummaryWith(taskDir, dispositions)
}

// recordLeadDisposition best-effort records a disposition; failures are logged
// and never fail the main tool flow.
func (t *ToolSet) recordLeadDisposition(leadRef, status, detail string, findingID int64) {
	if t == nil || t.ts == nil {
		return
	}
	key := canonicalLeadKey(leadRef)
	if key == "" {
		return
	}
	taskID := t.taskID
	if taskID <= 0 {
		if id, err := t.ts.TaskID(); err == nil {
			taskID = id
		}
	}
	if taskID <= 0 {
		log.Printf("[leads] 无法确定任务 id，跳过线索处置记录：%s", key)
		return
	}
	if err := t.ts.UpsertLeadDisposition(taskID, db.LeadDisposition{
		LeadKey: key, Status: status, Detail: detail, FindingID: findingID,
	}); err != nil {
		log.Printf("[leads] 记录线索处置失败（task=%d lead=%s status=%s）：%v", taskID, key, status, err)
	}
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	// 误报/忽略/重复的 finding 不计入确认数，也不进最近确认窗口。
	findingStatuses, statusErr := t.ts.FindingStatusByNodeIDs(nil)
	if statusErr != nil {
		log.Printf("[findings] 读取漏洞处置状态失败（task=%d）：%v", t.taskID, statusErr)
		findingStatuses = map[int64]string{}
	}
	activeVulnNodes := make([]*db.Node, 0, len(vulnNodes))
	for _, n := range vulnNodes {
		if db.FindingStatusInactive(findingStatuses[n.ID]) {
			continue
		}
		activeVulnNodes = append(activeVulnNodes, n)
	}
	out["findings_total"] = len(activeVulnNodes) // 确认漏洞总数（目标判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = len(factNodes)                // 探索事实/结论数（含否定结论）
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range activeVulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if status := findingStatuses[n.ID]; status != "" {
			m["status"] = status
		}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// 静态扫描线索统计（只读文件 + 处置台账）：coverage 块与顶层 leads 共用一份。
	leadsSum, leadEntries := readLeadsDetails(t.historyTaskDir)
	leadStats := leadDispositionStats{}
	leadDispositionKnown := false
	if leadsSum.Exists && len(leadEntries) > 0 {
		if disps, ok := t.leadDispositionStatusMap(); ok {
			leadStats = computeLeadStats(leadEntries, disps)
			leadDispositionKnown = true
		} else {
			leadStats = computeLeadStats(leadEntries, nil)
		}
	}
	leadStale, leadStaleReason := leadsSum.IndexStale, leadsSum.IndexStaleReason
	if stale, reason, err := t.leadsFreshness(leadsSum); err == nil {
		leadStale, leadStaleReason = stale, reason
	} else {
		log.Printf("[leads] 读取静态扫描状态失败：%v", err)
	}
	leadStats.Stale = leadStale
	leadStats.StaleReason = leadStaleReason
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
					// 接口对账：分母来自源码索引（与 Agent 自己写了什么无关），所以它是
					// 「有没有漏掉整片接口」唯一可信的信号。routes_expected=0 表示还没建索引，
					// 此时 route_pct 为 null，不能当作 0% 或 100%。
					m["routes_expected"] = cov.RoutesExpected
					m["routes_registered"] = cov.RoutesRegistered
					m["route_pct"] = cov.RoutePct
					if cov.RoutesExpected > 0 {
						note := "接口对账：routes_expected 是源码索引里去重后的候选接口数（按 (方法,路径) 去重，已排除 MOUNT 挂载点与路径不可解析的占位行；独立于你登记了什么），routes_registered 是范围内已登记的 endpoint 数。两者差距大 = 还有整片接口没被登记/没审；目标要求接口覆盖度时，route_pct 未达标就不要 prove_goal。索引在任务目录的 sourceref/index/routes.txt，可直接 Read/Grep 复核。"
						if !cov.RoutesComplete {
							note += "⚠️ 该任务的源码索引在扫描时被截断（见 sourceref/INDEX.md 的截断说明），routes_expected 只是【下界】：达到 100% 只代表已识别的接口都登记了，不代表接口已齐。不要用它证明「接口全覆盖」；未进索引的目录/模块需要直接 Grep 源码补审。"
						}
						m["routes_complete"] = cov.RoutesComplete
						m["routes_note"] = note
					}
					// 静态扫描线索统计：仅作可见性提醒，不进入覆盖度分母；未处置 ERROR 会阻塞 prove_goal。
					// 线索是候选，未回源码核实/未记录结论的线索不算已覆盖。
					if leadsSum.Exists {
						m["leads_total"] = leadsSum.Total
						m["leads_error"] = leadsSum.Error
						m["leads_warning"] = leadsSum.Warning
						m["leads_info"] = leadsSum.Info
						m["leads_disposed"] = leadStats.Disposed
						m["leads_unseen_error"] = leadStats.UnseenError
						m["leads_unseen_warning"] = leadStats.UnseenWarning
						m["leads_unseen_info"] = leadStats.UnseenInfo
						m["leads_index_errors"] = leadsSum.IndexErrors
						note := fmt.Sprintf("静态扫描线索：共 %d 条（ERROR %d / WARNING %d / INFO %d）；已处置 %d 条，未处置 ERROR %d / WARNING %d。线索只是候选，未回源码核实或未记录结论的线索不算已覆盖；核实时用 Grep(..., output_mode=\"content\", head_limit=50) 按规则/目录筛选；未处置 ERROR 会阻塞 prove_goal（确认成立用 report_finding 填 source_lead，否定用 record_fact 填 lead_ref）。",
							leadsSum.Total, leadsSum.Error, leadsSum.Warning, leadsSum.Info, leadStats.Disposed, leadStats.UnseenError, leadStats.UnseenWarning)
						if leadsSum.IndexErrors > 0 {
							note += fmt.Sprintf(" ⚠️ INDEX 显示扫描器自身报错 %d 次（解析失败等）：线索可能不全，不要当成全量。", leadsSum.IndexErrors)
						}
						if leadStale {
							reason := leadStaleReason
							if reason == "" {
								reason = "本次未扫描/未成功"
							}
							note += fmt.Sprintf(" INDEX/扫描状态显示静态扫描%s：leads.txt 是上一次扫描的旧结果、已过期，过期 ERROR 线索不再阻塞 prove_goal（可重新扫描后再核查）。", reason)
						} else if leadsSum.IndexWarn {
							note += " ⚠️ INDEX 的线索块含截断/失败/过期说明：线索不全或可能过期，不要当成全量或本次结果。"
						}
						m["leads_note"] = note
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	// leads 统计放在顶层，覆盖度功能关闭或资产库不可用时 planner/worker 仍能看到。
	if leadsSum.Exists || leadsSum.IndexHasBlock {
		lm := map[string]any{
			"exists": leadsSum.Exists, "total": leadsSum.Total, "error": leadsSum.Error,
			"warning": leadsSum.Warning, "info": leadsSum.Info, "index_has_block": leadsSum.IndexHasBlock,
			"errors": leadsSum.IndexErrors, "index_errors": leadsSum.IndexErrors,
			"disposed": leadStats.Disposed, "unseen_error": leadStats.UnseenError,
			"unseen_warning": leadStats.UnseenWarning, "unseen_info": leadStats.UnseenInfo,
			"disposition_known": leadDispositionKnown,
			"stale":             leadStale,
		}
		if leadStaleReason != "" {
			lm["stale_reason"] = leadStaleReason
		}
		switch {
		case !leadsSum.Exists:
			note := "INDEX.md 提到静态扫描线索，但 sourceref/index/leads.txt 不存在（可能本次扫描未成功、被清理或尚未写出）。"
			if leadsSum.IndexErrors > 0 {
				note += fmt.Sprintf(" INDEX 显示扫描器自身报错 %d 次，线索可能不全。", leadsSum.IndexErrors)
			}
			lm["note"] = note
		case leadStale:
			lm["stale_or_truncated"] = true
			reason := leadStaleReason
			if reason == "" {
				reason = "本次未扫描/未成功"
			}
			note := fmt.Sprintf("INDEX/扫描状态显示静态扫描%s：leads.txt 是上一次扫描的旧结果、已过期，过期 ERROR 线索不再阻塞 prove_goal（可重新扫描后再核查）。", reason)
			if leadsSum.IndexErrors > 0 {
				note += fmt.Sprintf(" INDEX 显示扫描器自身报错 %d 次（解析失败等）：线索可能不全。", leadsSum.IndexErrors)
			}
			lm["note"] = note
		case leadsSum.IndexWarn:
			lm["stale_or_truncated"] = true
			note := "INDEX 的「静态扫描线索」块含 ⚠️ 截断/失败/过期说明：按“线索不全或可能过期”处理，不要当成全量或本次扫描结果。"
			if leadsSum.IndexErrors > 0 {
				note += fmt.Sprintf(" INDEX 显示扫描器自身报错 %d 次（解析失败等）：线索可能不全。", leadsSum.IndexErrors)
			}
			lm["note"] = note
		default:
			lm["note"] = "静态扫描线索只是候选；用 Grep(pattern=..., path=\"sourceref/index/leads.txt\", output_mode=\"content\", head_limit=50) 筛选（不够用 offset 翻页）并回源码确认可控性；未处置 ERROR 会阻塞 prove_goal。"
		}
		out["leads"] = lm
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if name, ok := p["name"].(string); ok && strings.TrimSpace(name) != "" {
		m["name"] = name
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	// 来源线索随 finding 展示，供 worker 在验证 lead 前用 list_findings 查重。
	if v, ok := p["source_rule_id"]; ok && v != nil && v != "" {
		m["source_rule_id"] = v
	}
	if v, ok := p["source_lead"]; ok && v != nil && v != "" {
		m["source_lead"] = v
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "列本任务及直接关联任务的【漏洞】(紧凑：id+task_id+intent_id+vulnclass+name+severity+摘要+状态+source_rule_id/source_lead 若有)。每条带 status（pending/in_progress/confirmed/fixed/false_positive/ignored/duplicate 等；false_positive/ignored/duplicate 不计入确认数，可重新上报）。关联任务条目带 source_task_id/inherited=true 且只读。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。\n"+
		"漏洞很多时用 limit/before 翻页：返回仍是一个数组，把这一页里最小的 id 作为下一次的 before 传进来即可继续往前翻（before 是探索节点 id，不是 finding_id）。\n"+
		"可选过滤：q 在 vulnclass/name/summary/evidence/source_lead/source_rule_id 中模糊匹配；source_lead 精确匹配来源线索引用（rule_id@path:line，路径会规范化）；source_rule_id 精确匹配规则 id。",
		obj(map[string]any{
			"limit":          intp("返回条数上限，默认 500，最大 2000（可选）"),
			"before":         intp("只返回 id 小于该值的漏洞（探索节点 id 游标，可选；翻页时传上一页最小的 id）"),
			"q":              str("可选：按关键词模糊匹配 vulnclass/name/summary/evidence/source_lead/source_rule_id"),
			"source_lead":    str("可选：精确匹配来源线索引用（格式 rule_id@path:line；路径会规范化）"),
			"source_rule_id": str("可选：精确匹配来源规则 id"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit        int    `json:"limit"`
				Before       int64  `json:"before"`
				Q            string `json:"q"`
				SourceLead   string `json:"source_lead"`
				SourceRuleID string `json:"source_rule_id"`
			}
			if res, ok := decodeToolArgs("list_findings", in, &a); !ok {
				return res, nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 500
			}
			if limit > 2000 {
				limit = 2000
			}
			filter := db.NodeQueryFilter{
				Q:       strings.TrimSpace(a.Q),
				QFields: []string{"vulnclass", "name", "summary", "evidence", "source_lead", "source_rule_id"},
				Exact:   map[string]string{},
			}
			if lead := strings.TrimSpace(a.SourceLead); lead != "" {
				filter.Exact["source_lead"] = canonicalLeadKey(lead)
				if filter.Exact["source_lead"] == "" {
					filter.Exact["source_lead"] = lead
				}
			}
			if rule := strings.TrimSpace(a.SourceRuleID); rule != "" {
				filter.Exact["source_rule_id"] = rule
			}
			// 复用已有的分页实现（带 hasMore/total），只是保持返回仍是一个数组：
			// 改形状会动提示词契约与既有断言，收益不值这个风险。
			f, _, _, _ := t.ts.ListByKindPageWithSourcesFiltered(db.KindFinding, a.Before, limit, filter)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			ids := make([]int64, 0, len(f))
			for _, n := range f {
				ids = append(ids, n.ID)
			}
			statuses, statusErr := t.ts.FindingStatusByNodeIDs(ids)
			if statusErr != nil {
				log.Printf("[findings] 读取漏洞处置状态失败：%v", statusErr)
				statuses = map[int64]string{}
			}
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if status := statuses[n.ID]; status != "" {
					m["status"] = status
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按关键词过滤，同时匹配 summary/detail/evidence)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按关键词过滤（不区分大小写），同时匹配 summary/detail/evidence；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			if res, ok := decodeToolArgs("list_facts", in, &a); !ok {
				return res, nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			if res, ok := decodeToolArgs("node_detail", in, &a); !ok {
				return res, nil
			}
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary   string            `json:"summary"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	LeadRef   string            `json:"lead_ref"`
	LeadRefs  []string          `json:"lead_refs"`
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在已确认知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在别的意图/目标/提示上）。顶层全新方向留空 parent_ids，兜底连 origin fact。
// 这样"每个意图都连到 fact 节点、且是发现驱动而非凭空规划"从创建路径上被强制。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if ref := strings.TrimSpace(it.LeadRef); ref != "" {
		if canonical, _, ok := normalizeLeadRef(ref); ok {
			payload["lead_ref"] = canonical
		} else if canonical := db.NormalizeLeadKey(ref); canonical != "" {
			payload["lead_ref"] = canonical
		}
	}
	if refs := normalizeLeadRefs(it.LeadRefs); len(refs) > 0 {
		payload["lead_refs"] = refs
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"+
		"★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同下方顶层字段（summary/asset_ids/parent_ids/priority/lead_ref/lead_refs）。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，不依赖资产 id。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（**尽量传**，0/1/多个；是 list_assets 返回的资产 id，不是探索节点 id）：这条探索方向针对哪些资产（站点/接口/参数/主机等）。只要方向围绕某些具体资产就务必传上——它是「这条探索打哪些目标」的结构化标记，用于覆盖去重、把意图连入资产链路。仅当纯全局侦察、确实没有具体目标资产时才留空。"},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。"},
			"priority":   intp("优先级 0-10，默认5"),
			"lead_ref":   str("可选：本方向针对的静态扫描线索引用，格式 rule_id@path:line（如 audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:88）；保存到意图 payload 便于溯源。"),
			"lead_refs":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：多条线索引用（rule_id@path:line 数组），保存到意图 payload。"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			if res, ok := decodeToolArgs("add_intent", in, &a); !ok {
				return res, nil
			}
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。\n"+
		"⚠️ 静态扫描线索闸门：若任务 leads.txt 里还有未处置的 ERROR 级线索，本工具会拒绝盖章（WARNING 只提示不阻塞；INDEX 显示本次未扫描/扫描失败时旧线索过期、不再阻塞）。"+
		"处置方式：确认成立用 report_finding 填 source_lead（rule_id@path:line）；确认不成立用 record_fact 填 lead_ref（需 confidence=observed 才会记为 refuted）。环境变量 ARTEX_LEAD_GATE=off 可关闭该闸门。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
			"lead_ref":    str("可选：本证据对应的静态扫描线索引用，格式 rule_id@path:line；保存到目标 payload 便于溯源。"),
			"lead_refs":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：多条线索引用（rule_id@path:line 数组），保存到目标 payload。"},
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
				LeadRef    string          `json:"lead_ref"`
				LeadRefs   []string        `json:"lead_refs"`
			}
			if res, ok := decodeToolArgs("prove_goal", in, &a); !ok {
				return res, nil
			}
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			// 量化验收的机械拦口：目标里写了「接口覆盖度 100%」这类数字时，服务端拿实测值
			// 对一遍。pct 只写在提示词里时拦不住——模型说"大体达成"就盖章了，而覆盖度本身
			// 又是它自己写出来的。能拦就拦，拦不了（指标不可测）就放行并把实测值说清楚。
			if violation, ok := t.coverageClaimViolation(goalNode); ok {
				return actool.Errorf(violation), nil
			}
			// 静态扫描线索闸门：未处置 ERROR 必须逐条回源码处置（report_finding 填
			// source_lead 或 record_fact 填 lead_ref 且 confidence=observed），否则不许
			// 盖章；WARNING 仅提示；读取线索/台账失败时 fail-closed 拒绝。
			leadWarn := ""
			stats, _, leadErr := t.leadStats()
			if msg, block := leadGateDecision(stats, leadErr, leadGateEnabled()); block {
				return actool.Errorf("拒绝标记 met：" + msg), nil
			}
			leadWarn = leadGateNote(stats)
			// 被拷打退回之后，必须拿出**退回之后才产生**的证据才能重新盖章。
			//
			// 为什么必须机械拦：退回只是把目标改回 open，模型完全可以什么都不补、拿同一个
			// 证据节点再 prove 一次，而这一轮的拷打预算已经用尽（默认 1 轮），服务端会
			// 「采纳规划者结论」放行——那样拷打就只是让它多按一次按钮。节点 id 单调递增，
			// 所以 ev <= GapFactID 精确等价于"用的是退回前就存在的旧证据"。
			//
			// 读状态失败时 fail-closed：零值（Runs=0/GapFactID=0）等价于"从没被拷打、也没
			// 有未消化的缺口"，一次瞬时 DB 故障就能把整道关卡拆掉，而失败方向是放行。
			st, stErr := t.ts.GoalInterrogation(goal)
			if stErr != nil {
				return actool.Errorf(fmt.Sprintf(
					"读取目标 #%d 的拷打状态失败，本次不能盖章（否则可能拿退回之前的旧证据绕过验收）：%v。请重试一次；持续失败请报告。",
					goal, stErr)), nil
			}
			if st.LastVerdict == "reject" && st.GapFactID > 0 && ev <= st.GapFactID {
				hint := ""
				if st.LastSummary != "" {
					hint = "上次的结论是：" + st.LastSummary + "。"
				}
				return actool.Errorf(fmt.Sprintf(
					"目标 #%d 上一轮被拷打判为【未通过】，你现在用的证据 #%d 是退回之前就存在的旧证据，不能用来重新盖章。"+
						"%s缺口清单在事实 #%d 里（node_detail 读全文）。先去把那些缺口补上——派意图执行、把结果记成**新的**事实/漏洞节点——再拿新证据来 prove。",
					goal, ev, hint, st.GapFactID)), nil
			}
			leadFields := map[string]any{}
			if ref := strings.TrimSpace(a.LeadRef); ref != "" {
				canonical := canonicalLeadKey(ref)
				if canonical == "" {
					canonical = db.NormalizeLeadKey(ref)
				}
				if canonical != "" {
					leadFields["lead_ref"] = canonical
				}
			}
			if refs := normalizeLeadRefs(a.LeadRefs); len(refs) > 0 {
				leadFields["lead_refs"] = refs
			}
			if len(leadFields) > 0 {
				if err := t.ts.MergeNodePayload(goal, leadFields); err != nil {
					log.Printf("[prove_goal] 保存 lead_ref 失败（goal=%d）：%v", goal, err)
				}
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			wasMet := goalNode.State == "met"
			_ = t.ts.SetNodeState(goal, "met")
			// 目标首次被盖章 → 交给后台拷打者复核（服务端按「拷打次数」预算决定是否真起
			// 会话）。必须在下面判「全部目标已 met」之前触发：拷打可能把目标退回，而任务
			// 暂判完成本来就允许被打回（服务端会复活任务），两条路互不阻塞。
			//
			// 已 met 的目标再 prove 一次通常是模型的重复调用，不再触发拷打（否则一次盖章能
			// 把次数预算瞬间烧完）。但上一轮**没跑出结论**（无可用 LLM / 会话失败 / 队列满 /
			// 读状态失败…）的目标会停在 met + 未经复核：它不会再被证明一次，若不在这里放行
			// 重试就永远没有第二次验收。传 retry=true，由服务端按预算决定是否真的再问一轮
			// （预算用尽/已通过时静默跳过，不产生空转作业）。
			trigger, retry := !wasMet, false
			if wasMet && st.Unverified && !st.Pending && st.LastVerdict != "pass" {
				trigger, retry = true, true
			}
			if trigger {
				if t.interroGoal != nil {
					t.interroGoal(goal, retry)
				} else {
					// 关卡接线在装配层（server 只给 planner 装了回调）。如果 prove_goal 被
					// 绑给别的 agent，盖章就不会触发拷打，而且从图上完全看不出来——留一条
					// 日志，至少让"这个目标没被验收过"有据可查。
					log.Printf("[拷打] agent %s 调用 prove_goal 把目标 #%d 标为 met，但没有装配拷打回调："+
						"该目标的完成不会被复核", t.worker, goal)
				}
			}
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成%s", goal, leadWarn)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met%s", goal, leadWarn)), nil
		})
}

// reCoverageClaim matches a percentage claim in a goal's text, e.g. "接口覆盖度达 100%" or
// "coverage 99.5%". Decimals matter: without the fractional part "99.9%" parsed as 9 and
// the gate then passed almost any measurement.
var reCoverageClaim = regexp.MustCompile(`(\d{1,3}(?:\.\d+)?)\s*%`)

// reCoverageKeyword decides whether a goal talks about coverage at all. English wording
// must count too — "reach 100% API coverage" is exactly the case this gate exists for.
var reCoverageKeyword = regexp.MustCompile(`(?i)覆盖|coverage|covered`)

// coverageClaimViolation reports (message, true) when a goal states a coverage
// percentage that the measured numbers do not support.
//
// Why mechanical: the planner prompt already forbids marking a quantitative goal met
// without checking coverage, but that clause is only as good as the model's honesty —
// and coverage itself used to be produced by what the model wrote down. With the
// source-index denominator (routes_expected) there is now an independent number, so the
// platform can refuse the seal itself.
//
// Deliberately conservative — it only fires when ALL of these hold:
//   - the goal text mentions 覆盖 (a stray "%" elsewhere must not block completion);
//   - the text carries a numeric percentage;
//   - the relevant metric is measurable (routes_expected>0 for 接口/路由 goals, or an
//     asset denominator for the rest);
//   - the measurement is strictly below the claim.
//
// An incomplete source index (routes_expected is only a LOWER bound because the scan was
// truncated) still gates the same way: the bound is necessary, so falling below it is a
// definite gap. Reaching it is NOT treated as proof — the refusal message and the coverage
// note say so instead, because blocking on "you only hit a lower bound" would stall tasks
// whose repo is too large to index in one pass.
//
// When the metric is unmeasurable it stays silent: turning "no data" into a hard block
// would strand tasks whose source index could not be built.
func (t *ToolSet) coverageClaimViolation(goal *db.Node) (string, bool) {
	if goal == nil || t.as == nil || t.taskID <= 0 {
		return "", false
	}
	var payload struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(goal.Payload, &payload)
	text := payload.Text
	if !reCoverageKeyword.MatchString(text) {
		return "", false
	}
	m := reCoverageClaim.FindStringSubmatch(text)
	if m == nil {
		return "", false
	}
	wantF, err := strconv.ParseFloat(m[1], 64)
	if err != nil || wantF <= 0 || wantF > 100 {
		return "", false
	}
	cov, err := t.as.TaskCoverageWithSources(t.taskID)
	if err != nil || cov == nil {
		return "", false
	}
	// 接口与资产两个口径都可能被写进同一句目标（"接口覆盖 100%，资产覆盖 100%"），
	// 只验一个等于给另一个开后门：接口通过后继续往下验资产，不提前 return。
	mentionsRoutes := strings.Contains(text, "接口") || strings.Contains(text, "路由") ||
		strings.Contains(text, "endpoint") || strings.Contains(text, "API")
	mentionsAssets := strings.Contains(text, "资产") || strings.Contains(text, "主机") ||
		strings.Contains(text, "站点") || strings.Contains(text, "asset")
	if cov.RoutesExpected > 0 && (mentionsRoutes || !mentionsAssets) {
		got := float64(cov.RoutesRegistered) * 100 / float64(cov.RoutesExpected)
		if got+1e-9 < wantF {
			bound := ""
			if !cov.RoutesComplete {
				bound = "注意：该任务的源码索引被截断，routes_expected 只是【下界】（真实接口只会更多）；补齐到这个数也不等于接口已齐，还需要对未进索引的目录直接 Grep 源码。"
			}
			return fmt.Sprintf("拒绝标记 met：目标要求接口覆盖度 %s%%，而源码索引实测 routes_registered=%d / routes_expected=%d = %.1f%%。"+
				"未达标就 prove_goal 属于提前盖章。请先派意图补齐缺口（索引清单在 sourceref/index/routes.txt，可 Grep 出还没登记的路由），达标后再标记。%s",
				m[1], cov.RoutesRegistered, cov.RoutesExpected, got, bound), true
		}
	}
	if cov.Denominator > 0 && cov.Pct != nil {
		if got := *cov.Pct * 100; got+1e-9 < wantF {
			return fmt.Sprintf("拒绝标记 met：目标要求覆盖度 %s%%，而实测 tested=%d / denominator=%d = %.1f%%。"+
				"未达标就 prove_goal 属于提前盖章；请先补审范围内未测资产（list_untested_assets）后再标记。",
				m[1], cov.Tested, cov.Denominator, got), true
		}
	}
	return "", false
}

// --- 拷打者（interrogator）专用 ---

// recordInterrogationResult 是拷打会话唯一的写工具：它不写库、不改图，只把结论
// 交给宿主（server 侧读完再按规则应用：pass 放行 / reject 退回目标并唤醒规划者）。
//
// 为什么不做成"直接改目标状态"的工具：改状态要连带复活任务、写事实节点、发活动——
// 这些都是服务端的职责，模型只能给判定，不能自己决定"打回"怎么落地（否则它一条
// 调用就能把任务搅乱，且绕过次数预算）。
func (t *ToolSet) recordInterrogationResult() actool.CoreTool {
	return t.writeExpTool(interrogationResultToolName,
		"提交本轮拷打的唯一结论。拷打默认找茬：即使目标字面达成、指标对得上，只要还有可执行的更深审计方向就应 reject 并逐条给出 gaps；verdict=pass 只用于每条验收项都有可复核证据、完成度 100、且逐维找茬后确实没有更深方向（evidence 写明依据）；reject=打回（必须逐条给出可执行的 gaps，含更深审计方向）；insufficient 表示证据不可读/源码缺失，无法判定（不是放行手段）。",
		obj(map[string]any{
			"verdict":    map[string]any{"type": "string", "enum": []string{"pass", "reject", "insufficient"}, "description": "pass=确实没有更深方向才可放行（例外）；reject=默认档，打回继续挖；insufficient=无法判定"},
			"completion": intp("完成度百分比，0-100 的整数（按「审到底」算）。pass 必须为 100；存在更深缺口未审时不得给 100"),
			"summary":    str("一句话结论，例如「接口清单齐了，但权限链未回到源码实证，判定停在 service 层，还有可深挖的一层」"),
			"gaps":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "缺口清单（reject 必填）：每条写清对象（模块/接口/调用链/文件:行号）+ 还要确认什么 + 为什么现在这步还不够（浅在哪）。含 Q4 找到的更深审计方向。不接受「建议进一步深入」这类空话"},
			"evidence":   str("必填——你的查证过程：抽检了哪些文件:行号、看到什么、结论为什么成立；若判 pass，还要写明按 Q4 找过哪些更深方向、为何都封死。只复述摘要不算查证；evidence 为空或整场未调查证工具就判 pass 会被平台降级为无法判定"),
		}, "verdict", "completion", "summary", "evidence"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Verdict    string   `json:"verdict"`
				Completion int      `json:"completion"`
				Summary    string   `json:"summary"`
				Gaps       []string `json:"gaps"`
				Evidence   string   `json:"evidence"`
			}
			if res, ok := decodeToolArgs("record_interrogation_result", in, &a); !ok {
				return res, nil
			}
			// 一次拷打只认第一份结论：后写的覆盖前写会让已经落地的结论与模型最后一句
			// 对不上（审计口径只该有一份）。
			res := InterrogationResult{
				Verdict: a.Verdict, Completion: a.Completion, Summary: a.Summary,
				Gaps: a.Gaps, Evidence: a.Evidence,
			}
			t.interroMu.Lock()
			dup := t.interro != nil
			if !dup {
				t.interro = &res
			}
			t.interroMu.Unlock()
			if dup {
				return actool.Errorf("本轮结论已经提交过，不能覆盖；请直接结束本轮，不要重复调用 record_interrogation_result"), nil
			}
			return actool.Text(fmt.Sprintf("interrogation recorded: %s (%d%%)", a.Verdict, a.Completion)), nil
		})
}

// InterrogationResultTool 暴露结论工具本体（服务端种子化要用它的 name/description/schema
// 建 tools 行）。让它有行而不是"无行即放行"，是为了把这条能力只绑给拷打 Agent。
func (t *ToolSet) InterrogationResultTool() actool.CoreTool { return t.recordInterrogationResult() }

// InterrogatorTools 是拷打者的工具面：够它核对证据（态势 + 节点 + worker 轨迹 + 源码
// 抽检），但**没有任何写图能力**——没有 add_intent / prove_goal / record_fact /
// report_finding，也没有恢复已折叠节点的写侧工具。它连"顺手把结论记成事实"的路径都
// 没有，因为那会让退回的目标带上未经规划的结论。
func (t *ToolSet) InterrogatorTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(),    // 冷区摘要 → 成员 → 详情，否则被折叠的证据它读不到
		t.getWorkerOutput(), // worker 的结论原文（摘要 ≠ 结论）
		t.getWorkerTrace(),  // 它实际读了哪些文件、做了哪些调用
		t.searchAllWorkerTraces(),
		t.listGoals(),     // 该目标之外还有哪些目标，判断"整体完成"是否也有水分
		t.listAssets(),    // 覆盖类目标要自己数接口，不能只信 agent 报的数
		t.listCompanies(), // 资产归属口径
		t.recordInterrogationResult(),
	}
	return t.DropCoverageTools(append(tools, t.listUntestedAssets()))
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。",
		obj(map[string]any{"reason": str("达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类结束本轮的理由）")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			if res, ok := decodeToolArgs("goal_met", in, &a); !ok {
				return res, nil
			}
			// 同一个量化闸门必须也装在 goal_met 上。
			//
			// goal_met 是"从全局宣布整个任务完成"，而 prove_goal 才是逐目标标记；闸门只装
			// 在 prove_goal 上，模型只要改调 goal_met 就绕过去了 —— 那等于这道门不存在。
			// 这里遍历本任务所有未达成目标，任何一条的量化声明没达标就拒绝收官。
			//
			// t.ts 必须判空：ToolsSurviveNilStores 那组用例会拿 nil store 调每个领域工具，
			// 这里直接解引用就会 panic（它抓到的正是这次改动）。
			leadWarn := ""
			if t.ts != nil {
				if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil {
					for _, g := range goals {
						if g == nil || g.State == "met" {
							continue
						}
						if violation, ok := t.coverageClaimViolation(g); ok {
							return actool.Errorf("拒绝收官：还有未达成目标存在量化覆盖声明未通过校验。" + violation), nil
						}
					}
				}
			}
			// 与 prove_goal 共用同一道静态扫描线索闸门，防止改调 goal_met 绕过。
			stats, _, leadErr := t.leadStats()
			if msg, block := leadGateDecision(stats, leadErr, leadGateEnabled()); block {
				return actool.Errorf("拒绝收官：" + msg), nil
			}
			leadWarn = leadGateNote(stats)
			t.GoalMet = true
			t.GoalMetDirect = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met" + leadWarn), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "记录确认的代码级漏洞。evidence 必须是【可复核的源码位置 + 代码片段】（形如 src/main/java/com/x/UserController.java:88 后接该行代码）；本平台不发起任何请求、不执行任何命令，因此不接受命令输出、日志、请求响应等运行时证据。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。确认漏洞位于 HTTP 接口时，可在 retest_packets 附【每个涉及接口一份】依据源码推演的复测报文（非证据，供漏洞详情页展示复测用例）。如果漏洞由静态扫描线索（leads.txt）验证而来，请填 source_rule_id / source_lead（如 audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:88）标注来源，便于去重与复核溯源。", obj(map[string]any{
		"vulnclass": str("漏洞类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"issue_types": map[string]any{"type": "array", "description": "可选：按缺陷根因填受控问题类型，用于后续语义检索（如越权、未授权访问）。只填有源码依据的类型，可多选；判不清可省略，系统仅按标题/类别/摘要补充推断。access_control.idor=对象级越权/IDOR/BOLA；access_control.privilege_escalation=垂直越权/权限提升；access_control.general=其他访问控制缺陷；authentication.missing=未鉴权/无需登录即可访问；authentication.bypass=认证或鉴权绕过。", "items": map[string]any{"type": "string", "enum": []string{db.IssueAccessIDOR, db.IssueAccessPrivEsc, db.IssueAccessGeneral, db.IssueAuthMissing, db.IssueAuthBypass}}},
		"intent_id":   idp("当前任务的意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id。**只填你确实读过其源码/配置、确认受同一缺陷影响的资产**，不要把同域/同指纹的资产一并塞进来——每条资产都要能在源码里指出它为什么受影响。同一段代码在多个接口可达时，这些接口都算受影响，各自会需要一份复测报文（见 retest_packets）。"},
		"evidence":         strMax("证据/PoC 文本：源码位置（文件:行号）+ 该处代码片段，一条一处，不要把整份文件贴进来", maxEvidenceChars),
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"source_rule_id":   str("可选：若漏洞由静态扫描线索验证而来，填线索的规则 id（如 audit.java.sql-concat-taint）；source_rule_id 为空时会从 source_lead 反填；与 source_lead 一起用于溯源与去重。"),
		"source_lead":      str("可选：若漏洞由静态扫描线索验证而来，填来源线索引用，格式 rule_id@path:line（如 audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:88）；线索只是候选，必须已回源码确认可控性。传入后系统会把该 lead 记为 confirmed 并关联 finding_id。"),
		"lead_ref":         str("可选：source_lead 的别名，格式 rule_id@path:line；source_lead 为空时使用它。"),
		"retest_packets":   RetestPacketSchema(),
		"history_impact":   historyImpactSchema(),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
	}, "vulnclass", "severity", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			SourceRuleID                                 string                `json:"source_rule_id"`
			SourceLead                                   string                `json:"source_lead"`
			LeadRef                                      string                `json:"lead_ref"`
			IssueTypes                                   []string              `json:"issue_types"`
			IntentID                                     json.RawMessage       `json:"intent_id"`
			AssetIDs                                     []json.RawMessage     `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef       `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage       `json:"evidence_hint_id"`
			RetestPackets                                []retestPacketArg     `json:"retest_packets"`
			HistoryImpact                                *sourcehistory.Impact `json:"history_impact"`
			// RetestPacket 是改造前的单份报文参数，继续接受：模型（或老库的工具 schema）
			// 仍可能发它，丢掉一份已经写好的报文比兼容它更糟。它没有接口归属，按「未指定接口」保存。
			RetestPacket *retestPacketArg `json:"retest_packet"`
		}
		if res, ok := decodeToolArgs("report_finding", in, &a); !ok {
			return res, nil
		}
		// name 不在 required 里（区间/普通模式都是），但空标题在列表和报告里只能
		// 退化显示类别名；这里用 vulnclass 兜底，至少保留可读的具体条目。
		if strings.TrimSpace(a.Name) == "" {
			a.Name = strings.TrimSpace(a.VulnClass)
		}
		if t.ts == nil {
			return actool.Errorf("report_finding 需要任务上下文；平台对话请通过 add_task_hint 向对应任务交接漏洞，并在提示中携带已有的 traffic_refs，由任务 Agent 登记。已登记漏洞可用 bind_finding_traffic 补绑。"), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if t.rangeHistory {
			// 区间审计没有抓包和资产锚点，但仍保留按源码推演的复测报文（asset_id 可空，
			// 落库为「未指定接口」），否则详情页的原始数据包永远为空。
			a.TrafficRefs, a.EvidenceHintID, a.AssetIDs = nil, nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var impact *sourcehistory.Impact
		if t.rangeHistory {
			impact, a.Evidence, err = t.verifyRangeFinding(a.HistoryImpact)
		} else {
			impact, err = t.verifyHistoryImpact(a.HistoryImpact)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		sourceRuleID := strings.TrimSpace(a.SourceRuleID)
		sourceLead := strings.TrimSpace(a.SourceLead)
		if sourceLead == "" {
			sourceLead = strings.TrimSpace(a.LeadRef)
		}
		if canonical, leadRule, ok := normalizeLeadRef(sourceLead); ok {
			sourceLead = canonical
			if sourceRuleID == "" {
				sourceRuleID = leadRule
			}
		} else if sourceLead != "" {
			log.Printf("[report_finding] source_lead 无法解析为 rule_id@path:line，保留原值：%q", sourceLead)
		}
		if sourceRuleID == "" && sourceLead != "" {
			if rule, _, _, ok := parseSourceLead(sourceLead); ok {
				sourceRuleID = rule
			}
		}
		if sourceRuleID != "" && !sourceRuleIDKnown(t.historyTaskDir, sourceRuleID) {
			// 自定义规则可能不在 leads.txt 中：保留原值，只记日志。
			log.Printf("[report_finding] source_rule_id %q 未在 leads.txt 规则中找到（可能为自定义规则），保留原值", sourceRuleID)
		}
		dedupeKey := findingDedupeKey(a.VulnClass, a.Evidence, sourceLead, sourceRuleID)
		if impact != nil {
			// 同一处缺陷换措辞、换 intent 再报时证据文本必然不同；有历史证据时改按
			// 位置（path:line）去重，避免同一行被登记成多条 finding。
			if loc := impact.Introduced; loc != nil {
				dedupeKey = "loc:" + loc.Path + ":" + fmt.Sprintf("%d", loc.Line)
			} else if impact.Observed.Path != "" {
				dedupeKey = "loc:" + impact.Observed.Path + ":" + fmt.Sprintf("%d", impact.Observed.Line)
			}
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), HistoryImpact: impact, IssueTypes: a.IssueTypes,
			SourceRuleID: sourceRuleID, SourceLead: sourceLead,
			// 幂等键：同一任务内同一位置/来源（或「漏洞类别 + 证据」相同的兜底）只留一条。
			// 提示词一直要求"报之前先 list_findings 查重"，但那只是纪律；重试/回放会让
			// 同一处缺陷被报两次，报告里于是出现重复条目、覆盖度也虚高。有历史证据时
			// 改用位置键（见上）。
			DedupeKey: dedupeKey}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// 线索处置台账：report_finding 带 source_lead 即视为确认成立；DB 不可用只记日志，
		// 绝不反过来让已落库的漏洞上报失败。
		if sourceLead != "" {
			t.recordLeadDisposition(sourceLead, db.LeadDispositionConfirmed, a.Summary, recorded.FindingID)
		}
		if t.notifyFinding != nil && !recorded.Deduped {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil && !recorded.Deduped {
			t.notify()
		}
		// 去重命中不算写回：重复提交不能被当成"这一轮产出了漏洞"。
		if !recorded.Deduped {
			t.writes.Findings++
		}
		// 复测报文是可选辅助产物：独立于漏洞入库写入，校验不通过也保存并标记，
		// 绝不反过来让已确认的漏洞上报失败。按接口逐份保存（每份绑定一个接口）。
		packets := a.RetestPackets
		if a.RetestPacket != nil {
			packets = append(packets, *a.RetestPacket)
		}
		inlinePackets, skippedPackets := capInlinePackets(packets)
		packetStatus, packetNote := t.saveRetestPackets(ctx, recorded.FindingID, input.AssetIDs, inlinePackets)
		if len(skippedPackets) > 0 {
			skippedStatus, skippedNote := packetSkipNote(ctx, skippedPackets)
			if packetNote == "" {
				packetNote = skippedNote
			} else {
				packetNote += "另外，" + skippedNote
			}
			if packetStatus == "" {
				packetStatus = skippedStatus
			}
		}
		// Keep the first line's node-ID contract for existing reporter triggers.
		// 去重命中时 Traffic 为 nil（没有新建记录），必须先判空。
		if recorded.Traffic != nil {
			for i := range recorded.Traffic.Bindings {
				recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
				recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
			}
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
			PacketStatus   string `json:"packet_status,omitempty"`
			PacketNote     string `json:"packet_note,omitempty"`
			PeriodStatus   string `json:"period_status,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", PacketStatus: packetStatus, PacketNote: packetNote}
		if impact != nil {
			// 回显服务端最终采纳的期末状态：模型填 open/fixed 但证据不足时会被降级为
			// unknown，不回显会让它以为已经写进去了。
			result.PeriodStatus = impact.PeriodStatus
		}
		switch {
		case recorded.Deduped:
			// 同一缺陷已存在：不要让它看起来像一次新的证据交接。
			result.EvidenceStatus = "deduplicated"
			result.EvidenceNote = "本次未新建记录：同一缺陷（同一位置/来源，或漏洞类别 + 证据相同）已登记过。要补充流量证据或推演报文，" +
				"请针对已有 finding_id 用 bind_finding_traffic / attach_retest_packet，不要重复上报。"
		case recorded.Traffic == nil || len(recorded.Traffic.Bindings) == 0:
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		raw, _ := json.Marshal(result)
		if recorded.Deduped {
			// 没有新建记录：明确告知，且第一行仍是 node ID 契约（沿用已有节点）。
			return actool.Text(fmt.Sprintf("finding already reported (deduplicated): %d\n%s", recorded.NodeID, raw)), nil
		}
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

var evidenceLocationRe = regexp.MustCompile(`((?:[A-Za-z]:)?[A-Za-z0-9_./\\-]+\.[A-Za-z0-9_+-]+):(\d+)`)

// parsePathLine splits a "path:line" reference. The line must be a positive integer;
// the path is returned verbatim (normalized later by normalizeFindingPath).
func parsePathLine(s string) (path string, line int, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, false
	}
	i := strings.LastIndex(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(s[i+1:]))
	if err != nil || n <= 0 {
		return "", 0, false
	}
	p := strings.TrimSpace(s[:i])
	if p == "" {
		return "", 0, false
	}
	return p, n, true
}

// parseEvidenceLocation extracts the first "path:line" from free-form evidence text.
// It skips URL host:port matches (e.g. http://host:8080) and falls back to scanning
// whitespace-separated tokens for evidence that starts with a bare path:line.
func parseEvidenceLocation(evidence string) (path string, line int, ok bool) {
	for _, idx := range evidenceLocationRe.FindAllStringSubmatchIndex(evidence, -1) {
		if idx[2] >= 2 && evidence[idx[2]-2:idx[2]] == "//" {
			continue // URL host:port, not a source location
		}
		p := evidence[idx[2]:idx[3]]
		n, err := strconv.Atoi(evidence[idx[4]:idx[5]])
		if err == nil && n > 0 && strings.TrimSpace(p) != "" {
			return p, n, true
		}
	}
	for _, field := range strings.Fields(strings.TrimSpace(evidence)) {
		candidate := strings.Trim(field, "()[]{}<>\"'`,.;，。；：")
		if p, l, lok := parsePathLine(candidate); lok {
			return p, l, true
		}
	}
	return "", 0, false
}

// parseSourceLead parses a lead reference such as "rule_id@path:line" (also tolerates
// a bare "path:line" when no rule id is present). The rule separator is chosen by
// db.SplitLeadRef so a scoped path containing '@' (e.g. "src/@scope/a.js:10") is
// not split into a bogus rule id.
func parseSourceLead(sourceLead string) (ruleID, path string, line int, ok bool) {
	s := strings.TrimSpace(sourceLead)
	if s == "" {
		return "", "", 0, false
	}
	if rule, rest, hasRule := db.SplitLeadRef(s); hasRule {
		if p, l, lok := parsePathLine(rest); lok {
			return rule, p, l, true
		}
		if p, l, lok := parseEvidenceLocation(rest); lok {
			return rule, p, l, true
		}
	}
	if p, l, lok := parsePathLine(s); lok {
		return "", p, l, true
	}
	if p, l, lok := parseEvidenceLocation(s); lok {
		return "", p, l, true
	}
	return "", "", 0, false
}

// normalizeFindingPath canonicalizes a source path for location-based dedupe:
// forward slashes, no leading "./", no "source/" or "../source/" prefix, no
// duplicate slashes. Case is preserved (the source tree may be case-sensitive).
func normalizeFindingPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	for _, prefix := range []string{"../source/", "source/"} {
		if strings.HasPrefix(p, prefix) {
			p = strings.TrimPrefix(p, prefix)
			break
		}
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return p
}

// canonicalLeadKey canonicalizes a parseable lead reference to
// "rule_id@normalized_path:line" (or "normalized_path:line" when rule is empty).
// Unparseable input returns "".
func canonicalLeadKey(raw string) string {
	rule, path, line, ok := parseSourceLead(raw)
	if !ok {
		return ""
	}
	path = normalizeFindingPath(path)
	if path == "" || line <= 0 {
		return ""
	}
	key := fmt.Sprintf("%s:%d", path, line)
	if rule = strings.TrimSpace(rule); rule != "" {
		key = rule + "@" + key
	}
	return db.NormalizeLeadKey(key)
}

// normalizeLeadRef returns the canonical lead reference and its rule id.
func normalizeLeadRef(raw string) (canonical, rule string, ok bool) {
	canonical = canonicalLeadKey(raw)
	if canonical == "" {
		return "", "", false
	}
	rule, _, _, _ = parseSourceLead(raw)
	return canonical, strings.TrimSpace(rule), true
}

func normalizeLeadRefs(refs []string) []string {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, raw := range refs {
		key := canonicalLeadKey(raw)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

// sourceRuleIDKnown is a soft existence check against leads.txt rule ids. When the
// leads file is absent we cannot validate (custom rules), so it returns true.
func sourceRuleIDKnown(taskDir, ruleID string) bool {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		return true
	}
	ls, entries := readLeadsDetails(taskDir)
	if !ls.Exists {
		return true
	}
	for _, e := range entries {
		if e.RuleID == ruleID {
			return true
		}
	}
	return false
}

// findingLocationKey builds the unified per-task location key. The class is the
// normalized vulnclass (never the rule id), so filling or omitting source_lead for
// the same path:line does not split one defect into two records.
func findingLocationKey(path string, line int, class string) string {
	cls := strings.ToLower(normalizeFactText(class))
	if cls == "" {
		cls = "finding"
	}
	return fmt.Sprintf("loc:%s:%d:%s", normalizeFindingPath(path), line, cls)
}

// findingDedupeKey builds the idempotency key for one finding report. A source lead
// ("rule_id@path:line") or a path:line parsed out of evidence yields the unified
// per-task location key loc:<path>:<line>:<vulnclass>; rule_id is deliberately NOT
// part of the key. Only when no location can be parsed do we fall back to the
// normalized vulnclass + evidence text hash.
func findingDedupeKey(vulnClass, evidence, sourceLead, sourceRuleID string) string {
	_ = sourceRuleID
	if _, p, l, ok := parseSourceLead(sourceLead); ok {
		return findingLocationKey(p, l, vulnClass)
	}
	if p, l, ok := parseEvidenceLocation(evidence); ok {
		return findingLocationKey(p, l, vulnClass)
	}
	h := sha256.New()
	h.Write([]byte(strings.ToLower(normalizeFactText(vulnClass))))
	h.Write([]byte{0})
	h.Write([]byte(normalizeFactText(evidence)))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	LeadRef    string            `json:"lead_ref"`   // 可选：否定某条静态扫描线索时填 rule_id@path:line
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
}

// leadRefConfidenceObserved reports whether a record_fact confidence is strong
// enough to refute a static-scan lead and clear the prove_goal gate. Only an
// explicitly observed negative conclusion counts; inferred/empty is weak evidence
// and must not unblock the gate.
func leadRefConfidenceObserved(confidence string) bool {
	return strings.EqualFold(strings.TrimSpace(confidence), "observed")
}

// recordOneFact 是 recordOneFactWithNote 的兼容包装：忽略 lead_ref 未生效时的提示。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (id int64, deduped bool, err error) {
	id, deduped, _, err = t.recordOneFactWithNote(it, defaultIntent)
	return id, deduped, err
}

// recordOneFactWithNote 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
//
// 去重：同一意图 + 同一份内容（summary/evidence/detail 规范化后相同）只落一行。
// 提示词要求"只写增量"，但重试、上下文回放、同一意图被重复领取都会让模型原样再交一次；
// 没有服务端去重时，图里会长出一模一样的多份 fact（膨胀上下文、写回量虚高）。命中已有
// 节点时返回 deduped=true，且**不计入写回量**——"重复提交"不能被当成有效进展。
//
// leadNote 非空时提示调用方：本次带了 lead_ref 但 confidence 不是 observed，因此没有
// 把线索记为 refuted，也未解除 prove_goal 闸门。
func (t *ToolSet) recordOneFactWithNote(it factItem, defaultIntent int64) (id int64, deduped bool, leadNote string, err error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, false, "", fmt.Errorf("summary 不能为空")
	}
	confidence := strings.TrimSpace(it.Confidence)
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if confidence != "" {
		payload["confidence"] = confidence
	}
	leadRef := ""
	if rawLead := strings.TrimSpace(it.LeadRef); rawLead != "" {
		if canonical, _, ok := normalizeLeadRef(rawLead); ok {
			leadRef = canonical
		} else {
			leadRef = rawLead
			log.Printf("[record_fact] lead_ref 无法解析为 rule_id@path:line，仅原样保存：%q", rawLead)
		}
		payload["lead_ref"] = leadRef
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	var intentNode *db.Node
	if intent > 0 {
		node, getErr := t.ts.GetNode(intent)
		if getErr != nil || node == nil || node.Kind != db.KindIntent {
			return 0, false, "", fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
		intentNode = node
	}
	// 覆盖度的分子只认 fact 锚点（db/task_assets_context.go 的 tested CTE），而
	// record_fact 的 asset_ids 是可选参数 —— 模型不传，"已审过的接口"就永远算未测，
	// planner 于是按 coverage.pct 反复补审同一批资产（还顺手把预算烧掉）。
	// 意图本身带着 planner 指定的目标资产，所以缺省时直接继承：语义上"这条意图产出的
	// 结论覆盖了它要审的那些资产"，不需要模型再多填一次。
	anchors := pidList(it.AssetIDs)
	if len(anchors) == 0 && intentNode != nil {
		anchors = intentAssetIDs(intentNode)
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	key := factDedupeKey(intent, it)
	id, deduped, err = t.ts.AddFactDeduped(payload, 5, "confirmed", t.worker, anchors, key)
	if err != nil {
		return 0, false, "", err
	}
	// 否定某条 lead 的事实：只有 confidence=observed（直接读到源码、手段已穷尽）的
	// 否定结论才把该 lead 记为 refuted 并解除 prove_goal 闸门；inferred/未标注属于
	// 弱证据，不写 disposition（线索保持未处置），并在返回提示里要求补足证据。
	if leadRef != "" {
		if leadRefConfidenceObserved(confidence) {
			detail := strings.TrimSpace(it.Summary)
			if d := strings.TrimSpace(it.Detail); d != "" {
				if detail != "" {
					detail += "：" + d
				} else {
					detail = d
				}
			}
			t.recordLeadDisposition(leadRef, db.LeadDispositionRefuted, detail, 0)
		} else {
			got := confidence
			if got == "" {
				got = "未标注"
			}
			leadNote = fmt.Sprintf(
				"lead_ref 未记为 refuted：仅 confidence=observed 的否定事实才能解除静态扫描线索闸门（当前 confidence=%s 属弱证据）。请补足源码证据后以 confidence=observed 重新记录；该线索仍会阻塞 prove_goal。",
				got)
		}
	}
	if deduped {
		// 已有同一份结论：不新建节点、不重复连边、不算写回。
		return id, true, leadNote, nil
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	// 事实也是"图变了"：不叫醒 planner，长 run 中途读到的关键结论就只能等这条意图
	// 整条跑完才被采纳（server/engine.go 的 NotifyDone 在 run 结束时才触发）。
	// notify 是 cap=1 的 channel + 800ms debounce，批量写也只合并成一轮规划。
	if t.notify != nil {
		t.notify()
	}
	return id, false, leadNote, nil
}

// factDedupeKey builds the idempotency key for one fact: same intent + same content
// ⇒ same key. 内容取 summary/evidence/detail 的规范化文本（去首尾空白、压缩连续
// 空白），不含 confidence —— 它是标注而不是结论本身。
//
// 刻意把 detail 也算进去：宁可"改写措辞就不去重"，也不要把补充了细节的新材料当成
// 重复吞掉。
func factDedupeKey(intent int64, it factItem) string {
	h := sha256.New()
	fmt.Fprintf(h, "intent=%d\n", intent)
	for _, part := range []string{it.Summary, it.Evidence, it.Detail} {
		h.Write([]byte(normalizeFactText(part)))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// normalizeFactText collapses whitespace so trivial reformatting (换行/缩进/多余空格)
// still dedupes, while any wording change keeps the fact distinct.
func normalizeFactText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括读码得到的【正向结论】（入口在哪、鉴权怎么做的、参数怎么流到哪），和'该处有参数化查询'/'调用链到不了 Sink'/'该分支是死代码'等【否定结论】。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：某模块鉴权面→一条事实 {summary:'X 模块的 5 个接口均无鉴权注解，由网关白名单放行', detail:'...'}，而不是每个接口各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"⚠️只写你【在源码里真实读到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n"+
		"  · evidence=支撑本结论的【一行】关键证据（文件:行号 + 最能证明结论的那一两行代码），**务必简洁**——细节已在 detail。本平台不做运行时验证，不要写请求/响应/命令输出。\n"+
		"  · confidence=observed（直接读到代码）| inferred（据代码推断）。\n"+
		"  · **否定类结论**（此处不可注入/不可控/路径不可达）只写\"观察 + 试探性读法\"——陈述你实际看到的代码，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（只扫了一眼、只看到一个名字像）标 inferred，确已穷尽且直接读到才标 observed。\n"+
		"  · 若本条否定结论是在否定一条静态扫描线索（leads.txt），务必填 lead_ref（格式 rule_id@path:line）；**仅当 confidence=observed 时**系统才会把它记为 refuted 并解除 prove_goal 阻塞；inferred/未标注属于弱证据，不会解除闸门。",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/confidence/lead_ref/intent_id/asset_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":  idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":     str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":   str("【一行】关键证据：文件:行号 + 最能证明结论的那一两行代码。务必简洁，不要粘大段代码（细节放 detail）。"),
			"confidence": str("observed（直接读到代码）| inferred（据代码推断）。否定结论务必如实标注；带 lead_ref 时仅 observed 才会把线索记为 refuted 并解除闸门。"),
			"lead_ref":   str("可选：本条事实用于【否定】某条静态扫描线索时填写线索引用，格式 rule_id@path:line（如 audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:88）。**仅 confidence=observed** 时系统才会把该 lead 记为 refuted、证明否定理由已记录并解除 prove_goal 闸门；inferred 等弱证据不会生效。同一位置/来源查重时也能对上。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产。**省略时会自动继承本意图的 asset_ids**——这决定该资产算不算『已测』，所以方向围绕接口时请显式传。"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			if res, ok := decodeToolArgs("record_fact", in, &a); !ok {
				return res, nil
			}
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			deduped := map[string]bool{}
			leadNotes := map[string]string{}
			for i, it := range items {
				id, dup, note, err := t.recordOneFactWithNote(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				if dup {
					deduped[strconv.Itoa(i)] = true
				}
				if note != "" {
					leadNotes[strconv.Itoa(i)] = note
				}
			}

			if !batch { // 单条：保持原返回（命中已有节点时明确告知，不再算一次写回）
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				note := leadNotes["0"]
				if note != "" {
					note = "\n" + note
				}
				if deduped["0"] {
					return actool.Text(fmt.Sprintf("fact already recorded (deduplicated, no new node): %d%s", ids[0], note)), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d%s", ids[0], note)), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if len(deduped) > 0 {
				// 去重命中的下标：ids 仍然给出已有节点 id，但调用方与日志能看出
				// "这几条没有产生新节点"（不计入写回量）。
				keys := make([]string, 0, len(deduped))
				for k := range deduped {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				out["deduplicated_indexes"] = keys
			}
			if len(leadNotes) > 0 {
				out["lead_notes"] = leadNotes
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":      str("[单条] 一个独立可验证的最终目标"),
			"vulnclass": str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			if res, ok := decodeToolArgs("set_goals", in, &a); !ok {
				return res, nil
			}
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			if res, ok := decodeToolArgs("set_constraints", in, &a); !ok {
				return res, nil
			}
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			if res, ok := decodeToolArgs("add_hint", in, &a); !ok {
				return res, nil
			}
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			if res, ok := decodeToolArgs("kill_work", in, &a); !ok {
				return res, nil
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			if res, ok := decodeToolArgs("steer_work", in, &a); !ok {
				return res, nil
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			if res, ok := decodeToolArgs("get_worker_output", in, &a); !ok {
				return res, nil
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("（该 work 尚无任何输出）"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 20 个，超出只返回前 20 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 20 个，多传只返回前 20 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			if res, ok := decodeToolArgs("get_worker_trace", in, &a); !ok {
				return res, nil
			}
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 20
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			if res, ok := decodeToolArgs("search_all_worker_traces", in, &a); !ok {
				return res, nil
			}
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			if res, ok := decodeToolArgs("list_worker_traces", in, &a); !ok {
				return res, nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// 跨靶标知识库（agent/kbtools.go）：开局预查已自动注入；规划中可再检索，
		// 命中弹药时可把「直接复用库内条目」派成意图（kb_get 取全文自动记一次复用）。
		t.kbSearch(), t.kbGet(),
	}
}
