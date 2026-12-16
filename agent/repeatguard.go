package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

// =====================================================================
// 重复工具失败熔断（per-run circuit breaker）
//
// 背景：真实运行里出现过"同一份参数被反复提交、每次都失败"的空转（文章 12 篇的
// 47 次 save_finding_audit、14 篇的 Write×4164）。平台侧此前完全没有拦截手段：
// 模型可以拿同一份坏参数重试到把本轮预算烧光，而每一轮都要付一次完整往返。
//
// 本文件的做法（全部在 host 侧，不依赖 SDK 改动）：
//   1. 以 (工具名, 入参摘要) 为键统计**连续失败**次数；
//   2. 第 3 次失败时，把该次结果升级为"停止重试 + 立即写回"的指令（带
//      [repeated_tool_error] 标记）；
//   3. 之后**同一键**的调用直接被拒（不再真的执行），并且本轮所有"探索类"工具
//      一并拒绝，只放行当前 Agent 的写回类工具。每个写回调用仍单独累计失败。
//
// 为什么不是"取消本轮 context"：本仓引擎用 `workCtx.Err() != nil && ectx.Err() == nil`
// 判定"被 planner 终止"(stopped)，而 stopped 语义是【不写回、不自动重领】。用 ctx 取消
// 实现熔断会把"中途没善终"错标成"被终止"，还会丢掉已产出的材料。因此这里选择"逐步收紧
// 可用工具"而不是硬杀，最终状态仍由引擎按写回量正常判定（done / exhausted）。
//
// 边界：入参摘要来自 server 侧同一套 sha256[:12]（server/tool_usage.go 的 argsDigest，
// 与账本里 args_digest 同口径），因此日志、账本、熔断三处能对上同一个键。
// =====================================================================

const (
	// repeatFailureLimit 是同一 (工具, 参数) 连续失败几次后熔断。
	repeatFailureLimit = 3
	// RepeatToolErrorMarker 写进被熔断的调用结果里，便于日志/账本分类（server 侧
	// classifyToolError 会把它归为 repeated_tool_error）。
	RepeatToolErrorMarker = "[repeated_tool_error] "
)

// writeBackTools 是熔断后仍然放行的工具：它们的唯一作用是把手里的结论落库，
// 挡住它们等于让这一轮白跑（与 wrapup 的禁用清单保持一致：写回工具不在禁用之列）。
//
// add_intent / attach_retest_packet 也在列：planner 熔断后如果连意图都派不出去，这一
// 轮就是纯空转（它的收尾词正是"用一次 add_intent 批量提交已想清楚的方向"）；reporter
// 熔断后连一份报文都补不上，同理。两者都只写库、不再探索，符合"只放行写回"的口径。
var writeBackTools = map[string]bool{
	"record_fact":                  true,
	"report_finding":               true,
	"insert_assets":                true,
	"add_hint":                     true,
	"add_task_hint":                true,
	"prove_goal":                   true,
	"goal_met":                     true,
	"add_task_scope":               true,
	"update_finding_report":        true,
	"add_intent":                   true,
	"attach_retest_packet":         true,
	"record_finding_retest_result": true,
	// 拷打者的唯一产物：反复读证据却始终不交结论时，守卫生成的"写回"提示要指向它。
	"record_interrogation_result": true,
	"save_finding_packet":          true,
	"set_goals":                    true,
	"set_constraints":              true,
	"add_company_scope":            true,
}

// repeatGuard 是一次 run 内的熔断状态。AugmentTools 每次调用创建一个，随该 run
// 的工具表一起消失——不同 run 之间互不影响（这正是"本轮熔断"的语义）。
type repeatGuard struct {
	mu       sync.Mutex
	failures map[string]int // key = 工具名 + "\x00" + 入参摘要
	tripped  bool
	tripKey  string
	blocked  int
	ri       RunInfo // 本 run 的归属：被拦下的调用要靠它记一行账（见 toolcall_observer.go）
	agentKey string  // 同上：账本的 agent 归属列
	writable map[string]bool
}

func newRepeatGuard() *repeatGuard {
	return &repeatGuard{failures: map[string]int{}, writable: writeBackTools}
}

// newRepeatGuardFor 是真实 run 用的构造：带上归属信息，熔断拒绝才能进账本。
func newRepeatGuardFor(agentKey string, ri RunInfo) *repeatGuard {
	g := newRepeatGuard()
	g.agentKey, g.ri = agentKey, ri
	return g
}

func (g *repeatGuard) setTools(tools []actool.CoreTool) {
	g.writable = make(map[string]bool)
	for _, t := range tools {
		if writeBackTools[t.Name()] {
			g.writable[t.Name()] = true
		}
	}
}

func (g *repeatGuard) writeBackInstruction() string {
	if len(g.writable) == 0 {
		return "请在最终回复中总结已确认的内容，然后结束本轮。"
	}
	names := make([]string, 0, len(g.writable))
	for name := range g.writable {
		names = append(names, name)
	}
	slices.Sort(names)
	return "使用当前可用的写回工具（" + strings.Join(names, " / ") + "）保存已确认的内容，然后结束本轮。"
}

// guard wraps a tool so its failures accumulate against this run's breaker.
func (g *repeatGuard) guard(t actool.CoreTool) actool.CoreTool {
	return &guardedRepeat{CoreTool: t, g: g}
}

type guardedRepeat struct {
	actool.CoreTool
	g *repeatGuard
}

// AcceptsRawInput keeps the SDK's optional schema opt-out alive (wrappers must
// forward it explicitly; see agent/toolflags.go).
func (r *guardedRepeat) AcceptsRawInput() bool { return AcceptsRawInput(r.CoreTool) }

func (r *guardedRepeat) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	name := r.Name()
	if run := toolDispatchFrom(ctx); run != nil && tc != nil {
		if problem := run.problem(tc.ToolUseID); problem != nil {
			return actool.Errorf(problem.message(name)), nil
		}
		run.update(tc.ToolUseID, func(call *toolAttempt) { call.entered = true })
	}
	if blocked, msg := r.g.beforeCall(name, in); blocked {
		// 这次调用永远不会进 meteredTool，账本补在这里（否则 repeated_tool_error 这个
		// error_kind 在生产链路根本不可达）。
		if ClaimToolUsage(ctx, tc) {
			observeShortCircuit(ToolCallShortCircuit{AgentKey: r.g.agentKey, Run: r.g.ri, Tool: name, Args: in, ErrorKind: ErrorKindRepeatedTool})
		}
		return actool.Errorf(msg), nil
	}
	res, err := r.CoreTool.Call(ctx, in, tc)
	failed := err != nil || res.IsError
	escalated, tripMsg := r.g.afterCall(name, in, failed)
	if !failed || !escalated {
		return res, err
	}
	// 第 N 次失败：把原始错误接上"停止重试 + 立即写回"的指令，让模型在同一次
	// 往返里就看到该做什么，而不是等下一轮再被告知。
	text := res.Flatten()
	if text == "" && err != nil {
		text = err.Error()
	}
	return actool.Errorf(strings.TrimSpace(text) + "\n\n" + tripMsg), nil
}

// beforeCall decides whether a call may proceed. Two rules, in order:
//
//  1. 同一个键（工具 + 参数）本身已经失败到上限 → 一律不再执行，**写回类也不例外**。
//     否则"模型拿同一份坏参数的 report_finding 死磕"永远拦不住——而那正是最烧
//     往返的一种空转。
//  2. 本轮已经因别的键熔断 → 只放行写回类，其余探索类全部拒绝。
func (g *repeatGuard) beforeCall(tool string, args json.RawMessage) (bool, string) {
	return g.beforeDigest(tool, shortDigest(args))
}

func (g *repeatGuard) beforeDigest(tool, digest string) (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := tool + "\x00" + digest
	if g.failures[key] >= repeatFailureLimit {
		g.blocked++
		return true, fmt.Sprintf("%s同一调用（工具 %s，参数摘要 %s）已连续失败 %d 次，本轮不再执行它。"+
			"请修正参数后提交，或改为保存其它结论。%s",
			RepeatToolErrorMarker, tool, digest, repeatFailureLimit, g.writeBackInstruction())
	}
	if g.tripped && !g.writable[tool] {
		g.blocked++
		return true, fmt.Sprintf("%s本轮已停止探索（同一工具调用连续失败已达 %d 次）。"+
			"现在只允许写回。%s", RepeatToolErrorMarker, repeatFailureLimit, g.writeBackInstruction())
	}
	return false, ""
}

// afterCall records the outcome and reports whether this call tripped the breaker.
func (g *repeatGuard) afterCall(tool string, args json.RawMessage, failed bool) (bool, string) {
	return g.afterDigest(tool, shortDigest(args), failed)
}

func (g *repeatGuard) afterDigest(tool, digest string, failed bool) (bool, string) {
	key := tool + "\x00" + digest
	g.mu.Lock()
	defer g.mu.Unlock()
	if !failed {
		delete(g.failures, key) // 同一份参数这次成功了：清掉历史计数
		return false, ""
	}
	if g.failures[key] >= repeatFailureLimit {
		return false, ""
	}
	g.failures[key]++
	if g.failures[key] < repeatFailureLimit {
		return false, ""
	}
	if !g.tripped {
		g.tripped = true
		g.tripKey = tool + "@" + digest
	}
	return true, fmt.Sprintf("%s同一工具调用已连续失败 %d 次（工具 %s，参数摘要 %s）。"+
		"本轮**停止重试与继续探索**。%s",
		RepeatToolErrorMarker, repeatFailureLimit, tool, digest, g.writeBackInstruction())
}

// IsRepeatedToolErrorText reports whether a tool-error text came from the breaker
// (used by the tool_usage ledger to classify it separately from business errors).
func IsRepeatedToolErrorText(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), strings.TrimSpace(RepeatToolErrorMarker))
}

// trippedState is for tests / diagnostics.
func (g *repeatGuard) trippedState() (bool, string, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tripped, g.tripKey, g.blocked
}
