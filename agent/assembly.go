package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"

	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in base tools are kept as-is — never filtered (内置工具留代码层，不做可见性过滤).
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	if task, ok := ctx.Value(sourceHistoryContextKey{}).(*ToolSet); ok {
		tools := rangeWorkflowTools(agentKey, base)
		if ToolResolve != nil {
			tools = rangeWorkflowTools(agentKey, ToolResolve(ctx, agentKey, tools))
		}
		return guardTools(ctx, agentKey, append(tools, task.rangeTools()...)), DeferredInfo{}, func() {}
	}
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	// 最后一道闸：代码审计平台不允许任何出网/执行类工具进入 agent 工具表，
	// 无论它来自 SDK 默认集、DB 绑定、MCP 还是自定义工具。
	out = stripCodeAuditDeniedTools(out)
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	out = sourceHistoryTools(ctx, out)
	if ctx.Value(sourceHistoryContextKey{}) == true {
		def.FindingGuidance = ""
	}
	// 每次 AugmentTools 调用 = 一次 run：这里创建该 run 专属的重复失败熔断器，
	// 并把它套在所有工具最外层（连 panic 兜底之后，覆盖 domain/SDK/MCP/skill）。
	// 见 repeatguard.go：同一 (工具, 参数) 连续失败 3 次后停止探索、只放行写回。
	// 熔断拒绝与 panic 兜底都在 metering 外层，故必须带上 RunInfo 才能补记账本。
	return guardTools(ctx, agentKey, out), def, cleanup
}

func guardTools(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
	ri := RunInfoFrom(ctx)
	breaker := newRepeatGuardFor(agentKey, ri)
	breaker.setTools(tools)
	guarded := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		guarded[i] = breaker.guard(guardPanicFor(t, agentKey, ri))
	}
	return guarded
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

// guardPanicFor is guardPanic for a real run: it carries the attribution so a
// recovered panic can still produce a ledger row (see toolcall_observer.go).
func guardPanicFor(t actool.CoreTool, agentKey string, ri RunInfo) actool.CoreTool {
	return &guardedTool{CoreTool: t, agentKey: agentKey, ri: ri}
}

type guardedTool struct {
	actool.CoreTool
	agentKey string
	ri       RunInfo
}

// AcceptsRawInput forwards the SDK's optional schema opt-out. guardPanic is applied
// LAST (see GuardedTools), so without this method the outermost wrapper would report
// false and every inner tool's RawInput would be dead. See AcceptsRawInput in
// toolflags.go.
func (g *guardedTool) AcceptsRawInput() bool { return AcceptsRawInput(g.CoreTool) }

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			// 这次调用在 meteredTool 之前就 panic 了，账本里没有它的行 → 补记一行。
			if ClaimToolUsage(ctx, tc) {
				observeShortCircuit(ToolCallShortCircuit{AgentKey: g.agentKey, Run: g.ri, Tool: g.Name(), Args: in, ErrorKind: ErrorKindPanic})
			}
			res, err = actool.Errorf(PanicErrorMarker+fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
