package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// ToolCallShortCircuit describes a call that the catalog metering wrapper did not record.
type ToolCallShortCircuit struct {
	AgentKey   string          // agent key（worker/planner/…），账本的归属列
	Run        RunInfo         // 归属（task/exploration/intent/session），零值 = 未知
	Tool       string          // 工具名（= CoreTool.Name()）
	Args       json.RawMessage // 原始入参，用于算 args_digest（不落正文）
	ErrorKind  string          // empty on success
	ArgsDigest string          // optional fingerprint of malformed input before normalization
	LatencyMS  int
}

// 与 server/classifyToolError 的取值保持同一套字符串：账本按这个列聚合。
const (
	ErrorKindRepeatedTool = "repeated_tool_error"
	ErrorKindPanic        = "panic"
)

// ToolCallObserver lets the server record calls outside the catalog wrapper.
var ToolCallObserver func(ToolCallShortCircuit)

func observeShortCircuit(call ToolCallShortCircuit) {
	if ToolCallObserver == nil {
		return
	}
	ToolCallObserver(call)
}

// ClaimToolUsage gives the finishing wrapper ownership of the ledger row.
// The session can record an interruption before the wrapper returns.
func ClaimToolUsage(ctx context.Context, tc *actool.ToolContext) bool {
	run := toolDispatchFrom(ctx)
	if run == nil || tc == nil || tc.ToolUseID == "" {
		return true
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	call := run.pending[tc.ToolUseID]
	if call == nil || call.recorded {
		return false
	}
	call.recorded = true
	return true
}
