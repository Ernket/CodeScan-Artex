package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

// meteredTool records one ledger row per catalog tool invocation. It embeds the
// resolved tool so schema overrides, defaults and permission behavior remain
// unchanged.
//
// 记账时机是【调用之后】：改造前是调用之前写一行纯归属，结果 status/耗时/错误分类
// 全都拿不到，按工具算失败率也就无从谈起（而且 schema 校验失败根本进不到 Call，
// 连次数都偏少）。现在写的是"这次调用发生了什么"。
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	if recorder == nil {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput keeps the SDK's optional schema opt-out alive through the
// metering wrapper. Embedding actool.CoreTool does not forward it, so without this
// method a tool's RawInput would be dead once it is metered. See
// agent.AcceptsRawInput.
func (m *meteredTool) AcceptsRawInput() bool { return agent.AcceptsRawInput(m.CoreTool) }

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	start := time.Now()
	res, err := m.CoreTool.Call(ctx, input, tc)
	if !agent.ClaimToolUsage(ctx, tc) {
		return res, err
	}
	row := &db.ToolUsage{
		ToolKey:       m.toolKey,
		AgentKey:      m.agentKey,
		TaskID:        m.ri.TaskID,
		ExplorationID: m.ri.ExplorationID,
		IntentID:      m.ri.IntentID,
		SessionID:     m.ri.SessionID,
		Status:        statusOK,
		LatencyMs:     int(time.Since(start).Milliseconds()),
		ArgsDigest:    argsDigest(input),
	}
	switch {
	case err != nil:
		// 传输层错误：工具没跑成（与"跑了但判定失败"分开记）。
		row.Status, row.ErrorKind = statusError, "transport"
	case res.IsError:
		row.Status, row.ErrorKind = statusError, classifyToolError(res.Flatten())
	}
	if ierr := m.recorder.InsertToolUsage(row); ierr != nil {
		log.Printf("[toolusage] insert %s: %v", m.toolKey, ierr)
	}
	return res, err
}

const (
	statusOK    = "ok"
	statusError = "error"
)

// classifyToolError maps a tool error text to a stable kind. The argument-parsing
// and panic classes come from markers the agent package guarantees (see
// agent/args.go); everything else is a business-rule rejection.
func classifyToolError(text string) string {
	if agent.IsRepeatedToolErrorText(text) {
		return "repeated_tool_error"
	}
	if kind, ok := agent.ParseArgsErrorText(text); ok {
		return "args_" + string(kind)
	}
	if agent.IsPanicErrorText(text) {
		return "panic"
	}
	return "tool_error"
}

// argsDigest is a short fingerprint of the raw arguments (sha256, first 12 hex
// chars). It lets a repeated identical call be recognized — the basis for the
// per-(tool,args) circuit breaker — without storing source excerpts or credentials.
func argsDigest(in json.RawMessage) string {
	if len(in) == 0 {
		return ""
	}
	sum := sha256.Sum256(in)
	return hex.EncodeToString(sum[:])[:12]
}
