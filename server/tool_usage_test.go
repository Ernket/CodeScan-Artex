package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type recordingToolUsage struct {
	rows []*db.ToolUsage
	err  error
}

func (r *recordingToolUsage) InsertToolUsage(row *db.ToolUsage) error {
	copy := *row
	r.rows = append(r.rows, &copy)
	return r.err
}

func TestMeterToolRecordsAttributionAndDelegates(t *testing.T) {
	calls := 0
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Result{}, nil
		},
	})
	recorder := &recordingToolUsage{}
	ri := agent.RunInfo{TaskID: 42, ExplorationID: 8, IntentID: 9, SessionID: "session-1"}
	wrapped := meterTool(base, recorder, "record_fact", "worker", ri)

	if _, err := wrapped.Call(context.Background(), json.RawMessage(`{"secret":"not persisted"}`), nil); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("delegate calls: want 1, got %d", calls)
	}
	if len(recorder.rows) != 1 {
		t.Fatalf("usage rows: want 1, got %d", len(recorder.rows))
	}
	got := recorder.rows[0]
	if got.ToolKey != "record_fact" || got.AgentKey != "worker" || got.TaskID != 42 ||
		got.ExplorationID != 8 || got.IntentID != 9 || got.SessionID != "session-1" {
		t.Fatalf("unexpected attribution: %+v", got)
	}
}

func TestMeterToolFailureDoesNotBreakInvocation(t *testing.T) {
	calls := 0
	base := actool.Build(actool.Spec{
		Name: "list_facts",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Result{}, nil
		},
	})
	recorder := &recordingToolUsage{err: errors.New("ledger unavailable")}
	wrapped := meterTool(base, recorder, "list_facts", "worker", agent.RunInfo{})

	if _, err := wrapped.Call(context.Background(), nil, nil); err != nil {
		t.Fatalf("metering error leaked into tool call: %v", err)
	}
	if calls != 1 {
		t.Fatalf("delegate calls: want 1, got %d", calls)
	}
}

// TestMeterToolRecordsOutcome pins the round-3 change: the ledger row is written
// AFTER the call and carries what happened (status / latency / argument fingerprint /
// error class). Before this, the row was written before the call with attribution
// only, so per-tool failure rates were not computable at all.
func TestMeterToolRecordsOutcome(t *testing.T) {
	okRes := func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text("done"), nil
	}
	errRes := func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Errorf("summary 不能为空"), nil
	}
	argsRes := func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Errorf(agent.ArgsErrorMarkerJSON + "参数无法解析（工具 x）：不是完整的 JSON"), nil
	}
	panicRes := func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Errorf(agent.PanicErrorMarker + "工具 x 内部错误：boom"), nil
	}
	repeatRes := func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Errorf(agent.RepeatToolErrorMarker + "本轮已停止探索"), nil
	}
	transportErr := func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Result{}, errors.New("db closed")
	}

	cases := []struct {
		name     string
		run      func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)
		status   string
		kind     string
		emptyFor bool // true = 该用例的 error_kind 必须为空
	}{
		{"成功", okRes, "ok", "", true},
		{"业务拒绝", errRes, "error", "tool_error", false},
		{"入参截断", argsRes, "error", "args_invalid_json", false},
		{"熔断拒绝", repeatRes, "error", "repeated_tool_error", false},
		{"panic", panicRes, "error", "panic", false},
		{"传输失败", transportErr, "error", "transport", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := actool.Build(actool.Spec{
				Name:   "report_finding",
				Schema: map[string]any{"type": "object", "properties": map[string]any{}},
				Run:    c.run,
			})
			rec := &recordingToolUsage{}
			wrapped := meterTool(base, rec, "report_finding", "worker", agent.RunInfo{TaskID: 7})

			_, _ = wrapped.Call(context.Background(), json.RawMessage(`{"summary":"同一份"}`), nil)

			if len(rec.rows) != 1 {
				t.Fatalf("应记录 1 行，实际 %d", len(rec.rows))
			}
			row := rec.rows[0]
			if row.Status != c.status {
				t.Fatalf("status=%q want %q", row.Status, c.status)
			}
			if c.emptyFor {
				if row.ErrorKind != "" {
					t.Fatalf("成功调用不应有 error_kind，得到 %q", row.ErrorKind)
				}
			} else if row.ErrorKind != c.kind {
				t.Fatalf("error_kind=%q want %q", row.ErrorKind, c.kind)
			}
			if len(row.ArgsDigest) != 12 {
				t.Fatalf("args_digest=%q 应为 12 位", row.ArgsDigest)
			}
			if row.LatencyMs < 0 {
				t.Fatalf("latency=%d 不应为负", row.LatencyMs)
			}
		})
	}
}

// TestArgsDigestDistinguishesInputs: the fingerprint is what a later per-(tool,args)
// circuit breaker keys on, so identical bytes must collapse and different bytes must
// not — and neither may contain the payload.
func TestArgsDigestDistinguishesInputs(t *testing.T) {
	a := argsDigest(json.RawMessage(`{"summary":"甲"}`))
	b := argsDigest(json.RawMessage(`{"summary":"甲"}`))
	c := argsDigest(json.RawMessage(`{"summary":"乙"}`))
	if a != b || len(a) != 12 {
		t.Fatalf("相同入参应同摘要且 12 位: %q %q", a, b)
	}
	if a == c {
		t.Fatal("不同入参不应同摘要")
	}
	if argsDigest(nil) != "" {
		t.Fatal("空入参摘要应为空串")
	}
}

// TestMeteringDecoratorsPreserveAcceptsRawInput pins the same regression as
// agent/toolflags_test.go for the two server-side wrappers: meteredTool and
// meteredSkill embed actool.CoreTool, which does not promote the optional
// AcceptsRawInput method, so both must forward it explicitly — otherwise a tool that
// opts out of schema validation silently loses that opt-out in production (a direct
// call in a unit test would still look fine).
func TestMeteringDecoratorsPreserveAcceptsRawInput(t *testing.T) {
	raw := actool.Build(actool.Spec{
		Name:     "report_finding",
		Schema:   map[string]any{"type": "object", "properties": map[string]any{}},
		RawInput: true,
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	plain := actool.Build(actool.Spec{
		Name:   "record_fact",
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})

	if !agent.AcceptsRawInput(meterTool(raw, &recordingToolUsage{}, "report_finding", "worker", agent.RunInfo{})) {
		t.Fatal("meterTool dropped AcceptsRawInput")
	}
	// The production chain: decorated inside metering (see server/assembly.go).
	chain := meterTool(agent.DecorateTool(raw, "desc", nil), &recordingToolUsage{}, "report_finding", "worker", agent.RunInfo{})
	if !agent.AcceptsRawInput(chain) {
		t.Fatal("meterTool+DecorateTool chain dropped AcceptsRawInput")
	}
	if agent.AcceptsRawInput(meterTool(plain, &recordingToolUsage{}, "record_fact", "worker", agent.RunInfo{})) {
		t.Fatal("meterTool reported true for a tool that never opted out")
	}

	if !agent.AcceptsRawInput(meterSkillTool(raw, &db.DB{}, nil, "worker", agent.RunInfo{})) {
		t.Fatal("meterSkillTool dropped AcceptsRawInput")
	}
	if agent.AcceptsRawInput(meterSkillTool(plain, &db.DB{}, nil, "worker", agent.RunInfo{})) {
		t.Fatal("meterSkillTool reported true for a tool that never opted out")
	}
}
