package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// failingTool counts how many times it was actually executed and always fails with
// the same message, mimicking a model retrying one bad call.
func failingTool(name string, calls *int32) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:   name,
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			atomic.AddInt32(calls, 1)
			return actool.Errorf("summary 不能为空"), nil
		},
	})
}

func okTool(name string, calls *int32) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:   name,
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			atomic.AddInt32(calls, 1)
			return actool.Text("ok"), nil
		},
	})
}

// TestRepeatGuardTripsOnIdenticalFailures is the core contract: the third identical
// failure converts into a stop-and-write-back instruction, and further identical
// calls are refused WITHOUT executing the tool (that is where the round trips stop
// being burned).
func TestRepeatGuardTripsOnIdenticalFailures(t *testing.T) {
	var calls int32
	g := newRepeatGuard()
	tool := g.guard(failingTool("node_detail", &calls))
	args := json.RawMessage(`{"summary":"same"}`)

	for i := 1; i <= repeatFailureLimit; i++ {
		res, err := tool.Call(context.Background(), args, nil)
		if err != nil {
			t.Fatalf("第 %d 次不应是 transport error: %v", i, err)
		}
		tripped, _, _ := g.trippedState()
		if i < repeatFailureLimit && tripped {
			t.Fatalf("第 %d 次不应熔断", i)
		}
		if i == repeatFailureLimit {
			if !tripped {
				t.Fatal("第 3 次失败后应熔断")
			}
			if !strings.Contains(res.Flatten(), RepeatToolErrorMarker) {
				t.Fatalf("第 3 次失败的结果应带熔断指令:\n%s", res.Flatten())
			}
			for _, want := range []string{"连续失败", "record_fact", "结束本轮"} {
				if !strings.Contains(res.Flatten(), want) {
					t.Fatalf("熔断指令缺少 %q:\n%s", want, res.Flatten())
				}
			}
		}
	}
	if got := atomic.LoadInt32(&calls); got != repeatFailureLimit {
		t.Fatalf("工具执行次数=%d want %d", got, repeatFailureLimit)
	}

	// 第 4 次：直接被拒，不再执行工具。
	before := atomic.LoadInt32(&calls)
	res, err := tool.Call(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("熔断后的调用不应是 transport error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), RepeatToolErrorMarker) {
		t.Fatalf("熔断后应返回带标记的工具错误:\n%s", res.Flatten())
	}
	if got := atomic.LoadInt32(&calls); got != before {
		t.Fatalf("熔断后仍在执行工具：calls=%d want %d", got, before)
	}
}

// TestRepeatGuardAfterTripOnlyAllowsWriteBack: once tripped, exploration tools are
// refused but the write-back tools still run — otherwise the round would end with
// nothing saved (the exact failure mode the wrap-up policy also guards against).
func TestRepeatGuardAfterTripOnlyAllowsWriteBack(t *testing.T) {
	var failing, writeCalls, otherCalls int32
	g := newRepeatGuard()
	trip := g.guard(failingTool("node_detail", &failing))
	write := g.guard(okTool("record_fact", &writeCalls))
	explore := g.guard(okTool("list_facts", &otherCalls))

	args := json.RawMessage(`{"id":1}`)
	for i := 0; i < repeatFailureLimit; i++ {
		_, _ = trip.Call(context.Background(), args, nil)
	}

	res, _ := write.Call(context.Background(), json.RawMessage(`{"summary":"结论"}`), nil)
	if res.IsError || atomic.LoadInt32(&writeCalls) != 1 {
		t.Fatalf("写回工具应放行: err=%v calls=%d", res.IsError, atomic.LoadInt32(&writeCalls))
	}

	res, _ = explore.Call(context.Background(), json.RawMessage(`{}`), nil)
	if !res.IsError || atomic.LoadInt32(&otherCalls) != 0 {
		t.Fatalf("探索类工具应被挡住: isErr=%v calls=%d", res.IsError, atomic.LoadInt32(&otherCalls))
	}
	if !strings.Contains(res.Flatten(), "停止探索") {
		t.Fatalf("拒绝信息应说明只允许写回:\n%s", res.Flatten())
	}
}

// TestRepeatGuardIgnoresDifferentArgsAndSuccess: only *consecutive identical*
// failures count. A changed argument is a genuine new attempt (the article's
// "don't punish meaningful retries"), and a success clears the key.
func TestRepeatGuardIgnoresDifferentArgsAndSuccess(t *testing.T) {
	var calls int32
	g := newRepeatGuard()
	tool := g.guard(failingTool("prove_goal", &calls))

	// 三个不同的参数各失败一次：不应熔断。
	for _, a := range []string{`{"goal_id":1}`, `{"goal_id":2}`, `{"goal_id":3}`} {
		_, _ = tool.Call(context.Background(), json.RawMessage(a), nil)
	}
	if tripped, _, _ := g.trippedState(); tripped {
		t.Fatal("不同参数各失败一次不应熔断")
	}

	// 同一参数失败两次后成功一次 → 计数清零；再失败两次也不应熔断。
	args := json.RawMessage(`{"goal_id":9}`)
	_, _ = tool.Call(context.Background(), args, nil)
	_, _ = tool.Call(context.Background(), args, nil)
	if _, err := g.guard(okTool("prove_goal", &calls)).Call(context.Background(), args, nil); err != nil {
		t.Fatal(err)
	}
	_, _ = tool.Call(context.Background(), args, nil)
	_, _ = tool.Call(context.Background(), args, nil)
	if tripped, _, _ := g.trippedState(); tripped {
		t.Fatal("成功后计数应清零，不应熔断")
	}
}

// TestRepeatGuardAlsoBlocksWriteBackOnSameKey: the "same key" rule must win over the
// "write-back is always allowed" rule. Otherwise the worst real-world spin — one bad
// report_finding retried dozens of times — would never be stopped.
func TestRepeatGuardAlsoBlocksWriteBackOnSameKey(t *testing.T) {
	var calls int32
	g := newRepeatGuard()
	tool := g.guard(failingTool("report_finding", &calls))
	args := json.RawMessage(`{"vulnclass":"x","evidence":""}`)

	for i := 0; i < repeatFailureLimit; i++ {
		_, _ = tool.Call(context.Background(), args, nil)
	}
	before := atomic.LoadInt32(&calls)
	res, _ := tool.Call(context.Background(), args, nil)
	if !res.IsError || !strings.Contains(res.Flatten(), RepeatToolErrorMarker) {
		t.Fatalf("同一键的写回工具应被熔断:\n%s", res.Flatten())
	}
	if atomic.LoadInt32(&calls) != before {
		t.Fatal("熔断后仍执行了该写回工具")
	}
	// 换一份参数（补齐缺失内容）应被允许——熔断只针对同一个键。
	var other int32
	g2 := newRepeatGuard()
	ok := g2.guard(okTool("report_finding", &other))
	res, err := ok.Call(context.Background(), json.RawMessage(`{"vulnclass":"x","evidence":"file:1 code"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("不同参数的写回应放行: err=%v res=%q", err, res.Flatten())
	}
}

// TestIsRepeatedToolErrorText keeps the ledger classification marker honest.
func TestIsRepeatedToolErrorText(t *testing.T) {
	if !IsRepeatedToolErrorText(RepeatToolErrorMarker + "本轮已停止探索") {
		t.Fatal("应识别熔断标记")
	}
	if IsRepeatedToolErrorText("summary 不能为空") {
		t.Fatal("普通业务错误不应被识别为熔断")
	}
}

// TestRepeatGuardAfterTripAllowsPlannerAndReporterWrites: 熔断后的白名单必须覆盖
// planner 的 add_intent 与 reporter 的 attach_retest_packet。缺这两个时，planner 熔断
// 等于这一轮连"把想清楚的方向派出去"都做不到（它的收尾词正是 add_intent），reporter
// 熔断后连一份报文都补不上——两者都只写库、不再探索，属于"只放行写回"的口径。
func TestRepeatGuardAfterTripAllowsPlannerAndReporterWrites(t *testing.T) {
	var failing, intentCalls, packetCalls int32
	g := newRepeatGuard()
	trip := g.guard(failingTool("node_detail", &failing))
	intent := g.guard(okTool("add_intent", &intentCalls))
	packet := g.guard(okTool("attach_retest_packet", &packetCalls))

	args := json.RawMessage(`{"id":1}`)
	for i := 0; i < repeatFailureLimit; i++ {
		_, _ = trip.Call(context.Background(), args, nil)
	}
	if tripped, _, _ := g.trippedState(); !tripped {
		t.Fatal("应已熔断")
	}

	res, _ := intent.Call(context.Background(), json.RawMessage(`{"intents":[]}`), nil)
	if res.IsError || atomic.LoadInt32(&intentCalls) != 1 {
		t.Fatalf("熔断后 add_intent 应放行: isErr=%v calls=%d", res.IsError, atomic.LoadInt32(&intentCalls))
	}
	res, _ = packet.Call(context.Background(), json.RawMessage(`{"finding_id":1}`), nil)
	if res.IsError || atomic.LoadInt32(&packetCalls) != 1 {
		t.Fatalf("熔断后 attach_retest_packet 应放行: isErr=%v calls=%d", res.IsError, atomic.LoadInt32(&packetCalls))
	}
}

// TestShortCircuitCallsReachObserver pins toolcall_observer.go: 熔断拒绝与 panic 兜底都
// 发生在 metering 外层，不会自己产生账本行；不补记的话 tool_usage 里
// repeated_tool_error / panic 两个 error_kind 在生产链路永远不可达。
func TestRepeatGuardAfterTripAllowsRetesterWrites(t *testing.T) {
	guard := newRepeatGuard()
	for count := 0; count < repeatFailureLimit; count++ {
		guard.afterCall("get_finding_retest_context", json.RawMessage(`{}`), true)
	}
	for _, name := range []string{"record_finding_retest_result", "save_finding_packet"} {
		t.Run(name, func(t *testing.T) {
			var calls int32
			tool := guard.guard(okTool(name, &calls))
			res, err := tool.Call(t.Context(), json.RawMessage(`{}`), nil)
			if err != nil || res.IsError || calls != 1 {
				t.Fatalf("复核写回应通过熔断放行: calls=%d result=%s err=%v", calls, res.Flatten(), err)
			}
		})
	}
}

func TestRepeatGuardUsesAvailableWriteToolsAndLimitsLaterFailures(t *testing.T) {
	var calls int32
	tools := []actool.CoreTool{failingTool("set_constraints", &calls)}
	for _, name := range []string{"set_goals", "add_company_scope"} {
		tools = append(tools, okTool(name, new(int32)))
	}
	g := newRepeatGuard()
	g.setTools(tools)
	var guidance string
	for range repeatFailureLimit {
		_, guidance = g.afterCall("list_facts", nil, true)
	}
	for _, name := range []string{"set_goals", "set_constraints", "add_company_scope"} {
		if !strings.Contains(guidance, name) {
			t.Errorf("missing available write tool %s in %q", name, guidance)
		}
	}
	if strings.Contains(guidance, "report_finding") {
		t.Fatalf("mentions unavailable write tool: %q", guidance)
	}
	for _, entry := range tools[1:] {
		if blocked, msg := g.beforeCall(entry.Name(), nil); blocked {
			t.Errorf("write tool rejected: %s", msg)
		}
	}
	wrapped := g.guard(tools[0])
	for range repeatFailureLimit {
		_, _ = wrapped.Call(t.Context(), nil, nil)
	}
	res, _ := wrapped.Call(t.Context(), nil, nil)
	if !IsRepeatedToolErrorText(res.Flatten()) || calls != repeatFailureLimit {
		t.Fatalf("later failure executed %d times, last result %q", calls, res.Flatten())
	}
}

func TestShortCircuitCallsReachObserver(t *testing.T) {
	prev := ToolCallObserver
	t.Cleanup(func() { ToolCallObserver = prev })

	var events []ToolCallShortCircuit
	ToolCallObserver = func(c ToolCallShortCircuit) { events = append(events, c) }

	ri := RunInfo{TaskID: 42, ExplorationID: 7, IntentID: 3, SessionID: "s"}
	g := newRepeatGuardFor("worker", ri)
	var calls int32
	tool := g.guard(failingTool("node_detail", &calls))
	args := json.RawMessage(`{"id":1}`)
	for i := 0; i < repeatFailureLimit; i++ {
		_, _ = tool.Call(context.Background(), args, nil)
	}
	// 第 4 次被拒 → 应该补一条熔断账。
	_, _ = tool.Call(context.Background(), args, nil)
	if len(events) != 1 {
		t.Fatalf("熔断拒绝应补 1 条账，得到 %d 条: %+v", len(events), events)
	}
	ev := events[0]
	if ev.ErrorKind != ErrorKindRepeatedTool || ev.Tool != "node_detail" || ev.AgentKey != "worker" {
		t.Fatalf("熔断账归属不对: %+v", ev)
	}
	if ev.Run != ri {
		t.Fatalf("熔断账 RunInfo 丢失: %+v", ev.Run)
	}
	if shortDigest(ev.Args) != shortDigest(args) {
		t.Fatal("熔断账的 args 应原样保留（用于算 args_digest）")
	}

	// panic 兜底同理：guardedTool 在 recover 里补一条 panic 账。
	events = nil
	boom := actool.Build(actool.Spec{
		Name:   "record_fact",
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			panic("boom")
		},
	})
	res, err := guardPanicFor(boom, "worker", ri).Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("panic 应转成工具错误: err=%v res=%q", err, res.Flatten())
	}
	if len(events) != 1 || events[0].ErrorKind != ErrorKindPanic || events[0].Tool != "record_fact" {
		t.Fatalf("panic 应补 1 条 panic 账，得到 %+v", events)
	}
}

// TestRepeatGuardIsPerRun: two guards (two runs) must not share state.
func TestRepeatGuardIsPerRun(t *testing.T) {
	var callsA, callsB int32
	a := newRepeatGuard()
	b := newRepeatGuard()
	toolA := a.guard(failingTool("record_fact", &callsA))
	toolB := b.guard(failingTool("record_fact", &callsB))
	args := json.RawMessage(`{"summary":"x"}`)

	for i := 0; i < repeatFailureLimit; i++ {
		_, _ = toolA.Call(context.Background(), args, nil)
	}
	if tripped, _, _ := a.trippedState(); !tripped {
		t.Fatal("run A 应熔断")
	}
	if tripped, _, _ := b.trippedState(); tripped {
		t.Fatal("run B 不应受影响")
	}
	res, _ := toolB.Call(context.Background(), args, nil)
	if strings.Contains(res.Flatten(), "本轮已停止探索") {
		t.Fatal("run B 的调用被 run A 的熔断挡住了")
	}
}

// TestAugmentToolsWrapsWithBreaker pins the wiring: every tool returned by assembly
// forwards AcceptsRawInput through the breaker wrapper (the outermost decorator),
// i.e. the new layer did not resurrect the "wrapper silently drops the opt-out" bug.
func TestAugmentToolsWrapsWithBreaker(t *testing.T) {
	raw := actool.Build(actool.Spec{
		Name:     "report_finding",
		Schema:   map[string]any{"type": "object", "properties": map[string]any{}},
		RawInput: true,
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	out, _, cleanup := AugmentTools(context.Background(), "worker", []actool.CoreTool{raw})
	defer cleanup()
	if len(out) == 0 {
		t.Fatal("AugmentTools 返回了空工具表")
	}
	if !AcceptsRawInput(out[0]) {
		t.Fatal("熔断包装层丢了 AcceptsRawInput")
	}
	// 正常调用不受影响。
	if res, err := out[0].Call(context.Background(), json.RawMessage(`{}`), nil); err != nil || res.IsError {
		t.Fatalf("正常调用被破坏: err=%v res=%q", err, res.Flatten())
	}
}
