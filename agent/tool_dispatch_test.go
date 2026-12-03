package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

type dispatchProvider struct {
	turns    [][]llm.StreamEvent
	requests []llm.CompletionRequest
}

func (p *dispatchProvider) Stream(_ context.Context, request llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		i := len(p.requests)
		p.requests = append(p.requests, request)
		if i >= len(p.turns) {
			yield(llm.StreamEvent{}, fmt.Errorf("unexpected model turn %d", i+1))
			return
		}
		for _, event := range p.turns[i] {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (p *dispatchProvider) Complete(ctx context.Context, request llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for event, err := range p.Stream(ctx, request) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(event)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func dispatchTurn(id, name, args, stop string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: id, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: args},
		{Type: llm.SEMessageDelta, StopReason: stop},
		{Type: llm.SEMessageStop},
	}
}

func TestCapturedToolDispatchAccountsForRejectedCalls(t *testing.T) {
	var handled atomic.Int32
	base := tool.Build(tool.Spec{
		Name: "record_fact", Schema: obj(map[string]any{"text": str("sample")}, "text"),
		Run: func(ctx context.Context, _ json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			handled.Add(1)
			if !ClaimToolUsage(ctx, tc) {
				return tool.Errorf("call already recorded"), nil
			}
			return tool.Text("saved"), nil
		},
	})
	ctx := WithRunInfo(t.Context(), RunInfo{TaskID: 7, IntentID: 9})
	tools := guardTools(ctx, "worker", []tool.CoreTool{base})
	var recorded []ToolCallShortCircuit
	previous := ToolCallObserver
	ToolCallObserver = func(call ToolCallShortCircuit) { recorded = append(recorded, call) }
	t.Cleanup(func() { ToolCallObserver = previous })
	turns := [][]llm.StreamEvent{
		dispatchTurn("truncated", base.Name(), "{\"text\":", "max_tokens"),
		dispatchTurn("empty1", base.Name(), "{}", "tool_use"),
		dispatchTurn("empty2", base.Name(), "{}", "tool_use"),
		dispatchTurn("empty3", base.Name(), "{}", "tool_use"),
		dispatchTurn("empty4", base.Name(), "{}", "tool_use"),
		dispatchTurn("valid", base.Name(), "{\"text\":\"sample\"}", "tool_use"),
		{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}},
	}
	provider := &dispatchProvider{turns: turns}
	results := map[string]string{}
	_, _, err := captureRun(ctx, agentcore.Options{
		Provider: provider, Tools: tools, MaxTurns: 10, PermissionMode: permission.ModeBypass, DisableBackgroundTasks: true,
	}, "test", func(a db.Activity) {
		if a.Kind == "tool_result" {
			results[a.ToolUseID] = a.Detail
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if handled.Load() != 1 || len(recorded) != 5 || results["valid"] != "saved" {
		t.Fatalf("handled=%d observed=%+v results=%v", handled.Load(), recorded, results)
	}
	for i, want := range []string{"args_truncated", "args_empty", "args_empty", "args_empty", ErrorKindRepeatedTool} {
		if call := recorded[i]; call.ErrorKind != want || call.Run.TaskID != 7 || call.Run.IntentID != 9 {
			t.Fatalf("call %d: %#v, want kind %s", i, call, want)
		}
	}
	if !strings.Contains(results["truncated"], "[args_truncated]") || !strings.Contains(results["empty3"], RepeatToolErrorMarker) {
		t.Fatalf("result messages: %v", results)
	}
	containsResult := func(request llm.CompletionRequest, id, text string) bool {
		for _, message := range request.Messages {
			for _, block := range message.Content {
				if block.ToolUseID == id && strings.Contains((llm.Message{Content: block.Content}).Text(), text) {
					return true
				}
			}
		}
		return false
	}
	if !containsResult(provider.requests[1], "truncated", "[args_truncated]") ||
		!containsResult(provider.requests[4], "empty3", RepeatToolErrorMarker) {
		t.Fatal("diagnostics did not reach the model's following request")
	}
}

func TestCapturedToolDispatchRecordsInterruptedCallOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	release := make(chan struct{})
	lateClaim := make(chan bool, 1)
	base := tool.Build(tool.Spec{
		Name: "record_fact", Schema: obj(nil),
		Run: func(ctx context.Context, _ json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			cancel()
			<-release
			lateClaim <- ClaimToolUsage(ctx, tc)
			return tool.Errorf("interrupted"), nil
		},
	})
	previous := ToolCallObserver
	var recorded []ToolCallShortCircuit
	ToolCallObserver = func(call ToolCallShortCircuit) { recorded = append(recorded, call) }
	t.Cleanup(func() { ToolCallObserver = previous })
	provider := &dispatchProvider{turns: [][]llm.StreamEvent{dispatchTurn("call", base.Name(), "{}", "tool_use")}}
	_, _, _ = captureRun(ctx, agentcore.Options{
		Provider: provider, Tools: guardTools(ctx, "worker", []tool.CoreTool{base}),
		PermissionMode: permission.ModeBypass, DisableBackgroundTasks: true,
	}, "test", nil)
	close(release)
	select {
	case claimed := <-lateClaim:
		if claimed {
			t.Fatal("late wrapper claimed an already recorded call")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tool did not finish")
	}
	if len(recorded) != 1 || recorded[0].ErrorKind != "tool_interrupted" {
		t.Fatalf("interrupted call records: %+v", recorded)
	}
}

func TestCapturedToolDispatchRecordsCallWhenProviderStopsBeforeResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	lateClaim := make(chan bool, 1)
	base := tool.Build(tool.Spec{
		Name: "record_fact", Schema: obj(nil),
		Run: func(ctx context.Context, _ json.RawMessage, tc *tool.ToolContext) (tool.Result, error) {
			close(started)
			<-release
			lateClaim <- ClaimToolUsage(ctx, tc)
			return tool.Text("finished"), nil
		},
	})
	unavailable := errors.New("fixture stream interrupted")
	provider := captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		for _, event := range dispatchTurn("call", base.Name(), "{}", "tool_use") {
			if !yield(event, nil) {
				return
			}
		}
		select {
		case <-started:
			yield(llm.StreamEvent{}, unavailable)
		case <-ctx.Done():
			yield(llm.StreamEvent{}, ctx.Err())
		}
	}}
	previous := ToolCallObserver
	var recorded []ToolCallShortCircuit
	ToolCallObserver = func(call ToolCallShortCircuit) { recorded = append(recorded, call) }
	t.Cleanup(func() { ToolCallObserver = previous })
	_, _, err := captureRun(ctx, agentcore.Options{
		Provider: provider, Tools: guardTools(ctx, "worker", []tool.CoreTool{base}),
		PermissionMode: permission.ModeBypass, DisableBackgroundTasks: true,
	}, "test", nil)
	close(release)
	if !errors.Is(err, unavailable) {
		t.Fatalf("capture error: %v", err)
	}
	select {
	case claimed := <-lateClaim:
		if claimed {
			t.Fatal("late wrapper claimed an already recorded call")
		}
	case <-ctx.Done():
		t.Fatal("tool did not finish")
	}
	if len(recorded) != 1 || recorded[0].ErrorKind != "tool_interrupted" {
		t.Fatalf("interrupted call records: %+v", recorded)
	}
}

func TestCapturedToolDispatchKeepsDiagnosticsAfterResume(t *testing.T) {
	base := tool.Build(tool.Spec{
		Name: "record_fact", Schema: obj(map[string]any{"text": str("sample")}, "text"),
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			return tool.Text("saved"), nil
		},
	})
	ctx := t.Context()
	const sessionID = "truncated-test"
	const callID = "truncated-call"
	done := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	opts := agentcore.Options{
		Provider: &dispatchProvider{turns: [][]llm.StreamEvent{
			dispatchTurn(callID, base.Name(), "{\"text\":", "max_tokens"), done,
		}},
		Tools:      guardTools(ctx, "worker", []tool.CoreTool{base}),
		Transcript: transcript.NewStore(t.TempDir()), SessionID: sessionID,
		PermissionMode: permission.ModeBypass, DisableBackgroundTasks: true, MaxTurns: 4,
	}
	if _, _, err := captureRun(ctx, opts, "initial request", nil); err != nil {
		t.Fatal(err)
	}

	provider := &dispatchProvider{turns: [][]llm.StreamEvent{done}}
	opts.Provider = provider
	opts.Tools = guardTools(ctx, "worker", []tool.CoreTool{base})
	session := newCapturedSession(opts)
	defer session.Close()
	if err := session.Resume(sessionID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := captureRunSession(ctx, session, "follow-up request", nil); err != nil {
		t.Fatal(err)
	}

	var input, result string
	for _, msg := range provider.requests[0].Messages {
		for _, block := range msg.Content {
			switch {
			case block.Type == llm.BlockToolUse && block.ID == callID:
				input = string(block.Input)
			case block.Type == llm.BlockToolResult && block.ToolUseID == callID:
				result = blocksText(block.Content)
			}
		}
	}
	if input != "{}" || !strings.Contains(result, "[args_truncated]") {
		t.Fatalf("resumed tool history: input=%q result=%q", input, result)
	}
}

func TestCapturedToolDispatchPreservesPromptHooks(t *testing.T) {
	const extra = "context from submit hook"
	var started int
	hooks := hook.NewRegistry().
		On(hook.SessionStart, func(context.Context, hook.Event) hook.Result {
			started++
			return hook.Result{}
		}).
		On(hook.UserPromptSubmit, func(context.Context, hook.Event) hook.Result {
			return hook.Result{AdditionalContext: extra}
		})
	provider := &dispatchProvider{turns: [][]llm.StreamEvent{
		{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}},
	}}
	_, _, err := captureRun(t.Context(), agentcore.Options{
		Provider: provider, Hooks: hooks, Settlement: wrapupSettlement("worker"), DisableBackgroundTasks: true,
	}, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range provider.requests[0].Messages {
		if strings.Contains(msg.Text(), extra) && started == 1 {
			return
		}
	}
	t.Fatalf("session started %d times, or submit-hook context was lost", started)
}

func TestCapturedToolDispatchEnforcesSettlement(t *testing.T) {
	for _, nonStreaming := range []bool{false, true} {
		t.Run(fmt.Sprint(nonStreaming), func(t *testing.T) {
			var reads atomic.Int32
			read := tool.Build(tool.Spec{
				Name: "Read", Schema: obj(map[string]any{}),
				Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
					reads.Add(1)
					return tool.Text("read"), nil
				},
			})
			provider := &dispatchProvider{turns: [][]llm.StreamEvent{
				dispatchTurn("before", "Read", "{}", "tool_use"),
				dispatchTurn("hidden", "Read", "{}", "tool_use"),
				{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}},
			}}
			var denied bool
			_, _, err := captureRun(t.Context(), agentcore.Options{
				Provider: provider, Tools: []tool.CoreTool{read}, MaxTurns: 1, NonStreaming: nonStreaming,
				Settlement: wrapupSettlement("worker"), PermissionMode: permission.ModeBypass, DisableBackgroundTasks: true,
			}, "test", func(a db.Activity) {
				if a.Kind == "tool_result" && a.ToolUseID == "hidden" {
					denied = a.IsError && strings.Contains(a.Detail, wrapupDisabledMarker)
				}
			})
			if err != nil || !denied || reads.Load() != 1 {
				t.Fatalf("read count=%d denied=%v err=%v", reads.Load(), denied, err)
			}
		})
	}
}
