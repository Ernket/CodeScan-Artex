package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

const wrapupDisabledMarker = "[wrapup_tool_disabled] "

type capturedSession struct {
	*agentcore.Session
	guard    *repeatGuard
	disabled []string
}

func newCapturedSession(opts agentcore.Options) *capturedSession {
	session := &capturedSession{}
	for _, tool := range opts.Tools {
		if guarded, ok := tool.(*guardedRepeat); ok {
			session.guard = guarded.g
			break
		}
	}
	if opts.Settlement != nil {
		session.disabled = slices.Clone(opts.Settlement.DisabledTools)
		if len(session.disabled) > 0 {
			opts.Hooks = wrapupHooks{HookRunner: opts.Hooks}
		}
	}

	stream, complete := opts.Deps.CallModel, opts.Deps.CallModelSync
	if opts.Provider != nil {
		if stream == nil {
			stream = opts.Provider.Stream
		}
		if complete == nil {
			complete = opts.Provider.Complete
		}
	}
	if stream != nil {
		opts.Deps.CallModel = func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			dispatch := toolDispatchFrom(ctx)
			if dispatch == nil {
				return stream(ctx, req)
			}
			dispatch.startTurn(req.Tools)
			return dispatch.trackStream(stream(ctx, toolHistoryForProvider(req)))
		}
	}
	if complete != nil {
		opts.Deps.CallModelSync = func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			dispatch := toolDispatchFrom(ctx)
			if dispatch == nil {
				return complete(ctx, req)
			}
			dispatch.startTurn(req.Tools)
			msg, stop, usage, err := complete(ctx, toolHistoryForProvider(req))
			if err == nil {
				dispatch.trackCompletion(&msg, stop)
			}
			return msg, stop, usage, err
		}
	}
	session.Session = agentcore.NewSession(opts)
	return session
}

type toolDispatchKey struct{}

type toolDispatch struct {
	mu           sync.Mutex
	guard        *repeatGuard
	agentKey     string
	run          RunInfo
	disabled     []string
	beforeWrapup map[string]bool
	settling     bool
	pending      map[string]*toolAttempt
	problems     map[string]*toolInputProblem
}

type toolAttempt struct {
	name     string
	args     json.RawMessage
	started  time.Time
	entered  bool
	recorded bool
}

type toolInputProblem struct {
	kind   string
	size   int
	digest string
}

func (p *toolInputProblem) message(name string) string {
	detail := "参数不是合法 JSON，请提交完整的参数对象"
	if p.kind == "args_truncated" {
		detail = "模型输出达到 token 上限，参数未写完。请缩短参数后重新提交这一次调用"
	}
	return fmt.Sprintf("[%s] %s：%s（%d 字节，摘要 %s）。", p.kind, name, detail, p.size, p.digest)
}

func toolDispatchFrom(ctx context.Context) *toolDispatch {
	dispatch, _ := ctx.Value(toolDispatchKey{}).(*toolDispatch)
	return dispatch
}

func (d *toolDispatch) startTurn(schemas []llm.ToolSchema) {
	if len(d.disabled) == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Norma removes these schemas when it enters settlement. Track only tools
	// advertised at the beginning so a deferred tool cannot trigger settlement.
	visible := make(map[string]bool, len(d.disabled))
	for _, schema := range schemas {
		if slices.Contains(d.disabled, schema.Name) {
			visible[schema.Name] = true
		}
	}
	if d.beforeWrapup == nil {
		d.beforeWrapup = visible
		return
	}
	for name := range d.beforeWrapup {
		if !visible[name] {
			d.settling = true
			return
		}
	}
}

type wrapupHooks struct{ harness.HookRunner }

func (h wrapupHooks) FireSessionStart(ctx context.Context) {
	if hooks, ok := h.HookRunner.(interface{ FireSessionStart(context.Context) }); ok {
		hooks.FireSessionStart(ctx)
	}
}

func (h wrapupHooks) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	if hooks, ok := h.HookRunner.(interface {
		FireUserPromptSubmit(context.Context, string) string
	}); ok {
		return hooks.FireUserPromptSubmit(ctx, prompt)
	}
	return ""
}

func (h wrapupHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if dispatch := toolDispatchFrom(ctx); dispatch != nil {
		dispatch.mu.Lock()
		disabled := dispatch.settling && slices.Contains(dispatch.disabled, name)
		dispatch.mu.Unlock()
		if disabled {
			return true, wrapupDisabledMarker + "收尾阶段已禁用 " + name + "，请完成写回或结束本轮。", nil
		}
	}
	if h.HookRunner != nil {
		return h.HookRunner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h wrapupHooks) PostToolUse(ctx context.Context, name string, input, output []byte, isError bool) {
	if h.HookRunner != nil {
		h.HookRunner.PostToolUse(ctx, name, input, output, isError)
	}
}

func (h wrapupHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.HookRunner != nil {
		return h.HookRunner.Stop(ctx, messages)
	}
	return false, nil, ""
}

func (d *toolDispatch) trackStream(stream iter.Seq2[llm.StreamEvent, error]) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var id string
		var args strings.Builder
		flush := func(stop string) bool {
			if id == "" {
				return true
			}
			input := args.String()
			if d.trackInput(id, []byte(input), stop) {
				input = "null"
			}
			id = ""
			args.Reset()
			return input == "" || yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: input}, nil)
		}
		for event, err := range stream {
			if err == nil && event.Type == llm.SEToolInputJSON && id != "" {
				args.WriteString(event.Text)
				continue
			}
			// Norma finalizes the current tool before processing the next event.
			if !flush(event.StopReason) {
				return
			}
			if event.Type == llm.SEToolUseStart {
				id = event.ToolID
			}
			d.noteStop(event.StopReason)
			if !yield(event, err) {
				return
			}
		}
		flush("")
	}
}

func (d *toolDispatch) trackCompletion(msg *llm.Message, stop string) {
	d.noteStop(stop)
	lastTool := -1
	for i, block := range msg.Content {
		if block.Type == llm.BlockToolUse {
			lastTool = i
		}
	}
	for i, block := range msg.Content {
		if block.Type != llm.BlockToolUse {
			continue
		}
		reason := ""
		if i == lastTool {
			reason = stop
		}
		if d.trackInput(block.ID, block.Input, reason) {
			// null stays serializable and fails the SDK's object-schema check.
			msg.Content[i].Input = json.RawMessage("null")
		}
	}
}

func (d *toolDispatch) trackInput(id string, input json.RawMessage, stop string) bool {
	if id == "" || json.Valid(input) || (stop != "max_tokens" && strings.TrimSpace(string(input)) == "") {
		return false
	}
	kind := "args_invalid_json"
	if stop == "max_tokens" {
		kind = "args_truncated"
	}
	d.mu.Lock()
	d.problems[id] = &toolInputProblem{kind: kind, size: len(input), digest: shortDigest(input)}
	d.mu.Unlock()
	return true
}

func (d *toolDispatch) noteStop(reason string) {
	if reason == "max_tokens" {
		log.Printf("[tools] agent=%s task=%d intent=%d session=%s stop_reason=%s",
			d.agentKey, d.run.TaskID, d.run.IntentID, d.run.SessionID, reason)
	}
}

func (d *toolDispatch) problem(id string) *toolInputProblem {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.problems[id]
}

func (d *toolDispatch) update(id string, apply func(*toolAttempt)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if attempt := d.pending[id]; attempt != nil {
		apply(attempt)
	}
}

func (d *toolDispatch) begin(use *llm.ContentBlock) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending[use.ID] = &toolAttempt{name: use.Name, args: use.Input, started: time.Now()}
	if problem := d.problems[use.ID]; problem != nil {
		return problem.message(use.Name)
	}
	return string(use.Input)
}

func (d *toolDispatch) finish() {
	d.mu.Lock()
	pending, problems := d.pending, d.problems
	d.pending, d.problems = nil, nil
	d.mu.Unlock()
	for id, attempt := range pending {
		if attempt.recorded {
			continue
		}
		call := ToolCallShortCircuit{
			AgentKey: d.agentKey, Run: d.run, Tool: attempt.name, Args: attempt.args, ErrorKind: "tool_interrupted",
		}
		if problem := problems[id]; problem != nil {
			call.ErrorKind, call.ArgsDigest = problem.kind, problem.digest
		}
		observeShortCircuit(call)
	}
}

func (d *toolDispatch) result(result *llm.ContentBlock, text string) string {
	id := result.ToolUseID
	d.mu.Lock()
	attempt, problem := d.pending[id], d.problems[id]
	delete(d.pending, id)
	delete(d.problems, id)
	d.mu.Unlock()
	if attempt == nil || attempt.recorded {
		return text
	}

	call := ToolCallShortCircuit{AgentKey: d.agentKey, Run: d.run, Tool: attempt.name, Args: attempt.args}
	if result.IsError && text == "tool execution interrupted" {
		call.ErrorKind = "tool_interrupted"
		observeShortCircuit(call)
		return text
	}
	if result.IsError {
		call.ErrorKind = "tool_error"
	}
	if attempt.entered || !result.IsError {
		call.LatencyMS = int(time.Since(attempt.started).Milliseconds())
	} else {
		kind, count := classifyDispatchFailure(text, attempt.args)
		call.ErrorKind = kind
		digest := shortDigest(attempt.args)
		original := text
		if problem != nil {
			call.ErrorKind, call.ArgsDigest = problem.kind, problem.digest
			digest, text, count = problem.digest, problem.message(attempt.name), true
			if problem.kind == "args_truncated" {
				// Retries may produce different prefixes of the same unfinished call.
				digest = problem.kind
			}
		}
		if d.guard != nil && count {
			if blocked, guidance := d.guard.beforeDigest(attempt.name, digest); blocked {
				call.ErrorKind, text = ErrorKindRepeatedTool, guidance
			} else if tripped, guidance := d.guard.afterDigest(attempt.name, digest, true); tripped {
				text += "\n\n" + guidance
			}
		}
		if text != original && len(result.Content) == 1 && result.Content[0].Type == llm.BlockText {
			// Norma v0.4.3 emits a shallow copy of the result before recording it.
			// Update its text block so the transcript and model receive the same result.
			result.Content[0].Text = text
		}
	}
	observeShortCircuit(call)
	return text
}

func classifyDispatchFailure(text string, input json.RawMessage) (kind string, count bool) {
	switch {
	case strings.HasPrefix(text, "Error: invalid tool input:"):
		switch strings.TrimSpace(string(input)) {
		case "", "null", "{}":
			return "args_empty", true
		}
		return "schema_invalid", true
	case strings.HasPrefix(text, "Error: unknown tool "):
		return "unknown_tool", true
	case strings.HasPrefix(text, "Tool call was not permitted:"):
		return "permission_denied", false
	case strings.HasPrefix(text, "Blocked by hook: "+wrapupDisabledMarker):
		return "wrapup_disabled", false
	case strings.HasPrefix(text, "Blocked by hook:"):
		return "hook_blocked", false
	default:
		return "tool_error", false
	}
}

func toolHistoryForProvider(req llm.CompletionRequest) llm.CompletionRequest {
	copied := false
	for i, message := range req.Messages {
		var content []llm.ContentBlock
		for j, block := range message.Content {
			if block.Type != llm.BlockToolUse || string(block.Input) != "null" {
				continue
			}
			if content == nil {
				content = slices.Clone(message.Content)
			}
			// Providers expect an object even for a rejected tool call in history.
			block.Input = json.RawMessage("{}")
			content[j] = block
		}
		if content != nil {
			if !copied {
				req.Messages = slices.Clone(req.Messages)
				copied = true
			}
			req.Messages[i].Content = content
		}
	}
	return req
}
