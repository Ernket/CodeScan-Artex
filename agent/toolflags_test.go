package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// rawTool builds a tool that opts out of schema validation. The opt-out is
// discovered by norma's harness with a type assertion, which is exactly what the
// decorators used to break.
func rawTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:     name,
		Schema:   map[string]any{"type": "object", "properties": map[string]any{}},
		RawInput: true,
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func plainTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:   name,
		Schema: map[string]any{"type": "object", "properties": map[string]any{}},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

// TestAcceptsRawInputWithoutDecoration is the control: the opt-out must be visible
// on the bare tool, otherwise the rest of these tests prove nothing.
func TestAcceptsRawInputWithoutDecoration(t *testing.T) {
	if !AcceptsRawInput(rawTool("raw")) {
		t.Fatal("bare tool with RawInput:true must report true")
	}
	if AcceptsRawInput(plainTool("plain")) {
		t.Fatal("tool without RawInput must report false")
	}
}

// TestDecoratorsPreserveAcceptsRawInput pins the actual regression this round fixes:
// every wrapper in this platform (DecorateTool / guardPanic / meterTool /
// meterSkillTool) embeds actool.CoreTool, and Go does NOT promote methods outside
// that interface — so each one has to forward the flag explicitly or a tool's
// RawInput silently dies in production while still "passing" a direct-call test.
//
// If someone adds another wrapper later, add it here; an unlisted wrapper that
// forgets AcceptsRawInput is indistinguishable from this bug.
func TestDecoratorsPreserveAcceptsRawInput(t *testing.T) {
	base := rawTool("report_finding")

	// 1) schema override wrapper (agent/toolcatalog.go)
	decorated := DecorateTool(base, "edited description", base.InputSchema())
	if !AcceptsRawInput(decorated) {
		t.Fatal("DecorateTool dropped AcceptsRawInput")
	}

	// 2) panic guard (agent/assembly.go) — applied LAST in production, so it is the
	//    outermost wrapper and must forward too.
	guarded := guardPanic(decorated)
	if !AcceptsRawInput(guarded) {
		t.Fatal("guardPanic dropped AcceptsRawInput")
	}

	// 3) production order, both layers: decorated inside, guarded outside.
	if !AcceptsRawInput(guardPanic(DecorateTool(base, "", nil))) {
		t.Fatal("decorate+guard chain dropped AcceptsRawInput")
	}

	// A plain tool stays false through the same chain (no accidental always-true).
	if AcceptsRawInput(guardPanic(DecorateTool(plainTool("record_fact"), "", nil))) {
		t.Fatal("chain reported true for a tool that never opted out")
	}
}
