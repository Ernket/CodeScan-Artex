package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/sourcehistory"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRangeModeUsesOnlyScopedToolsAndRejectsMissingMaterial(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tasks", "42", sourcehistory.Dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(sourcehistory.Manifest{Mode: sourcehistory.RangeMode, RangeCoverage: &sourcehistory.RangeCoverage{}})
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	task := &ToolSet{taskID: 42}
	base := append(CodeAuditTools(), fakeTool("report_finding"), fakeTool("Skill"), fakeTool("mcp__filesystem__read"), fakeTool("ensure_dependency_source"))
	oldAugment := ToolAugment
	t.Cleanup(func() { ToolAugment = oldAugment })
	ToolAugment = func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		t.Fatal("range mode must not initialize augmenters")
		return nil, DeferredInfo{}, nil
	}
	ctx := withSourceHistory(t.Context(), task.useSourceHistory(root), task)
	tools, _, cleanup := AugmentTools(ctx, "worker", base)
	defer cleanup()
	names := toolNames(tools)
	if strings.Join(names, ",") != "report_finding,history_range_scope,history_range_changes,history_range_context" {
		t.Fatalf("unexpected scoped tool set: %v", names)
	}
	var reportFinding actool.CoreTool
	for _, tool := range tools {
		if tool.Name() == "report_finding" {
			reportFinding = tool
			break
		}
	}
	if reportFinding == nil {
		t.Fatal("range mode must expose report_finding")
	}
	schema := reportFinding.InputSchema()
	properties, ok := schema["properties"].(map[string]any)
	if !ok || properties["vulnclass"] == nil || properties["vuln_class"] != nil {
		t.Fatalf("range finding schema must use vulnclass: %+v", schema)
	}
	required, ok := schema["required"].([]any)
	if !ok {
		t.Fatalf("range finding schema has no required fields: %+v", schema)
	}
	hasVulnClass := false
	for _, field := range required {
		if field == "vulnclass" {
			hasVulnClass = true
		}
		if field == "vuln_class" {
			t.Fatalf("range finding schema requires the unsupported vuln_class field: %+v", required)
		}
	}
	if !hasVulnClass {
		t.Fatalf("range finding schema must require vulnclass: %+v", required)
	}
	if _, _, err := task.verifyRangeFinding(&sourcehistory.Impact{Introduced: &sourcehistory.Location{}}); err == nil {
		t.Fatal("missing range material must reject findings rather than fall back")
	}
	// 区间审计没有资产锚点，但报文必须仍然可提交：否则详情页「原始数据包」永远是空的。
	packets, ok := properties["retest_packets"].(map[string]any)
	if !ok {
		t.Fatalf("range finding schema must keep retest_packets: %+v", properties)
	}
	items, _ := packets["items"].(map[string]any)
	if items == nil {
		t.Fatalf("retest_packets must describe its item shape: %+v", packets)
	}
	if required, _ := items["required"].([]any); len(required) > 0 {
		for _, field := range required {
			if field == "asset_id" {
				t.Fatalf("range findings have no anchored asset; asset_id must not be required: %+v", required)
			}
		}
	}
}

func TestSourceHistoryKeepsRetestPackets(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"vulnclass":      map[string]any{"type": "string"},
			"retest_packets": RetestPacketSchema(),
		},
		"required": []any{"vulnclass"},
	}
	tool := actool.Build(actool.Spec{
		Name:   "report_finding",
		Schema: schema,
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Result{}, nil
		},
	})
	ctx := withSourceHistory(t.Context(), "history audit", &ToolSet{})
	tools := sourceHistoryTools(ctx, []actool.CoreTool{tool})
	if len(tools) != 1 {
		t.Fatalf("unexpected tool count: %d", len(tools))
	}
	props, _ := tools[0].InputSchema()["properties"].(map[string]any)
	if props["history_impact"] == nil {
		t.Fatal("history audit report_finding must expose history_impact")
	}
	packets, _ := props["retest_packets"].(map[string]any)
	if packets == nil {
		t.Fatal("history audit must keep retest_packets so the detail page can show a PoC packet")
	}
	items, _ := packets["items"].(map[string]any)
	if required, _ := items["required"].([]any); len(required) > 0 {
		for _, field := range required {
			if field == "asset_id" {
				t.Fatalf("history findings may have no anchored asset; asset_id must not be required: %+v", required)
			}
		}
	}
}

func TestRangeScopeAdvertisesGroupSymbols(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "tasks", "42", sourcehistory.Dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	tip := strings.Repeat("c", 40)
	manifest, _ := json.Marshal(sourcehistory.Manifest{Mode: sourcehistory.RangeMode, Tip: tip, RangeCoverage: &sourcehistory.RangeCoverage{}})
	bundle, _ := json.Marshal(sourcehistory.RangeBundle{Groups: []sourcehistory.RangeGroup{{Path: "urls.py", Changes: []sourcehistory.RangeChange{{SHA: tip, Path: "urls.py", Hunks: []sourcehistory.RangeHunk{{Lines: []sourcehistory.RangeLine{
		{After: 1, Text: "    path('x/', views.foo_view),"},
		{After: 2, Text: "    order = models.CharField(max_length=4)"},
	}}}}}}}})
	for name, data := range map[string][]byte{"manifest.json": manifest, sourcehistory.RangeFile: bundle} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	task := &ToolSet{taskID: 42}
	task.useSourceHistory(root)
	var scope actool.CoreTool
	for _, tool := range task.rangeTools() {
		if tool.Name() == "history_range_scope" {
			scope = tool
		}
	}
	if scope == nil {
		t.Fatal("history_range_scope missing from the range tool set")
	}
	result, err := scope.Call(context.Background(), json.RawMessage(`{"offset":0}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("scope failed: %v %+v", err, result)
	}
	var payload struct {
		Groups []struct {
			Path    string   `json:"path"`
			Symbols []string `json:"symbols"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(result.Content[0].Text), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Groups) != 1 || payload.Groups[0].Path != "urls.py" || strings.Join(payload.Groups[0].Symbols, ",") != "foo_view" {
		t.Fatalf("scope must advertise the group's usable symbols: %+v", payload.Groups)
	}
}

func TestWorkerRangeSystemDropsWholeRepoInstructions(t *testing.T) {
	full := workerSystem("", "", "/data", "/data/tasks/1/i1")
	rangePrompt := workerRangeSystem()
	if !strings.Contains(full, "LS ../source") {
		t.Fatal("default worker prompt no longer describes the whole-repo workflow")
	}
	if strings.Contains(rangePrompt, "LS ../source") || strings.Contains(rangePrompt, "../sourceref") {
		t.Fatal("range prompt still points the model at tools the range whitelist removed")
	}
	for _, want := range []string{"history_range_scope", "history_range_changes", "history_range_context", "unknown_tool"} {
		if !strings.Contains(rangePrompt, want) {
			t.Fatalf("range prompt is missing %q", want)
		}
	}
}
