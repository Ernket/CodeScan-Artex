package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// seedSchemaFor fetches a real built-in tool schema from the code seeds, marshals it
// through JSON and back (exactly what the admin UI does: it structuredClones the
// schema it received from GET /api/tools and posts the clone back), and returns the
// map. Using the real seed is the point: a hand-written fixture can't prove the guard
// accepts the shapes the code actually declares ([]string required, nested items,
// enums, …).
func seedSchemaFor(t *testing.T, key string) map[string]any {
	t.Helper()
	code, ok := builtinSeedSchema(key)
	if !ok {
		t.Fatalf("%s has no code seed", key)
	}
	raw, err := json.Marshal(code)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	roundTripped, err := decodeToolSchema(raw)
	if err != nil {
		t.Fatalf("decode round-tripped seed: %v", err)
	}
	return roundTripped
}

// TestGuardToolSchemaAcceptsUnchangedRoundTrip is the anti-regression test for the
// real UI path: the editor only rewrites per-param description/default and posts the
// whole schema back. If the guard rejected that, the tools page would be unusable.
func TestGuardToolSchemaAcceptsUnchangedRoundTrip(t *testing.T) {
	for _, key := range []string{"report_finding", "insert_assets", "record_fact", "prove_goal", "add_intent"} {
		code, ok := builtinSeedSchema(key)
		if !ok {
			t.Fatalf("%s has no code seed", key)
		}
		edited := seedSchemaFor(t, key)
		if err := guardToolSchema(code, edited); err != nil {
			t.Fatalf("%s: unchanged schema must be accepted, got %v", key, err)
		}
	}
}

// TestGuardToolSchemaAllowsDescriptionAndDefaultEdits: the editable half must stay
// editable, including a default added where the code declared none.
func TestGuardToolSchemaAllowsDescriptionAndDefaultEdits(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "list_facts")
	edited := seedSchemaFor(t, "list_facts")

	props := edited["properties"].(map[string]any)
	limit := props["limit"].(map[string]any)
	limit["description"] = "自定义说明：默认 20"
	limit["default"] = 50

	if err := guardToolSchema(code, edited); err != nil {
		t.Fatalf("description/default edits must be allowed, got %v", err)
	}
}

// TestGuardToolSchemaRejectsDroppedRequired is the highest-value case: dropping a
// required field is exactly what turns "the model gets an error it can learn from"
// into "the tool runs with a zero value".
func TestGuardToolSchemaRejectsDroppedRequired(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "report_finding")
	edited := seedSchemaFor(t, "report_finding")

	var kept []any
	for _, r := range edited["required"].([]any) {
		if r != "evidence" {
			kept = append(kept, r)
		}
	}
	edited["required"] = kept

	err := guardToolSchema(code, edited)
	if err == nil || !strings.Contains(err.Error(), "evidence") {
		t.Fatalf("dropping a required field must be rejected naming it, got %v", err)
	}
}

// TestGuardToolSchemaRejectsTypeChange: retyping a property changes what the harness
// accepts without touching required, so it needs its own check.
func TestGuardToolSchemaRejectsTypeChange(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "report_finding")
	edited := seedSchemaFor(t, "report_finding")

	props := edited["properties"].(map[string]any)
	sev := props["severity"].(map[string]any)
	sev["type"] = "integer"

	err := guardToolSchema(code, edited)
	if err == nil || !strings.Contains(err.Error(), "severity") {
		t.Fatalf("type change must be rejected naming the param, got %v", err)
	}
}

// TestGuardToolSchemaRejectsDroppedProperty: deleting a parameter is looser than it
// looks — the model simply stops being told the parameter exists.
func TestGuardToolSchemaRejectsDroppedProperty(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "report_finding")
	edited := seedSchemaFor(t, "report_finding")

	props := edited["properties"].(map[string]any)
	delete(props, "vulnclass")

	err := guardToolSchema(code, edited)
	if err == nil || !strings.Contains(err.Error(), "vulnclass") {
		t.Fatalf("dropping a property must be rejected naming it, got %v", err)
	}
}

// TestGuardToolSchemaRejectsNestedChanges walks into items/properties: the deepest
// contract (an array element's field type) is the easiest one to loosen by accident.
func TestGuardToolSchemaRejectsNestedChanges(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "report_finding")
	edited := seedSchemaFor(t, "report_finding")

	props := edited["properties"].(map[string]any)
	assetIDs := props["asset_ids"].(map[string]any)
	items := assetIDs["items"].(map[string]any)
	items["type"] = "string"

	err := guardToolSchema(code, edited)
	if err == nil || !strings.Contains(err.Error(), "asset_ids") {
		t.Fatalf("nested type change must be rejected with a path, got %v", err)
	}
}

// TestGuardToolSchemaRejectsEnumChange: the role enum on traffic_refs decides which
// evidence roles the model may submit; widening it silently accepts junk roles.
func TestGuardToolSchemaRejectsEnumChange(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "report_finding")
	edited := seedSchemaFor(t, "report_finding")

	props := edited["properties"].(map[string]any)
	refs := props["traffic_refs"].(map[string]any)
	items := refs["items"].(map[string]any)
	itemProps := items["properties"].(map[string]any)
	role := itemProps["role"].(map[string]any)
	role["enum"] = append(role["enum"].([]any), "anything")

	err := guardToolSchema(code, edited)
	if err == nil || !strings.Contains(err.Error(), "role") {
		t.Fatalf("enum change must be rejected naming the param, got %v", err)
	}
}

// TestGuardToolSchemaRejectsEmpty: an empty schema is the quietest way to disable
// validation entirely (ValidateInput returns early when the schema is nil/empty).
func TestGuardToolSchemaRejectsEmpty(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "record_fact")
	if err := guardToolSchema(code, map[string]any{}); err == nil {
		t.Fatal("empty edited schema must be rejected")
	}
	if err := guardToolSchema(code, nil); err == nil {
		t.Fatal("nil edited schema must be rejected")
	}
}

// TestGuardToolSchemaAllowsAddedProperty: adding a parameter (and even requiring it)
// tightens the contract, which is an admin's prerogative.
func TestGuardToolSchemaAllowsAddedProperty(t *testing.T) {
	code := builtinSeedSchemaForTest(t, "record_fact")
	edited := seedSchemaFor(t, "record_fact")

	props := edited["properties"].(map[string]any)
	props["operator_note"] = map[string]any{"type": "string", "description": "备注"}
	// record_fact declares no required list at all (obj() with no required args), so
	// build one instead of assuming it exists.
	if _, ok := edited["required"]; !ok {
		edited["required"] = []any{}
	}
	edited["required"] = append(edited["required"].([]any), "operator_note")

	if err := guardToolSchema(code, edited); err != nil {
		t.Fatalf("adding a property must be allowed, got %v", err)
	}
}

// TestGuardToolSchemaSkipsUnknownTool: custom/MCP tools have no code reference, so
// there is nothing to compare against and the guard must not invent a policy.
func TestGuardToolSchemaSkipsUnknownTool(t *testing.T) {
	if _, ok := builtinSeedSchema("my_custom_http_tool"); ok {
		t.Fatal("test assumes this key is not a builtin")
	}
	if err := guardToolSchema(nil, map[string]any{"type": "object"}); err != nil {
		t.Fatalf("guard must be a no-op without a code schema, got %v", err)
	}
}

func builtinSeedSchemaForTest(t *testing.T, key string) map[string]any {
	t.Helper()
	code, ok := builtinSeedSchema(key)
	if !ok {
		t.Fatalf("%s has no code seed", key)
	}
	return code
}

// TestSeedSchemaRegistrationCoversHostTools: 第二类种子（编排/平台/复测工具）必须能从
// 代码构造出来并登记给闸门。它们不在 agent.BuiltinToolSeeds() 里——这正是改造初期闸门
// 对它们整段跳过的原因。
func TestSeedSchemaRegistrationCoversHostTools(t *testing.T) {
	builtin := map[string]bool{}
	for _, sd := range agent.BuiltinToolSeeds() {
		builtin[sd.Key] = true
	}
	// 只构造宿主工具，不起 Server、不连库：orchestrationTools/platformTools/findingRetestTools
	// 都是纯构造函数（闭包引用 s，构造期不解引用）。
	s := &Server{}
	seeds := s.hostToolSeeds()
	registerHostToolSchemas(seeds)
	if hostToolSchemaCount() == 0 {
		t.Fatal("宿主工具的 schema 一条都没登记进闸门种子表")
	}

	var hostOnly []string
	for _, seed := range seeds {
		if key := seed.Key; !builtin[key] {
			hostOnly = append(hostOnly, key)
		}
	}
	if len(hostOnly) == 0 {
		t.Fatal("测试前提不成立：宿主工具全部已在 agent.BuiltinToolSeeds() 里")
	}
	for _, key := range hostOnly {
		code, ok := builtinSeedSchema(key)
		if !ok || len(code) == 0 {
			t.Fatalf("%s 未登记到闸门种子表（宿主工具也必须受闸门约束）", key)
		}
		// 登记之后，删必填必须被拦下——这是这条登记存在的全部意义。
		edited := seedSchemaFor(t, key)
		if req, _ := edited["required"].([]any); len(req) > 0 {
			dropped := req[0].(string)
			edited["required"] = append([]any{}, req[1:]...)
			err := guardToolSchema(code, edited)
			if err == nil || !strings.Contains(err.Error(), dropped) {
				t.Fatalf("%s: 删必填 %q 必须被拦下并点名，得到 %v", key, dropped, err)
			}
		}
	}
}

// TestListToolsExposesUsageOutcomes pins the API contract the tools page consumes:
// 每个工具卡上的「调用 / 失败 / 均耗」直接取自 GET /api/tools。这条用例钉两件事：
//  1. 有账本行的工具必须带上 errors / avg_latency_ms（页面才有"失败 n 次 / 均耗 x ms"）；
//  2. 只有归档聚合、没有本库 outcome 数据的工具**不能**带这两个字段——否则页面会把
//     "不知道"显示成"0 次失败"，把统计口径说成一句假话。
func TestListToolsExposesUsageOutcomes(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping tools usage API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping tools usage API test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok := testAdminToken(t, s)

	const key = "record_fact"
	const uncatalogued = "test_uncatalogued_read"
	purge := func() { _, _ = m.pg.Exec(`DELETE FROM tool_usage WHERE tool_key IN ($1,$2)`, key, uncatalogued) }
	purge()
	t.Cleanup(purge)
	if err := m.pg.InsertToolUsage(&db.ToolUsage{ToolKey: key, AgentKey: "worker", Status: "error", ErrorKind: "panic"}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.InsertToolUsage(&db.ToolUsage{ToolKey: key, AgentKey: "worker", Status: "ok", LatencyMs: 20}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.InsertToolUsage(&db.ToolUsage{ToolKey: key, AgentKey: "worker"}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.InsertToolUsage(&db.ToolUsage{ToolKey: uncatalogued, AgentKey: "worker", Status: "error", ErrorKind: "schema_invalid"}); err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest("GET", "/api/tools", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("GET tools: %d %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Tools        []map[string]any            `json:"tools"`
		Uncatalogued map[string]db.ToolUsageStat `json:"uncatalogued_usage"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	byKey := map[string]map[string]any{}
	for _, row := range payload.Tools {
		if k, _ := row["key"].(string); k != "" {
			byKey[k] = row
		}
	}
	row, ok := byKey[key]
	if !ok {
		t.Fatalf("工具表里没有 %s", key)
	}
	if calls, _ := row["calls"].(float64); calls != 3 || row["outcome_calls"] != float64(2) {
		t.Fatalf("%s counts: calls=%v with outcome=%v, want 3 and 2", key, row["calls"], row["outcome_calls"])
	}
	if usage := payload.Uncatalogued[uncatalogued]; usage.Calls != 1 || usage.OutcomeCalls != 1 || usage.Errors != 1 {
		t.Fatalf("uncatalogued usage: %+v", usage)
	}
	if errs, ok := row["errors"].(float64); !ok || errs != 1 {
		t.Fatalf("%s errors=%v want 1（2 次调用里 1 次 panic）", key, row["errors"])
	}
	// 均耗只算 latency>0 的调用：熔断/panic 那两行不参与（这次 panic 行的 latency=0）。
	if avg, ok := row["avg_latency_ms"].(float64); !ok || avg != 20 {
		t.Fatalf("%s avg_latency_ms=%v want 20", key, row["avg_latency_ms"])
	}

	// 找一个账本里完全没有行的工具 → 两个字段必须缺席（页面显示 —）。
	var fresh string
	if err := m.pg.QueryRow(`
SELECT t.key FROM tools t
LEFT JOIN tool_usage u ON u.tool_key = t.key
WHERE u.tool_key IS NULL
ORDER BY t.key LIMIT 1`).Scan(&fresh); err != nil {
		t.Skipf("工具表里没有「零调用」的工具，跳过空值断言: %v", err)
	}
	freshRow, ok := byKey[fresh]
	if !ok {
		t.Fatalf("工具表里没有 %s", fresh)
	}
	if _, has := freshRow["errors"]; has {
		t.Fatalf("%s 没有账本数据，不应该带 errors 字段（页面会显示成 0 次失败）", fresh)
	}
	if _, has := freshRow["avg_latency_ms"]; has {
		t.Fatalf("%s 没有账本数据，不应该带 avg_latency_ms 字段", fresh)
	}
}

func TestRepairStoredToolSchemaPreservesSettings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v)", err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	td := t.TempDir()
	s := New(t.Context(), m, td, td, td)
	const key = "pause_task"
	original, err := m.pg.GetTool(key)
	if err != nil || original == nil {
		t.Fatalf("get original: %v", err)
	}
	t.Cleanup(func() {
		if err := m.pg.UpdateTool(key, original.Description, original.Schema, testToolBindings(t, original.Agents), original.Enabled); err != nil {
			t.Errorf("restore original: %v", err)
		}
	})
	schema := json.RawMessage(`{"type":"object","properties":{"task_id":{"type":"string","description":"custom label","default":"12"}}}`)
	bindings := json.RawMessage(`["mainagent"]`)
	if err := m.pg.UpdateTool(key, "local description", schema, bindings, false); err != nil {
		t.Fatal(err)
	}
	s.repairStoredToolSchemas()
	repaired, err := m.pg.GetTool(key)
	if err != nil || repaired == nil {
		t.Fatalf("get repaired: %v", err)
	}
	decoded, err := decodeToolSchema(repaired.Schema)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := builtinSeedSchema(key)
	if err := guardToolSchema(code, decoded); err != nil {
		t.Fatal(err)
	}
	taskID := decoded["properties"].(map[string]any)["task_id"].(map[string]any)
	if repaired.Enabled || repaired.Description != "local description" ||
		string(testToolBindings(t, repaired.Agents)) != string(bindings) ||
		taskID["description"] != "custom label" || taskID["default"] != "12" {
		t.Fatalf("repair changed user settings: %+v", repaired)
	}
}

func testToolBindings(t *testing.T, agents []string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(agents)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestHostToolsRejectInvalidArguments(t *testing.T) {
	s := &Server{}
	for _, entry := range append(s.orchestrationTools(), s.platformTools()...) {
		props, _ := entry.InputSchema()["properties"].(map[string]any)
		if len(props) == 0 {
			continue
		}
		t.Run(entry.Name(), func(t *testing.T) {
			result, err := entry.Call(t.Context(), json.RawMessage("{"), nil)
			kind, recognized := agent.ParseArgsErrorText(result.Flatten())
			if err != nil || !result.IsError || !recognized || kind != agent.ArgsInvalidJSON {
				t.Fatalf("invalid arguments: kind=%q error=%v result=%q", kind, err, result.Flatten())
			}
		})
	}
}

func TestRestoreSchemaNodePreservesOnlyCompatibleDefaultsOnTypeChange(t *testing.T) {
	code := map[string]any{"type": "integer"}
	for _, tc := range []struct {
		name  string
		value any
		keep  bool
	}{
		{"invalid string default", "30", false},
		{"valid numeric default", float64(30), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := map[string]any{"type": "string", "default": tc.value, "description": "custom"}
			restoreSchemaNode(code, stored)
			if value, exists := stored["default"]; exists != tc.keep || (exists && value != tc.value) {
				t.Fatalf("default after repair: %+v", stored)
			}
			if stored["type"] != "integer" || stored["description"] != "custom" {
				t.Fatalf("schema after repair: %+v", stored)
			}
		})
	}
}

// TestPutToolSchemaGuardCoversHostTools 是这条缺陷的 handler 级回归用例：编排工具
// （spawn_task / pause_task / update_finding_report …）同样有 tools 行、同样能被
// PUT /api/tools/{key} 修改，运行时用的也是 DB 里的那份 schema。闸门对它们跳过，就等于
// "页面上删掉一个 required，运行时的 ValidateInput 静默放宽"，与内置工具毫无区别。
func TestPutToolSchemaGuardCoversHostTools(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping tool schema guard API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping tool schema guard API test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	h := s.Handler()
	tok := testAdminToken(t, s)

	do := func(method, path string, body any) (int, map[string]any) {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := do("GET", "/api/tools", nil)
	if code != 200 {
		t.Fatalf("GET tools: %d (%v)", code, out)
	}
	rows := map[string]map[string]any{}
	if list, _ := out["tools"].([]any); list != nil {
		for _, e := range list {
			row, _ := e.(map[string]any)
			if k, _ := row["key"].(string); k != "" {
				rows[k] = row
			}
		}
	}
	for _, key := range []string{"spawn_task", "pause_task", "update_finding_report", "ensure_dependency_source"} {
		row, ok := rows[key]
		if !ok {
			t.Fatalf("%s 应有 tools 行", key)
		}
		schema, _ := row["schema"].(map[string]any)
		if len(schema) == 0 {
			t.Fatalf("%s 的 schema 为空，测试前提不成立", key)
		}
		req, _ := schema["required"].([]any)
		if len(req) == 0 {
			t.Fatalf("%s 的代码 schema 应有 required，测试前提不成立", key)
		}
		dropped := req[0].(string)

		// 深拷贝后再改宽：row["schema"] 必须保持原样，下面的对照用例要用它。
		rawSchema, _ := json.Marshal(schema)
		var edited map[string]any
		if err := json.Unmarshal(rawSchema, &edited); err != nil {
			t.Fatalf("%s: clone schema: %v", key, err)
		}
		edited["required"] = append([]any{}, req[1:]...)

		code, out = do("PUT", "/api/tools/"+key, map[string]any{
			"description": row["description"],
			"schema":      edited,
			"agents":      row["agents"],
			"enabled":     row["enabled"],
		})
		if code != 400 {
			t.Fatalf("%s: 删必填应返回 400，得到 %d (%v)", key, code, out)
		}
		msg, _ := out["error"].(string)
		if !strings.Contains(msg, dropped) {
			t.Fatalf("%s: 报错应点名被删的必填 %q，得到 %q", key, dropped, msg)
		}
		if strings.Contains(msg, `""`) {
			t.Fatalf("%s: 报错里的参数名被重复加了引号：%q", key, msg)
		}

		// 对照：原样提交（schema 未被改宽）必须通过，否则工具页对这类工具不可用。
		code, out = do("PUT", "/api/tools/"+key, map[string]any{
			"description": row["description"],
			"schema":      schema,
			"agents":      row["agents"],
			"enabled":     row["enabled"],
		})
		if code != 200 {
			t.Fatalf("%s: 未改宽的 schema 应被接受，得到 %d (%v)", key, code, out)
		}
	}
	for _, key := range []string{"list_dependencies", "ensure_dependency_source"} {
		code, out = do("POST", "/api/tools/"+key+"/reset", nil)
		if code != 200 {
			t.Fatalf("%s reset: %d (%v)", key, code, out)
		}
		tool, err := m.pg.GetTool(key)
		if err != nil || tool == nil || !tool.Enabled || strings.Join(tool.Agents, ",") != "planner,worker" {
			t.Fatalf("%s should reset to planner/worker bindings: %+v (%v)", key, tool, err)
		}
	}

	const customKey = "test_schema_guard_custom_boundary"
	if err := m.pg.CreateCustomTool(&db.Tool{Key: customKey, Kind: "http", Enabled: true,
		Schema: json.RawMessage(`{"type":"object","properties":{"sample":{"type":"string"}}}`),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteCustomTool(customKey) })
	code, out = do("PUT", "/api/tools/"+customKey, map[string]any{"schema": map[string]any{}})
	if code != 400 {
		t.Fatalf("built-in update must reject custom tools: %d (%v)", code, out)
	}
}
