package db

import (
	"encoding/json"
	"testing"
)

// TestRefreshToolDefaultsPreservesUserConfig 钉住 refreshBuiltinToolSchemas 的前提：
// 一次性 schema 刷新只覆盖代码拥有的一半（description + schema），绝不能顺手把那行
// 的 agent 绑定 / 启停状态改掉——那是用户在页面上做的配置，刷一次就丢属于数据损失。
//
// 这条用例存在的原因：refreshBuiltinToolSchemas 是"SeedTool 首插入only"的补丁通道，
// 今后每次给编排工具加参数都会再跑一遍，所以它的边界必须被测试钉死。
func TestRefreshToolDefaultsPreservesUserConfig(t *testing.T) {
	d := openUsageDB(t)
	// 清理顺序很关键：t.Cleanup 是 LIFO。先注册 Close，它就最后执行——这样下面那条
	// 删行的 Cleanup 才连得上数据库。写成 `defer d.Close()` + `t.Cleanup(删行)` 的话，
	// Close 先跑，删行会静默失败，残留行会让下一次运行在固定 key 上撞主键。
	// （第 8 轮的 db/tool_usage_test.go 踩过一次同样的坑。）
	t.Cleanup(func() { _ = d.Close() })

	const (
		key       = "refresh_defaults_itest"
		customKey = "refresh_defaults_custom_itest"
	)
	purge := func() {
		_, _ = d.Exec(`DELETE FROM tools WHERE key IN ($1,$2)`, key, customKey)
	}
	purge() // 上一次（可能被中断的）运行留下的行先清掉
	t.Cleanup(purge)

	// 模拟"老库已 seed、用户又改过"的行：自定义描述、老 schema、只绑一个 agent、停用。
	if err := d.SeedTool(key, "老描述", json.RawMessage(`{"type":"object","properties":{"old":{"type":"string"}}}`),
		json.RawMessage(`["planner"]`)); err != nil {
		t.Fatal(err)
	}
	if err := d.UpdateTool(key, "用户改过的描述", json.RawMessage(`{"type":"object","properties":{"old":{"type":"string"}}}`),
		json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}

	// 代码侧新增了参数 → 走刷新通道。
	newSchema := json.RawMessage(`{"type":"object","properties":{"old":{"type":"string"},"limit":{"type":"integer"}},"required":["old"]}`)
	if err := d.RefreshToolDefaults(key, "代码新描述", newSchema); err != nil {
		t.Fatal(err)
	}

	got, err := d.GetTool(key)
	if err != nil || got == nil {
		t.Fatalf("读回工具行失败: %v %v", err, got)
	}
	if got.Description != "代码新描述" {
		t.Fatalf("描述应刷新为代码默认，实际 %q", got.Description)
	}
	var schema map[string]any
	if err := json.Unmarshal(got.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["limit"]; !ok {
		t.Fatalf("新参数 limit 应随刷新进入该行: %s", got.Schema)
	}
	if len(got.Agents) != 1 || got.Agents[0] != "worker" {
		t.Fatalf("agent 绑定是用户配置，刷新不得改动，实际 %v", got.Agents)
	}
	if got.Enabled {
		t.Fatal("启停状态是用户配置，刷新不得改动（应保持停用）")
	}

	// 自定义工具（system=false）没有代码真值：刷新必须是 no-op。
	if err := d.CreateCustomTool(&Tool{
		Key: customKey, Description: "自定义", Schema: json.RawMessage(`{"type":"object"}`),
		Kind: "http", Exec: json.RawMessage(`{"url":"http://127.0.0.1/x"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.RefreshToolDefaults(customKey, "不该生效", json.RawMessage(`{"type":"object","properties":{"x":{}}}`)); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTool(customKey)
	if err != nil || got == nil {
		t.Fatalf("读回自定义工具失败: %v %v", err, got)
	}
	if got.Description != "自定义" {
		t.Fatalf("自定义工具的描述不该被代码默认覆盖，实际 %q", got.Description)
	}
}
