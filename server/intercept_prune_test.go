package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// TestPruneContentInterceptTools covers the migration that actually makes the fix land on
// an existing database.
//
// Changing intercept.defaultEnabledTools is not enough: loadLocked prefers the PERSISTED
// intercept_enabled_tools list, so a DB seeded before the change keeps gating Write/Edit/
// MultiEdit and an audit note mentioning "DROP TABLE" still gets denied. pruneContent
// InterceptTools is the only code that repairs those rows — and it had zero tests, so a
// regression there would be invisible (the unit test on the default list still passes).
func TestPruneContentInterceptTools(t *testing.T) {
	d := testDBForServer(t)
	ic := intercept.New(d)
	// 模拟老库：默认集合 + 用户自己加的一个自定义工具名。
	seeded := []string{"Bash", "WebFetch", "web_search", "shell_open", "shell_send", "Write", "Edit", "MultiEdit", "MyCustomTool"}
	if err := ic.SetEnabledTools(seeded); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := d.GetSetting("intercept_prune_content_tools_v1"); ok {
		// 该用例要复现"迁移尚未执行过"，先清掉 flag 与可能的旧痕迹。
		_ = v
		_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_prune_content_tools_v1'`)
	}
	s := &Server{m: &Manager{pg: d, interceptor: ic}}

	s.pruneContentInterceptTools()

	got, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, n := range got {
		set[n] = true
	}
	for _, banned := range []string{"Write", "Edit", "MultiEdit"} {
		if set[banned] {
			t.Errorf("%s 仍留在拦截集合里：老库的自锁没有解除", banned)
		}
	}
	if !set["Bash"] {
		t.Error("执行类工具被误删：拦截层等于失效")
	}
	if !set["MyCustomTool"] {
		t.Error("用户自定义工具被误删：迁移只能摘内容型工具，不能清空用户配置")
	}

	// 幂等：第二次调用不应再改动任何东西。
	if err := s.m.pg.SetSetting("intercept_prune_content_tools_v1", "true"); err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(got)
	s.pruneContentInterceptTools()
	after, _ := json.Marshal(func() []string { v, _ := ic.GetEnabledTools(); return v }())
	if string(before) != string(after) {
		t.Fatalf("prune 不幂等: before=%s after=%s", before, after)
	}
}

// TestPruneContentInterceptToolsNoSettingIsNoop pins the "fresh DB" branch: when the
// setting was never persisted the effective list is the (already correct) code default,
// and the migration must not invent a persisted setting out of thin air.
func TestPruneContentInterceptToolsNoSettingIsNoop(t *testing.T) {
	d := testDBForServer(t)
	ic := intercept.New(d)
	_, _ = d.Exec(`DELETE FROM settings WHERE key IN ('intercept_enabled_tools','intercept_prune_content_tools_v1')`)
	s := &Server{m: &Manager{pg: d, interceptor: ic}}

	s.pruneContentInterceptTools()

	if _, ok, _ := d.GetSetting("intercept_enabled_tools"); ok {
		t.Fatal("从未持久化时不应写入 intercept_enabled_tools（那会把代码默认固化成用户配置）")
	}
}

// testDBForServer opens the package test DB (isolated by TestMain via internal/testdb).
func testDBForServer(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}
