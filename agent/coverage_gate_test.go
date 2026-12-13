package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// seedEndpoint registers one endpoint under taskID and returns its asset id.
func seedEndpoint(t *testing.T, d *db.DB, taskID int64, url, method string) int64 {
	t.Helper()
	id, err := d.Assets().UpsertEndpoint(db.UpsertEndpointReq{
		URL: url, Method: method, Permission: "公开", TaskID: taskID,
	})
	if err != nil {
		t.Fatalf("UpsertEndpoint(%s %s): %v", method, url, err)
	}
	return id
}

// TestProveGoalBlocksUnmetInterfaceCoverage pins the mechanical half of the
// "量化验收" rule: a goal that states an interface-coverage percentage must not be
// sealed by prove_goal while the source index says most interfaces are still
// unregistered. This used to be prompt-only, and the number it pointed at was
// produced by the agent's own writes.
func TestProveGoalBlocksUnmetInterfaceCoverage(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("coverage gate", "接口覆盖度达 100%", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetTaskRouteIndex(task.ID, 10, true); err != nil {
		t.Fatal(err)
	}
	// 只登记 1 个接口：对账率 10%，远低于目标 100%。
	ep := seedEndpoint(t, d, task.ID, "/api/user/list", "GET")

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "梳理全部接口并确认鉴权，接口覆盖度达 100%", "vulnclass": ""}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "已登记 1 个接口"}, 5, "confirmed", "worker", []int64{ep})
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCoverageEnabled(true)

	input, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "大体达成"})
	res, err := ts.proveGoal().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("prove_goal call: %v", err)
	}
	text := res.Flatten()
	if !strings.Contains(text, "拒绝标记 met") {
		t.Fatalf("prove_goal should have refused an unmet 100%% interface goal, got: %s", text)
	}
	if !strings.Contains(text, "routes_registered=1") || !strings.Contains(text, "routes_expected=10") {
		t.Fatalf("refusal must quote the measured numbers, got: %s", text)
	}
	// 目标必须仍处于 open（没有被盖章）。
	if n, _ := store.GetNode(goalID); n == nil || n.State == "met" {
		t.Fatalf("goal state = %v, want still open", n)
	}

	// 补到 10 个接口后，同样的 prove_goal 必须放行。
	for i := 0; i < 9; i++ {
		seedEndpoint(t, d, task.ID, "/api/extra/"+string(rune('a'+i)), "POST")
	}
	res2, err := ts.proveGoal().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("prove_goal call 2: %v", err)
	}
	if got := res2.Flatten(); strings.Contains(got, "拒绝标记 met") {
		t.Fatalf("prove_goal should pass once coverage is met, got: %s", got)
	}
	if n, _ := store.GetNode(goalID); n == nil || n.State != "met" {
		t.Fatalf("goal state = %v, want met", n)
	}
}

// TestProveGoalAllowsUnmeasurableCoverage is the other half of the contract: when the
// metric cannot be computed (no source index, no scoped assets) the gate must stay
// silent. Blocking on "no data" would strand every task whose index failed to build.
func TestProveGoalAllowsUnmeasurableCoverage(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("coverage gate skip", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	goalID, _ := store.AddGoal(map[string]any{"text": "接口覆盖度达 100%"}, "goals")
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "结论"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	input, _ := json.Marshal(map[string]any{"goal_id": goalID, "evidence_id": factID, "reason": "无可测数据"})
	res, err := ts.proveGoal().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("prove_goal call: %v", err)
	}
	if got := res.Flatten(); strings.Contains(got, "拒绝标记 met") {
		t.Fatalf("unmeasurable coverage must not block completion, got: %s", got)
	}
}

// TestCoverageClaimIgnoresNonCoverageGoals keeps the gate narrow: a percentage that has
// nothing to do with coverage (or a goal without 覆盖) must never be blocked.
//
// 这里必须用**真实的 ToolSet**（有 store、有 taskID）：零值 &ToolSet{} 会在
// `t.as == nil` 的守卫处直接返回，那么本用例只能证明"守卫存在"，对被审计的正则/指标
// 选择毫无判别力 —— 一个绿着的空壳比没有测试更糟。
func TestCoverageClaimIgnoresNonCoverageGoals(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("coverage gate narrow", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	for _, text := range []string{
		"确认 3 个高危漏洞", // 有数字，无 %
		"响应时间下降 50%", // 有 %，与覆盖无关
		"接口清单与权限表",   // 有"接口"，无数字声明
		"覆盖 5 个模块",   // 有"覆盖"，无 %
	} {
		payload, _ := json.Marshal(map[string]any{"text": text})
		if msg, ok := ts.coverageClaimViolation(&db.Node{Payload: payload}); ok {
			t.Fatalf("%q should not be gated, got: %s", text, msg)
		}
	}

	// 反向：真正该拦的形态必须被拦（否则上面的"不拦"等于闸门没接上）。
	if err := d.SetTaskRouteIndex(task.ID, 4, true); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"text": "接口覆盖度达 100%"})
	if _, ok := ts.coverageClaimViolation(&db.Node{Payload: payload}); !ok {
		t.Fatal("接口覆盖度 100% 且一条都没登记时，闸门必须拦下")
	}
}

// TestNormalizeEndpointURLKey is the dedupe contract the coverage numbers depend on:
// one interface written several ways must collapse to one key.
//
// 注意数字段的预期：`/api/2/users` 与 `/api/3/users` **不能**合并 —— 它们可能是数字
// 版本、年份或租户号，是真不同的接口；而 url 是 endpoint 唯一键的一部分，合并就等于把
// 两行并成一行、丢掉一侧的 permission/params。所以只有高熵段（UUID / 长 hex）才模板化。
func TestNormalizeEndpointURLKey(t *testing.T) {
	type want struct{ url, method string }
	cases := map[[2]string]want{
		{"/api/user/list", "GET"}:                            {"/api/user/list", "GET"},
		{"POST /api/user/save", ""}:                          {"/api/user/save", "POST"},
		{"https://api.example.com/api/user/list?x=1", "GET"}: {"/api/user/list", "GET"},
		{"https://api.example.com/api/user/list?x=1", ""}:    {"/api/user/list", ""},
		{"/api/user/1/", "get"}:                              {"/api/user/1", "GET"},
		{"/api//user//list", "GET"}:                          {"/api/user/list", "GET"},
		// 高熵段仍然模板化：同一个接口的实例应当合并。
		{"/api/user/550e8400-e29b-41d4-a716-446655440000", "GET"}: {"/api/user/{uuid}", "GET"},
		// 低熵段不模板化：数字常量是真不同的接口。
		{"/api/2/users", "GET"}: {"/api/2/users", "GET"},
		{"/api/3/users", "GET"}: {"/api/3/users", "GET"},
	}
	for in, w := range cases {
		gotURL, gotMethod := db.NormalizeEndpointURL(in[0], in[1])
		if gotURL != w.url || gotMethod != w.method {
			t.Errorf("NormalizeEndpointURL(%q,%q) = (%q,%q), want (%q,%q)", in[0], in[1], gotURL, gotMethod, w.url, w.method)
		}
	}
}

// TestGoalMetObeysCoverageGate covers the bypass that made the whole gate decorative:
// goal_met declares the ENTIRE task done in one call, so a gate installed only on
// prove_goal could be walked around by simply calling the other tool. Both must refuse.
func TestGoalMetObeysCoverageGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("goal_met gate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetTaskRouteIndex(task.ID, 5, true); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddGoal(map[string]any{"text": "接口覆盖度达 100%"}, "goals"); err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	input, _ := json.Marshal(map[string]any{"reason": "接口都登记完了"})
	res, err := ts.goalMet().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("goal_met call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "拒绝收官") {
		t.Fatalf("goal_met must not bypass the coverage gate, got: %s", res.Flatten())
	}
	if ts.GoalMet {
		t.Fatal("GoalMet was set despite the refusal — the task would be marked done")
	}

	// 达标后允许收官。
	for i := 0; i < 5; i++ {
		seedEndpoint(t, d, task.ID, "/api/g"+string(rune('a'+i)), "GET")
	}
	res2, err := ts.goalMet().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatalf("goal_met call 2: %v", err)
	}
	if strings.Contains(res2.Flatten(), "拒绝收官") {
		t.Fatalf("goal_met should pass once coverage is met, got: %s", res2.Flatten())
	}
	if !ts.GoalMet {
		t.Fatal("GoalMet not set after a satisfied claim")
	}
}

// TestCoverageClaimHandlesDecimalsAndEnglish pins the two parsing gaps: "99.9%" used to be
// read as 9 (letting almost anything pass) and an English goal was not gated at all.
func TestCoverageClaimHandlesDecimalsAndEnglish(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("coverage claim parsing", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetTaskRouteIndex(task.ID, 100, true); err != nil {
		t.Fatal(err)
	}
	// 登记 99 条：99/100 = 99%。
	for i := 0; i < 99; i++ {
		seedEndpoint(t, d, task.ID, "/api/p"+strconv.Itoa(i), "GET")
	}
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	check := func(text string, wantBlocked bool) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"text": text})
		_, blocked := ts.coverageClaimViolation(&db.Node{Payload: payload})
		if blocked != wantBlocked {
			t.Fatalf("%q: blocked=%v, want %v", text, blocked, wantBlocked)
		}
	}
	check("接口覆盖度达 100%", true)             // 99 < 100 → 拦
	check("接口覆盖度达 99%", false)             // 99 >= 99 → 放行
	check("接口覆盖度达 99.9%", true)            // 小数必须参与比较（99 < 99.9）
	check("reach 100% API coverage", true) // 英文目标同样要拦
	check("资产覆盖率 100%", false)             // 资产分母为 0（无可测数据）→ 放行
}

// TestCoverageGateTreatsTruncatedIndexAsLowerBound pins the P0 contract: a truncated source
// index makes routes_expected a LOWER bound, not the truth. Falling below it is still a
// definite gap and must be refused; the refusal must say so, otherwise the agent reads
// "100%" on a 5000-row-capped index as proof that every controller was audited. Reaching
// the bound must still allow completion — blocking there would strand any repo too large to
// index in one pass, which is the failure mode the bound exists to disclose, not to create.
func TestCoverageGateTreatsTruncatedIndexAsLowerBound(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("coverage lower bound", "接口覆盖度达 100%", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetTaskRouteIndex(task.ID, 3, false); err != nil {
		t.Fatal(err)
	}
	cov, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatalf("TaskCoverageWithSources: %v", err)
	}
	if cov.RoutesExpected != 3 || cov.RoutesComplete {
		t.Fatalf("coverage = (expected=%d, complete=%v), want (3, false)", cov.RoutesExpected, cov.RoutesComplete)
	}

	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	payload, _ := json.Marshal(map[string]any{"text": "接口覆盖度达 100%"})

	msg, blocked := ts.coverageClaimViolation(&db.Node{Payload: payload})
	if !blocked {
		t.Fatal("below the lower bound the gate must still refuse")
	}
	if !strings.Contains(msg, "下界") {
		t.Fatalf("refusal must state that the denominator is only a lower bound, got: %s", msg)
	}

	for i := 0; i < 3; i++ {
		seedEndpoint(t, d, task.ID, "/api/b"+strconv.Itoa(i), "GET")
	}
	if msg, blocked := ts.coverageClaimViolation(&db.Node{Payload: payload}); blocked {
		t.Fatalf("reaching the lower bound must not block completion forever, got: %s", msg)
	}
}
