package db

import (
	"encoding/json"
	"strconv"
	"testing"
)

// interrogationGoal 建一个只含一个 goal 节点的探索图，返回绑定该图的 store 与 goal id。
func interrogationGoal(t *testing.T, d *DB) (*ExplorationStore, int64) {
	t.Helper()
	expID, err := d.CreateExploration("itg-verify", "核查拷打状态")
	if err != nil {
		t.Fatalf("create exploration: %v", err)
	}
	ts := d.Exploration(expID)
	goalID, err := ts.AddNode(KindGoal, map[string]any{"text": "梳理 order 模块全部接口及权限"}, 10, "met", "planner", nil)
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	return ts, goalID
}

// TestInterrogationStateKeepsGoalPayload 验证「拷打状态写回不破坏目标 payload」，
// 即 db/interrogation.go 用 jsonb_set 只改一个键这一步是对的。
//
// 同时覆盖 BumpGoalInterrogationRound 与 SetGoalGapFact 是**两次独立的读-改-写**：
// 串行调用下两者都要活下来（Runs 与 GapFactID 同时存在），否则「退回后必须拿新证据」
// 那道关卡会因为第二次写把第一次的字段覆盖掉而失效。
func TestInterrogationStateKeepsGoalPayload(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	ts, goalID := interrogationGoal(t, d)

	if _, err := ts.BumpGoalInterrogation(goalID, "reject", "接口清单只覆盖 12/37 条路由"); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if err := ts.SetGoalGapFact(goalID, 987654); err != nil {
		t.Fatalf("set gap fact: %v", err)
	}

	st, err := ts.GoalInterrogation(goalID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if st.Runs != 1 || st.LastVerdict != "reject" || st.LastRound != 1 {
		t.Fatalf("拷打状态读回不对: %+v", st)
	}
	if st.GapFactID != 987654 {
		t.Fatalf("GapFactID 丢了（第二次读-改-写覆盖了第一次）: %+v", st)
	}

	n, err := ts.GetNode(goalID)
	if err != nil || n == nil {
		t.Fatalf("get goal: %v", err)
	}
	var p struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatalf("payload 不再是合法 JSON: %v (%s)", err, n.Payload)
	}
	if p.Text == "" {
		t.Fatalf("目标原文被拷打状态覆盖掉了: %s", n.Payload)
	}
}

// TestProvesSourcesReadsExactEdges 验证拷打的证据清单走精确 SQL 查询而不是
// Edges(5000) 盲截断：只返回 proves 到该目标的边，不混入别的目标或关系。
func TestProvesSourcesReadsExactEdges(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	ts, goalID := interrogationGoal(t, d)
	otherGoal, err := ts.AddGoal(map[string]any{"text": "另一个目标"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	ev1, err := ts.AddNode(KindFact, map[string]any{"summary": "路由清单"}, 8, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	ev2, err := ts.AddNode(KindFact, map[string]any{"summary": "权限判定"}, 8, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// 干扰边：别的目标、别的关系。
	if err := ts.Link(ev1, RelProves, goalID); err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(ev2, RelProves, goalID); err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(ev1, RelDerivedFrom, goalID); err != nil {
		t.Fatal(err)
	}
	if err := ts.Link(ev2, RelProves, otherGoal); err != nil {
		t.Fatal(err)
	}
	ids, err := ts.ProvesSources(goalID)
	if err != nil {
		t.Fatalf("proves sources: %v", err)
	}
	if len(ids) != 2 || ids[0] != ev1 || ids[1] != ev2 {
		t.Fatalf("证据清单应恰为 %d,%d，实际 %v", ev1, ev2, ids)
	}
	if none, err := ts.ProvesSources(goalID + 999999); err != nil || len(none) != 0 {
		t.Fatalf("没有证据的目标应返回空清单: %v %v", none, err)
	}
}

// TestGoalInterrogationFailsClosed 钉住「读状态失败时 fail-closed」。
//
// 原实现先判 `len(raw)==0` 再判 err，于是任何查询错误都落到「零值 + nil error」，
// 而零值 = Runs 0 / LastVerdict "" / GapFactID 0 ⇒ 预算复位 **且**「必须拿新证据」的
// 关卡整条消失。一次瞬时故障就能拆掉两道门，而且失败方向是放行。
//
// 这里用一个已 Close 的句柄制造真实读失败，断言错误被抛出而不是被吞掉。
func TestGoalInterrogationFailsClosed(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	ts, goalID := interrogationGoal(t, d)

	if _, err := ts.BumpGoalInterrogation(goalID, "reject", "缺 9 条权限判定"); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if err := ts.SetGoalGapFact(goalID, 123456); err != nil {
		t.Fatalf("set gap fact: %v", err)
	}

	broken, err := Open(dsn)
	if err != nil {
		t.Fatalf("open second handle: %v", err)
	}
	brokenTS := broken.Exploration(ts.ID())
	if err := broken.Close(); err != nil {
		t.Fatalf("close second handle: %v", err)
	}

	if st, err := brokenTS.GoalInterrogation(goalID); err == nil {
		t.Fatalf("读失败被吞掉了：返回零值 %+v + nil error（预算复位、GapFactID 关卡消失）", st)
	}

	// 对照：目标/键本来就不存在时必须仍然是「零值 + nil error」，否则干净库上第一次
	// 盖章会被当成故障拒绝。
	st, err := ts.GoalInterrogation(goalID + 999999)
	if err != nil {
		t.Fatalf("不存在的目标应返回零值而非错误: %v", err)
	}
	if st.Runs != 0 || st.GapFactID != 0 {
		t.Fatalf("不存在的目标应返回零值: %+v", st)
	}
}

// TestInterrogationFreeRoundsAndUnverified 覆盖补验轮与「未验收」这两类记录：
//   - 预算用尽后的一轮补验记在 FreeRounds，不污染 Runs 之外的语义；
//   - pass 会清掉此前的 Unverified（后一轮通过就不该再背"未验收"的名）；
//   - pending 标记能落库、能被恢复查询捞到、能被清除。
func TestInterrogationFreeRoundsAndUnverified(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	// 用真实任务建图：PendingInterrogations 是按 tasks.exploration_id 关联的（启动恢复
	// 走的就是这条查询），没有任务行就永远查不到。
	task, err := d.CreateTask("拷打状态", "梳理 order 模块全部接口", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	goalID, err := ts.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}

	// 第 1 轮：reject
	if _, err := ts.BumpGoalInterrogation(goalID, "reject", "只覆盖 12/37 条"); err != nil {
		t.Fatalf("bump1: %v", err)
	}
	if err := ts.SetGoalGapFact(goalID, 4242); err != nil {
		t.Fatalf("gap: %v", err)
	}
	if err := ts.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatalf("mark pending: %v", err)
	}
	ids, err := ts.PendingInterrogationGoalIDs()
	if err != nil {
		t.Fatalf("pending ids: %v", err)
	}
	if len(ids) != 1 || ids[0] != goalID {
		t.Fatalf("本任务的 pending 目标应只有 #%d: %v", goalID, ids)
	}
	all, err := d.PendingInterrogations()
	if err != nil {
		t.Fatalf("pending all: %v", err)
	}
	found := false
	wantTaskID := strconv.FormatInt(task.ID, 10)
	for _, p := range all {
		if p.TaskID == wantTaskID && p.GoalID == goalID {
			found = true
		}
	}
	if !found {
		t.Fatalf("启动恢复查询没捞到任务 %s 目标 #%d: %+v", wantTaskID, goalID, all)
	}

	// 第 2 轮：补验轮（不计预算），仍未通过
	st, err := ts.BumpGoalInterrogationRound(goalID, "reject", "权限判定仍缺 9 条", true)
	if err != nil {
		t.Fatalf("bump2: %v", err)
	}
	if st.Runs != 2 || st.FreeRounds != 1 {
		t.Fatalf("补验轮记账不对（Runs 应 2、FreeRounds 应 1）: %+v", st)
	}
	if st.Pending {
		t.Fatalf("一轮落地后不该还是 pending: %+v", st)
	}
	ids, _ = ts.PendingInterrogationGoalIDs()
	if len(ids) != 0 {
		t.Fatalf("落地后 pending 应被清掉: %v", ids)
	}

	// 预算用尽仍未通过 → 标未验收
	if err := ts.MarkGoalInterrogationUnverified(goalID, "预算用尽且最后一轮未通过"); err != nil {
		t.Fatalf("mark unverified: %v", err)
	}
	sum, err := ts.VerificationSummary()
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if sum.Goals != 1 || sum.Unverified != 1 || sum.Verified != 0 {
		t.Fatalf("验收汇总不对（应 1 目标 / 1 未验收）: %+v", sum)
	}

	// 下一轮通过 → 未验收标记必须消失（否则通过了的任务永远背着"未验收"）
	if _, err := ts.BumpGoalInterrogation(goalID, "pass", "补齐 37 条与 9 条权限判定"); err != nil {
		t.Fatalf("bump pass: %v", err)
	}
	st, err = ts.GoalInterrogation(goalID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if st.Unverified || st.UnverifiedReason != "" {
		t.Fatalf("pass 之后应清掉未验收标记: %+v", st)
	}
	sum, _ = ts.VerificationSummary()
	if sum.Verified != 1 || sum.Unverified != 0 {
		t.Fatalf("验收汇总不对（应 1 通过）: %+v", sum)
	}
}

// TestUpdateGoalPayloadPreservesInterrogationState 钉住「人工编辑目标不抹掉拷打状态」。
//
// 修复前：UpdateGoalPayload 用 map{text,vulnclass} 整份覆盖 payload，人工在总览里改一次
// 目标文本就把 payload.interrogations 连根洗掉——Runs（预算归零）、GapFactID（旧证据
// 关卡消失）、Unverified（未验收标记）、Pending（重启后失联）全部静默丢失。
func TestUpdateGoalPayloadPreservesInterrogationState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	ts, goalID := interrogationGoal(t, d)

	if err := ts.UpdateGoalPayload(goalID, "原始目标", "sql"); err != nil {
		t.Fatalf("update initial payload: %v", err)
	}
	if _, err := ts.BumpGoalInterrogation(goalID, "reject", "接口清单只覆盖 12/37 条路由"); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if err := ts.SetGoalGapFact(goalID, 987654); err != nil {
		t.Fatalf("set gap fact: %v", err)
	}
	if err := ts.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatalf("set pending: %v", err)
	}
	if err := ts.MarkGoalInterrogationUnverified(goalID, "测试未验收"); err != nil {
		t.Fatalf("mark unverified: %v", err)
	}

	if err := ts.UpdateGoalPayload(goalID, "人工改过的目标", "xss"); err != nil {
		t.Fatalf("update payload: %v", err)
	}
	st, err := ts.GoalInterrogation(goalID)
	if err != nil {
		t.Fatalf("read interrogation state: %v", err)
	}
	if st.Runs != 1 || st.LastVerdict != "reject" || st.GapFactID != 987654 || !st.Pending || !st.Unverified {
		t.Fatalf("编辑目标后拷打状态丢失: %+v", st)
	}
	n, err := ts.GetNode(goalID)
	if err != nil || n == nil {
		t.Fatalf("get goal: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		t.Fatalf("payload 不再是合法 JSON: %v (%s)", err, n.Payload)
	}
	if payload["text"] != "人工改过的目标" || payload["vulnclass"] != "xss" {
		t.Fatalf("text/vulnclass 未更新: %v", payload)
	}
	if _, ok := payload["interrogations"]; !ok {
		t.Fatalf("payload 里 interrogation 键被抹掉: %v", payload)
	}

	// 清空 vulnclass 时沿用旧行为（键被移除），但拷打状态仍必须保留。
	if err := ts.UpdateGoalPayload(goalID, "再改一次", ""); err != nil {
		t.Fatalf("update payload without vulnclass: %v", err)
	}
	n, err = ts.GetNode(goalID)
	if err != nil || n == nil {
		t.Fatalf("get goal: %v", err)
	}
	payload = nil
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		t.Fatalf("payload 不再是合法 JSON: %v (%s)", err, n.Payload)
	}
	if payload["text"] != "再改一次" {
		t.Fatalf("text 未更新: %v", payload)
	}
	if _, ok := payload["vulnclass"]; ok {
		t.Fatalf("空 vulnclass 应移除该键: %v", payload)
	}
	st, err = ts.GoalInterrogation(goalID)
	if err != nil {
		t.Fatalf("read interrogation state: %v", err)
	}
	if st.Runs != 1 || st.GapFactID != 987654 || !st.Pending || !st.Unverified {
		t.Fatalf("第二次编辑后拷打状态丢失: %+v", st)
	}
}
