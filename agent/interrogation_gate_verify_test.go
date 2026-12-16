package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestProveGoalGapFactGate 复核「拷打退回之后必须拿新证据」这道关卡的**实际强度**。
//
// 关卡本体：agent/tools.go 在 prove_goal 里比对 evidence_id 与
// db.GoalInterrogationState.GapFactID。断言两件事：
//  1. 拿退回前就存在的旧证据重新盖章 → 必须被拒（这是这道关卡存在的理由）；
//  2. 退回之后**任何**新节点都能过 —— 哪怕它一个字都没补上缺口。
//
// 也就是说：它挡住的是"什么都不做、原样再盖一次"，挡不住"随手产出一个新节点"。
// 第 2 条的通路现在被服务端的补验轮兜住了（预算用尽后的第二次盖章会再问一轮，
// 见 server.planInterrogation），所以关卡不必自己变严——它只要保证"这一轮问的是
// 退回之后的新东西"，而不是同一个证据。
func TestProveGoalGapFactGate(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("拷打关卡", "梳理 order 模块全部接口并逐条确认权限", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口并逐条确认权限"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	// 退回前就存在的"证据"（id 较小）
	oldFact, err := store.AddNode(db.KindFact, map[string]any{"summary": "接口清单已梳理完毕"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 模拟一轮 reject 落地：Runs=1 / LastVerdict=reject / GapFactID=缺口事实
	if _, err := store.BumpGoalInterrogation(goalID, "reject", "接口清单只覆盖 12/37 条路由"); err != nil {
		t.Fatal(err)
	}
	gapFact, err := store.AddNode(db.KindFact, map[string]any{"summary": "[拷打未通过 · 目标] 缺 25 条路由与 9 条权限判定"}, 8, "confirmed", "interrogator", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetGoalGapFact(goalID, gapFact); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCoverageEnabled(true)

	prove := func(evidenceID int64) (bool, string) {
		in, _ := json.Marshal(map[string]any{
			"goal_id": goalID, "evidence_id": evidenceID, "reason": "已经梳理完",
		})
		res, err := ts.proveGoal().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("prove_goal call: %v", err)
		}
		var text string
		for _, b := range res.Content {
			text += b.Text
		}
		return res.IsError, text
	}

	// ① 旧证据：必须被拒
	if isErr, msg := prove(oldFact); !isErr {
		t.Fatalf("拿退回前的旧证据 #%d 重新盖章竟然通过了（GapFactID=%d）: %s", oldFact, gapFact, msg)
	}

	// ② 退回之后产出的任意新节点：关卡放行（它只比较 id）
	junk, err := store.AddNode(db.KindFact, map[string]any{"summary": "已按要求复核，无新增内容"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if isErr, msg := prove(junk); isErr {
		t.Fatalf("关卡比预期更严：id>GapFactID 的新节点 #%d 仍被拒: %s", junk, msg)
	}
	t.Logf("复现：关卡只要求 evidence_id > GapFactID（旧 #%d 被拒、新 #%d 放行），不校验缺口是否真的补上", oldFact, junk)
}

// TestProveGoalRetryAndGoalMetSource 钉住两处触发语义：
//  1. 目标已 met 但上一轮拷打没跑出结论（Unverified && !Pending）时，再次 prove_goal
//     必须把重试请求（retry=true）递给回调——否则「跑不起来不计次数、下次盖章还能再问」
//     永远兑现不了（prove_goal 对已 met 的目标原本直接跳过触发）；已通过的目标重复
//     prove 不得再触发，避免重复盖章烧预算。
//  2. prove_goal 把所有目标逐个标 met 得到的 GoalMet 不能带 GoalMetDirect；只有
//     goal_met 工具置的才是 direct（引擎据此区分「仍有 open 目标」是过期声明还是正常）。
func TestProveGoalRetryAndGoalMetSource(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("拷打重试", "梳理 order 模块全部接口", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	goalID, err := store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "接口清单已梳理完毕"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetCoverageEnabled(true)
	type trigger struct {
		goal  int64
		retry bool
	}
	var triggers []trigger
	ts.SetInterrogateGoal(func(goal int64, retry bool) {
		triggers = append(triggers, trigger{goal, retry})
	})

	prove := func() {
		t.Helper()
		in, _ := json.Marshal(map[string]any{
			"goal_id": goalID, "evidence_id": factID, "reason": "接口已全部梳理",
		})
		res, err := ts.proveGoal().Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("prove_goal call: %v", err)
		}
		if res.IsError {
			t.Fatalf("prove_goal refused unexpectedly: %+v", res.Content)
		}
	}

	// ① 首次盖章：retry=false；GoalMet 来自逐目标证明（direct=false）
	prove()
	if len(triggers) != 1 || triggers[0].goal != goalID || triggers[0].retry {
		t.Fatalf("首次盖章应触发一次 retry=false 的拷打请求，实际 %+v", triggers)
	}
	if !ts.GoalMet || ts.GoalMetDirect {
		t.Fatalf("prove_goal 全目标 met 应置 GoalMet 且不置 GoalMetDirect: GoalMet=%v direct=%v", ts.GoalMet, ts.GoalMetDirect)
	}

	// ② 上一轮没跑出结论（标未验收、预算未消耗）：再次 prove 必须请求重试
	if err := store.MarkGoalInterrogationUnverified(goalID, "无可用 LLM"); err != nil {
		t.Fatal(err)
	}
	prove()
	if len(triggers) != 2 || !triggers[1].retry {
		t.Fatalf("未经复核的已 met 目标再次 prove 应请求 retry=true，实际 %+v", triggers)
	}

	// ③ 通过后（Unverified 清除）重复 prove 不再触发
	if _, err := store.BumpGoalInterrogation(goalID, "pass", "抽检通过"); err != nil {
		t.Fatal(err)
	}
	prove()
	if len(triggers) != 2 {
		t.Fatalf("已通过的目标重复 prove 不应再触发拷打，实际 %+v", triggers)
	}

	// ④ goal_met 工具置的是「整体收官」：GoalMetDirect=true
	ts.GoalMetDirect = false
	gm, err := ts.goalMet().Call(context.Background(), []byte(`{"reason":"整体验收通过"}`), nil)
	if err != nil {
		t.Fatalf("goal_met call: %v", err)
	}
	if gm.IsError {
		t.Fatalf("goal_met refused: %+v", gm.Content)
	}
	if !ts.GoalMet || !ts.GoalMetDirect {
		t.Fatalf("goal_met 应置 GoalMet 与 GoalMetDirect: GoalMet=%v direct=%v", ts.GoalMet, ts.GoalMetDirect)
	}
}
