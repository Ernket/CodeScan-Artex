package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func interrogationActivitySummaries(t *testing.T, task *Task) []string {
	t.Helper()
	items, _, err := task.Store.ActivityPage(db.ActivitySessionFilter{Worker: db.InterrogatorAgentKey}, 0, 100)
	if err != nil {
		t.Fatalf("read interrogation activity: %v", err)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Summary)
	}
	return out
}

// TestEnqueueInterrogationQueueFullMarksUnverified 钉住「队满不能静默放行」。
//
// 修复前：队列满只打一行日志 + 清 pending，不写活动也不标「未经复核」——目标在
// VerificationSummary 里不进任何桶，done 照常落，缺席看起来像通过。CHANGELOG 明确
// 承诺过队满也要写活动并标未验收。
func TestEnqueueInterrogationQueueFullMarksUnverified(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("mark goal met: %v", err)
	}
	rounds := 1
	task.setInterrogationRoundsOverride(&rounds)

	// 不启消费协程：直接构造一个已满的队列。
	s.interroOnce.Do(func() {})
	s.interroQ = make(chan interrogationJob, 1)
	s.interroQ <- interrogationJob{taskID: "dummy", goalID: 1}

	s.enqueueInterrogation(task.ID, goalID)

	st, err := task.Store.GoalInterrogation(goalID)
	if err != nil {
		t.Fatalf("read interrogation state: %v", err)
	}
	if !st.Unverified || st.Pending {
		t.Fatalf("队满后目标应标为未经复核且不再 pending: %+v", st)
	}
	if n := s.engine.pendingInterrogations(task.ID); n != 0 {
		t.Fatalf("队满后内存 pending 计数应归零，实际 %d", n)
	}
	tids, err := task.Store.PendingInterrogationGoalIDs()
	if err != nil || len(tids) != 0 {
		t.Fatalf("队满后 DB pending 标记应清掉: %v %v", tids, err)
	}
	summaries := strings.Join(interrogationActivitySummaries(t, task), "\n")
	if !strings.Contains(summaries, "队列已满") || !strings.Contains(summaries, "未经复核") {
		t.Fatalf("队满必须写一条活动说明，实际活动: %s", summaries)
	}
}

// TestEnqueueInterrogationDedupesSameGoal 钉住「同一目标不重复入队」：恢复自动出队与
// 手动继续都可能触发重排，没有去重会把同一目标的预算/补验轮烧两遍。
func TestEnqueueInterrogationDedupesSameGoal(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("mark goal met: %v", err)
	}
	rounds := 1
	task.setInterrogationRoundsOverride(&rounds)

	s.interroOnce.Do(func() {})
	s.interroQ = make(chan interrogationJob, 8) // 不消费，只观察入队次数

	s.enqueueInterrogation(task.ID, goalID)
	s.enqueueInterrogation(task.ID, goalID)
	if n := len(s.interroQ); n != 1 {
		t.Fatalf("同一目标重复入队了 %d 次，期望 1 次", n)
	}
	if n := s.engine.pendingInterrogations(task.ID); n != 1 {
		t.Fatalf("pending 计数应为 1，实际 %d", n)
	}
	s.finishInterrogationJob(task.ID, goalID, false)
	if n := s.engine.pendingInterrogations(task.ID); n != 0 {
		t.Fatalf("收尾后 pending 计数应归零，实际 %d", n)
	}
	// 收尾后允许再次入队（暂停恢复路径依赖这一点）。
	s.enqueueInterrogation(task.ID, goalID)
	if n := len(s.interroQ); n != 2 {
		t.Fatalf("收尾后应可再次入队，队列长度 %d", n)
	}
	s.finishInterrogationJob(task.ID, goalID, false)
}

// TestEmitVerificationSummarySilentWhenNoRecords 钉住「关闭拷打时不再误报 0/N 通过」。
func TestEmitVerificationSummarySilentWhenNoRecords(t *testing.T) {
	s, task := newInterrogationServer(t)
	if _, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals"); err != nil {
		t.Fatalf("add goal: %v", err)
	}
	emitVerificationSummary(s.engine, task)
	if got := interrogationActivitySummaries(t, task); len(got) != 0 {
		t.Fatalf("没有任何拷打记录时不应输出验收汇总，实际: %v", got)
	}
}

// TestEmitVerificationSummaryReportsUnstampedGoals 钉住「有目标没留下拷打记录时也要说出来」。
func TestEmitVerificationSummaryReportsUnstampedGoals(t *testing.T) {
	s, task := newInterrogationServer(t)
	g1, err := task.Store.AddGoal(map[string]any{"text": "目标 A"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	g2, err := task.Store.AddGoal(map[string]any{"text": "目标 B"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []int64{g1, g2} {
		if err := task.Store.SetNodeState(g, "met"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := task.Store.BumpGoalInterrogation(g1, "pass", "抽检通过"); err != nil {
		t.Fatal(err)
	}
	emitVerificationSummary(s.engine, task)
	got := strings.Join(interrogationActivitySummaries(t, task), "\n")
	if !strings.Contains(got, "1 个目标没有拷打记录") {
		t.Fatalf("无拷打记录的目标必须计入未验收说明，实际: %s", got)
	}
}

// TestDecideInterrogationApplyDropsTerminal 钉住「迟到结论不能把已结算的任务拉回」。
func TestDecideInterrogationApplyDropsTerminal(t *testing.T) {
	if apply, terminal := decideInterrogationApply(nil, false); apply || terminal != interrogationDropDeleting {
		t.Fatalf("nil task 应丢弃: apply=%v terminal=%q", apply, terminal)
	}
	running := &Task{ID: "1", Status: "running"}
	if apply, terminal := decideInterrogationApply(running, true); apply || terminal != interrogationDropDeleting {
		t.Fatalf("删除中的任务应丢弃: apply=%v terminal=%q", apply, terminal)
	}
	for _, st := range []string{"timeout", "failed"} {
		task := &Task{ID: "2", Status: st}
		if apply, terminal := decideInterrogationApply(task, false); apply || terminal != st {
			t.Fatalf("终态 %s 应丢弃且返回状态名: apply=%v terminal=%q", st, apply, terminal)
		}
	}
	paused := &Task{ID: "3", Status: "running", Paused: true}
	if apply, _ := decideInterrogationApply(paused, false); !apply {
		t.Fatal("暂停中的任务允许落地结论（但不能被解除暂停）")
	}
	done := &Task{ID: "4", Status: "done"}
	if apply, _ := decideInterrogationApply(done, false); !apply {
		t.Fatal("done 后被 reject 拉回是设计允许的路径")
	}
}

// TestApplyInterrogationRejectKeepsTaskPaused 钉住「暂停中的任务不会被 reject 解除暂停」。
//
// 修复前：Pause 只取消 per-task exec ctx，拷打继续跑；reject 落地时 reviveTask →
// admitTask → ApplyTaskAdmission 写 paused=false——用户按下的暂停被悄悄解除。
func TestApplyInterrogationRejectKeepsTaskPaused(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(task.ID, agent.AbortPausedByUser)
	task.updateLifecycle(func(state *taskLifecycleState) { state.Paused = true })

	s.applyInterrogation(task, goalID, agent.InterrogationResult{
		Verdict: "reject", Completion: 40, Summary: "缺 9 条权限判定", Gaps: []string{"补 order 模块权限判定"},
	}, false)

	goal, err := task.Store.GetNode(goalID)
	if err != nil || goal == nil {
		t.Fatalf("get goal: %v", err)
	}
	if goal.State != "open" {
		t.Fatalf("reject 应把目标退回 open，实际 %q", goal.State)
	}
	lc := task.lifecycleSnapshot()
	if !lc.Paused || lc.Status == "running" || lc.Status == "queued" {
		t.Fatalf("暂停中的任务不能被 reject 解除暂停: %+v", lc)
	}
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("引擎暂停闸门不应被解除")
	}
	st, err := task.Store.GoalInterrogation(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastVerdict != "reject" || st.GapFactID <= 0 {
		t.Fatalf("缺口事实与结论状态应落库: %+v", st)
	}
}

// TestResumePendingInterrogationsClearsTerminalPending 钉住「启动恢复不会让终态任务永久挂 pending」。
func TestResumePendingInterrogationsClearsTerminalPending(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetTaskStatus(task.ID, "timeout"); err != nil {
		t.Fatal(err)
	}
	s.resumePendingInterrogations()
	st, err := task.Store.GoalInterrogation(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Pending {
		t.Fatalf("终态任务的残留 pending 应在启动恢复时清掉: %+v", st)
	}
}

// TestAwaitInterrogationVerdictsWaitsAndHonoursCancel 钉住「终局收尾要等拷打结论」。
//
// 修复前：settleTask 的 drain 只等 90s（执行 grace），拷打墙钟 600s；超时 break 后照样
// 按 met 落 done，终局 planner 轮新触发的拷打更是完全没人等——先落终态等于把未验收的
// 完成当已结算。这个 helper 是收尾路径等待 pending 清零的唯一入口。
func TestAwaitInterrogationVerdictsWaitsAndHonoursCancel(t *testing.T) {
	s, task := newInterrogationServer(t)
	s.engine.beginInterrogation(task.ID)
	s.engine.beginInterrogation(task.ID)

	done := make(chan bool, 1)
	go func() { done <- s.engine.awaitInterrogationVerdicts(context.Background(), task) }()
	select {
	case <-done:
		t.Fatal("仍有 pending 拷打时不应立刻返回")
	case <-time.After(80 * time.Millisecond):
	}
	s.engine.endInterrogation(task.ID)
	select {
	case <-done:
		t.Fatal("还剩一轮 pending 时不应返回")
	case <-time.After(80 * time.Millisecond):
	}
	s.engine.endInterrogation(task.ID)
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("pending 清零后应返回 true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending 清零后等待未结束")
	}

	s.engine.beginInterrogation(task.ID)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.engine.awaitInterrogationVerdicts(ctx, task) {
		t.Fatal("ctx 取消时应返回 false，调用方不能继续落终态")
	}
}

// TestPendingInterrogationTotalChecksDBMarkerWhenMemoryIsZero 钉住「暂停跳过 / 重启恢复
// 窗口里内存计数为 0 但 DB pending 仍为 true 时，done 闸门和收尾等待都不能当作已出结论」。
//
// 修复前：runInterrogation 因任务暂停跳过时 keepPending=true，DB pending 保留，但
// defer finishInterrogationJob 已把内存计数减到 0；只读内存计数会让 await/闸门直接放行、
// 把未经复核的任务落成 done。重启时恢复 pending 也排在引擎循环启动之后，有同样的窗口。
func TestPendingInterrogationTotalChecksDBMarkerWhenMemoryIsZero(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	if n := s.engine.pendingInterrogationTotal(task); n != 0 {
		t.Fatalf("初始不应有 pending，实际 %d", n)
	}

	if err := task.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatal(err)
	}
	if n := s.engine.pendingInterrogationTotal(task); n != 1 {
		t.Fatalf("内存计数为 0 时应从 DB pending 标记读到 1，实际 %d", n)
	}
	if !s.engine.interrogationsBlockDone(task) {
		t.Fatal("DB 仍有 pending 标记时 done 闸门必须拦住")
	}

	if err := task.Store.SetGoalInterrogationPending(goalID, false); err != nil {
		t.Fatal(err)
	}
	if n := s.engine.pendingInterrogationTotal(task); n != 0 {
		t.Fatalf("DB pending 清掉后应为 0，实际 %d", n)
	}
	if s.engine.interrogationsBlockDone(task) {
		t.Fatal("DB pending 清掉后 done 闸门应放行")
	}
}

// TestEndInterrogationDoesNotClobberConcurrentBegin 钉住「end 归零不吞并发的 begin」。
// 修复前：end 用 atomic.Add 减到 0 后再 Store(0)，并发 begin +1 会被这次 Store 覆盖成 0，
// 后续收尾等待与 done 闸门会以为已经清空。
func TestEndInterrogationDoesNotClobberConcurrentBegin(t *testing.T) {
	s, task := newInterrogationServer(t)
	for i := 0; i < 200; i++ {
		s.engine.beginInterrogation(task.ID)
		start := make(chan struct{})
		ended := make(chan struct{})
		go func() {
			close(start)
			s.engine.endInterrogation(task.ID)
			close(ended)
		}()
		<-start
		s.engine.beginInterrogation(task.ID)
		<-ended
		if n := s.engine.pendingInterrogations(task.ID); n != 1 {
			t.Fatalf("第 %d 轮并发 begin/end 后计数应为 1，实际 %d", i, n)
		}
		s.engine.endInterrogation(task.ID)
	}
}

// TestDropLateInterrogationResultMarksUnverified 钉住「终态后迟到结论被丢弃时必须标未验收」。
//
// 修复前：decideInterrogationApply 丢弃后只写一条活动就 return，状态里没有痕迹；目标停在
// met 却未经复核，任务若被复活重判，它和真的通过验收的目标无法区分。
func TestDropLateInterrogationResultMarksUnverified(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}

	s.dropLateInterrogationResult(task, goalID, "timeout")

	st, err := task.Store.GoalInterrogation(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Unverified || !strings.Contains(st.UnverifiedReason, "已收尾") {
		t.Fatalf("迟到结论被丢弃后目标应标为未经复核: %+v", st)
	}
	summaries := strings.Join(interrogationActivitySummaries(t, task), "\n")
	if !strings.Contains(summaries, "未经复核") {
		t.Fatalf("丢弃路径应写一条明确标注未经复核的活动: %s", summaries)
	}
}

// TestAbortDeleteRequeuesSkippedInterrogation 钉住「删除被中止后要把删除屏障期间被跳过的
// 拷打重新排队」。
//
// 修复前：删除屏障期间任务被当作暂停（BeginDelete 会 store paused），已入队的拷打在
// runInterrogation 里走 keepPending=true 跳过——DB pending 标记留着，内存计数却被
// finishInterrogationJob 减到 0。删除失败（drain 超时等）走 abortTaskDelete 解除屏障后，
// 没有任何地方补排这一轮：DB 仍是 pending=true、内存计数 0、队列里没有作业。于是
// done 闸门与 settleTask 的等待会永远等一个不会出结论的轮次，任务既不 done 也不 timeout。
func TestAbortDeleteRequeuesSkippedInterrogation(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("mark goal met: %v", err)
	}
	rounds := 1
	task.setInterrogationRoundsOverride(&rounds)
	s.interroOnce.Do(func() {})
	s.interroQ = make(chan interrogationJob, 4)

	// 模拟「删除屏障期间被跳过」的现场：DB 保留 pending 标记，内存计数为 0。
	if err := task.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatalf("set pending: %v", err)
	}
	if n := s.engine.pendingInterrogations(task.ID); n != 0 {
		t.Fatalf("前置条件：内存计数应为 0，实际 %d", n)
	}
	if n := s.engine.pendingInterrogationTotal(task); n != 1 {
		t.Fatalf("前置条件：DB pending 应读到 1，实际 %d", n)
	}

	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("BeginDelete 应成功")
	}
	s.abortTaskDelete(task.ID)

	if n := s.engine.pendingInterrogations(task.ID); n != 1 {
		t.Fatalf("删除中止后应补排被跳过的拷打（内存计数=1），实际 %d", n)
	}
	select {
	case job := <-s.interroQ:
		if job.taskID != task.ID || job.goalID != goalID {
			t.Fatalf("补排的作业不对: %+v", job)
		}
	default:
		t.Fatal("删除中止后队列里应有补排的拷打作业")
	}
	if s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) {
		t.Fatal("删除中止后不应残留 paused/deleting 屏障")
	}
}

// TestCoordinatorRetriesSettlementAfterDeleteAbort 钉住「删除中止后协调器不能消失」。
//
// 修复前：settleTask 因删除屏障提前返回后，deadlineCoordinator 直接 return；删除被中止
// （abortTaskDelete）后任务恢复 running，但 coordStarted 仍为 true，不会再有新协调器，
// 已经过期的截止时间再也没人触发——任务不会再次收尾。修复后协调器在删除屏障解除后用
// 同一个 goroutine 重试 settleTask（重新置起 settling）。
func TestCoordinatorRetriesSettlementAfterDeleteAbort(t *testing.T) {
	s, task := newInterrogationServer(t)
	task.TimeoutSeconds = 60
	s.engine.deadline.Store(task.ID, time.Now().Add(-time.Second).Unix())
	s.engine.startDeadlineCoordinator(s.ctx, task)
	defer s.engine.StopTask(task.ID)

	waitFor := func(what string, want bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if s.engine.isSettling(task.ID) == want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("等待 %s 超时（settling=%v）", what, s.engine.isSettling(task.ID))
	}
	waitFor("首次收尾进入 settling", true)

	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("BeginDelete 应成功")
	}
	waitFor("删除屏障下 settleTask 退出并清 settling", false)

	s.engine.AbortDelete(task.ID, false)
	waitFor("删除中止后协调器重试收尾", true)
}

// TestDeleteBarrierPreservesInterrogationPendingForAbort 钉住「删除屏障期间取到的拷打
// 作业不能把 pending 清掉，删除中止后要能补排」。
//
// 修复前：runInterrogation 开头遇到 IsDeleting 直接 return 且 keepPending=false，
// finishInterrogationJob 会把 DB pending 清掉、内存计数归零。若删除随后失败
// （drain 超时等），任务恢复 running，这个目标却再也不会被复核：既没有结论，也没有
// 「未经复核」标记，状态里像从没盖过章。修复后该分支保留 pending，abortTaskDelete
// 的补排会把它重新入队。
func TestDeleteBarrierPreservesInterrogationPendingForAbort(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatalf("mark goal met: %v", err)
	}
	rounds := 1
	task.setInterrogationRoundsOverride(&rounds)
	s.interroOnce.Do(func() {})
	s.interroQ = make(chan interrogationJob, 4)

	// 模拟一次已入队的拷打：DB pending=true、内存计数 1、去重表已登记。
	if err := task.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatalf("set pending: %v", err)
	}
	s.engine.beginInterrogation(task.ID)
	s.markInterrogationQueued(task.ID, goalID)

	if !s.engine.BeginDelete(task.ID) {
		t.Fatal("BeginDelete 应成功")
	}
	s.runInterrogation(interrogationJob{taskID: task.ID, goalID: goalID})

	st, err := task.Store.GoalInterrogation(goalID)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if !st.Pending {
		t.Fatalf("删除屏障期间取到的作业必须保留 pending 标记，实际 %+v", st)
	}
	if n := s.engine.pendingInterrogations(task.ID); n != 0 {
		t.Fatalf("作业收尾后内存计数应归零，实际 %d", n)
	}

	// 删除失败被中止：补排应把这一轮重新放回队列。
	s.abortTaskDelete(task.ID)
	if n := s.engine.pendingInterrogations(task.ID); n != 1 {
		t.Fatalf("删除中止后应补排为 1 轮，实际 %d", n)
	}
	select {
	case job := <-s.interroQ:
		if job.taskID != task.ID || job.goalID != goalID {
			t.Fatalf("补排作业不对: %+v", job)
		}
	default:
		t.Fatal("删除中止后队列里应有补排的拷打作业")
	}
}

// TestApplyInterrogationRejectDuringSettlingDoesNotRevive 钉住「超时收尾进行中的 reject
// 只改目标、写缺口，不调用 reviveTask」。
//
// 修复前：settleTask 等拷打结论的窗口可能长达拷打墙钟（分钟级），reject 在此期间落地
// 会调 reviveTask/admitTask，改动 queued/paused 等生命周期字段；随后 settleTask 按
// open 目标落 timeout，留下 timeout+queued 之类的脏状态。修复后该分支直接返回，任务
// 生命周期保持原样，由 settleTask 统一落终态。
func TestApplyInterrogationRejectDuringSettlingDoesNotRevive(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if !s.engine.markSettling(task.ID) {
		t.Fatal("markSettling 应成功")
	}
	defer s.engine.settling.Delete(task.ID)

	s.applyInterrogation(task, goalID, agent.InterrogationResult{
		Verdict: "reject", Completion: 40, Summary: "缺 9 条权限判定", Gaps: []string{"补 order 模块权限判定"},
	}, false)

	goal, err := task.Store.GetNode(goalID)
	if err != nil || goal == nil {
		t.Fatalf("get goal: %v", err)
	}
	if goal.State != "open" {
		t.Fatalf("reject 应把目标退回 open，实际 %q", goal.State)
	}
	lc := task.lifecycleSnapshot()
	if lc.Status != "done" || lc.Queued || lc.Paused {
		t.Fatalf("收尾进行中的 reject 不得改动任务生命周期: %+v", lc)
	}
	st, err := task.Store.GoalInterrogation(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastVerdict != "reject" || st.GapFactID <= 0 {
		t.Fatalf("缺口事实与结论状态应落库: %+v", st)
	}
	summaries := strings.Join(interrogationActivitySummaries(t, task), "\n")
	if !strings.Contains(summaries, "不再复活") {
		t.Fatalf("收尾期间 reject 应写一条明确不复活的活动: %s", summaries)
	}
	if !s.engine.isSettling(task.ID) {
		t.Fatal("reject 不得提前撤掉 settleTask 的 settling 闸门")
	}
}
