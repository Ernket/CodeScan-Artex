package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 任务级超时协调器(见 docs/任务级超时与收尾设计.md §4/§8.5)。
// 绝对墙钟:每个带 timeout 的任务一个定时 goroutine,到点驱动有序收尾时序:
//   ① settling → ② worker 停领新意图 / ③ planner 丢弃普通 notify
//   ④ 等在跑 worker drain(受 grace) → ⑤ 终局一轮 planner 判定 → ⑥ 定终态(带守卫)

const (
	settleDrainGrace     = 90 * time.Second // 等在跑 worker 优雅收尾的上限;超过则硬 cancel
	deadlinePollInterval = 2 * time.Second  // deadline 未盖章/LLM 未就绪时的轮询间隔
	deadlineMaxSleep     = 30 * time.Second // 单次最长睡眠(便于周期复查终态)
)

// ---------- settling 状态 ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- 在跑计数(worker.Execute + planner.Plan),用于 drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetTerminalRevival clears only the per-run timeout/settlement state after
// PostgreSQL has atomically committed a terminal -> running revival (timeout, done
// or failed) and reset first_run_at/deadline_at. The configured TimeoutSeconds
// remains on Task, so the next real Planner/Worker run stamps a fresh full budget.
// coordStarted is reset because the coordinator that produced the terminal state
// has already completed (or is in its final return path).
//
// 必须对所有终态复活生效，不能只对 timeout：经 settleTask 落成 done 的任务仍带着
// settling 标记，之后被拷打 reject / 人工加目标复活成 running 时若不清掉，
// plannerLoop 与 workerLoop 会永远在 isSettling 处跳过——任务显示 running 实际冻死。
func (e *Engine) resetTerminalRevival(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 盖章 first_run 失败: %v", t.ID, err)
		e.stamped.Delete(t.ID) // 允许下次重试
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s 首次运行,截止于 %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

// ---------- 协调器 ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.deadlineCoordinator(loopCtx, t) })
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. Absolute wall-clock: it keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return // already finished (goals met / failed) — nothing to time out
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := remaining
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		e.settleTask(ctx, t)
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		// 只有「删除屏障导致 settleTask 提前退出」才继续等并重试：删除被中止
		// （abortTaskDelete）后任务恢复 running 但 coordStarted 仍为 true，若这里直接
		// return 就没有新协调器接手，过期的截止时间再也没人触发。真删了由 StopTask
		// 取消 rt.ctx 退出；中止了用同一个协调器重试收尾。
		//
		// 其他原因（例如落终态后瞬间被复活、markSettling 输给新协调器）必须直接
		// return：否则会与复活后 resetTerminalRevival 新起的协调器并存，到点两个
		// settleTask 竞争——输家立刻 continue 再调 settleTask，空转烧 CPU。
		if !e.IsDeleting(t.ID) {
			return
		}
		for e.IsDeleting(t.ID) {
			if sleepCtx(ctx, 200*time.Millisecond) {
				return
			}
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		continue
	}
}

// awaitInterrogationVerdicts 在终局 planner 轮之后等本任务全部拷打出结论。
// 返回 false 表示等待被 ctx 取消或任务进入删除，调用方不得继续落终态。
//
// 拷打轮次的来源有两种（见 pendingInterrogationTotal）：内存计数（已入队/在跑）与
// DB pending 标记（暂停/删除屏障期间被跳过、等恢复后重排）。内存里还有在跑轮次时
// 必须等它（它跑完会把结论落地，暂停中的任务也允许落地）；但**任务暂停时只剩 DB
// 标记**的轮次不会自己启动——超时收尾按绝对墙钟走，不能在这里永久等用户恢复（否则
// 任务永远落不了终态、settling 闸门不撤、goroutine 每 500ms 轮询 DB）。此时把这些
// 没执行即放弃的轮次显式标「未经复核」并清掉 pending 后放行收尾。
func (e *Engine) awaitInterrogationVerdicts(ctx context.Context, t *Task) bool {
	for {
		if e.IsDeleting(t.ID) {
			return false
		}
		if e.pendingInterrogations(t.ID) <= 0 {
			if e.IsPaused(t.ID) {
				e.abandonPausedInterrogations(t)
				return true
			}
			if e.pendingInterrogationTotal(t) <= 0 {
				return true
			}
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return false // 引擎整体关停/任务被删
		}
	}
}

// abandonPausedInterrogations 把「暂停期间被跳过、尚未执行」的拷打标为未经复核并
// 清掉 DB pending 标记：供超时收尾放行用（见 awaitInterrogationVerdicts）。不能静默
// 清掉——那样目标停在 met 却没有任何未验收痕迹，和一个真的通过验收的目标无法区分。
func (e *Engine) abandonPausedInterrogations(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	ids, err := t.Store.PendingInterrogationGoalIDs()
	if err != nil {
		log.Printf("[拷打] 任务 %s 超时收尾：读取暂停期间待跑拷打失败：%v", t.ID, err)
		return
	}
	const reason = "任务超时收尾时仍处于暂停，排队的拷打未执行即放弃，该完成声明未经复核"
	for _, id := range ids {
		if err := t.Store.MarkGoalInterrogationUnverified(id, reason); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 标记未验收失败：%v", t.ID, id, err)
		}
		if err := t.Store.SetGoalInterrogationPending(id, false); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 清除 pending 失败：%v", t.ID, id, err)
		}
		e.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("任务超时收尾时已暂停：目标 #%d 的拷打未执行，标为「未经复核」", id)})
	}
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task) {
	if !e.markSettling(t.ID) {
		return
	}
	// settling 只属于本次收尾协程：它一退出（落了终态，或等待被删除/关停打断而
	// 没落成终态），闸门就必须撤掉。否则删除被中止（server_mgmt.abortTaskDelete）后
	// 任务恢复 running，plannerLoop/workerLoop 会永远在 isSettling 处跳过——冻结。
	// 落终态后撤掉也安全：两个循环都会先撞终态门退出，不再领活。
	defer e.settling.Delete(t.ID)
	log.Printf("[deadline] task %s 到达超时上限,进入收尾时序", t.ID)

	// ④ 等在跑 worker/planner drain(在跑 run 因夹逼的 MaxDuration 自行进收尾);
	// 超过 grace 仍未清空 → 硬 cancel 该任务 exec ctx(settling-aware 分支正确归类)。
	// 这里只等执行中的 run：拷打不占总并发额度、也不受 exec ctx 影响，且有自己独立的
	// 墙钟(interrogatorRunSeconds)，单独在终局轮之后按结论等（见下）。
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain 超时(%s),硬取消在跑 run（拷打未清空=%d）",
				t.ID, settleDrainGrace, e.pendingInterrogations(t.ID))
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // 给 worker 分支一点时间落库/归类
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // 引擎整体关停
		}
	}

	// ⑤ 终局一轮 planner(任务超时词,最后目标判定,不产新意图)。
	met, goalMetDirect := e.runFinalPlannerRound(ctx, t)
	// 与 plannerLoop / goalless 收尾同一不变量：只要还有拷打没出结论就不能落 done。
	// 终局轮自己可能首次 prove_goal 触发新一轮入队，之前入队的也可能仍在跑；先落终态
	// 等于把未验收的完成当已结算（随后 reject 只能靠复活撤回，而复活与结算的竞态会
	// 留下半截状态）。拷打有独立墙钟且收尾必走 finishInterrogationJob，这里按结论
	// 等清空（受 ctx 约束：关停/删除会取消）。
	if !e.awaitInterrogationVerdicts(ctx, t) {
		return
	}
	// 等待期间到达的 reject 会把目标退回 open：不能再按过期的 met 落 done。goal_met
	// 整体收官（goalMetDirect）不适用——它本来就不把目标置 met。
	if completionClaimStale(goalMetDirect, t) {
		met = false
	}
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)

	// ⑥ 定终态(带守卫):met 且无 open 目标 → done(completed);否则 timeout。若常规路径
	// 已先落 done,守卫(SetTaskStatusGuarded)会拒绝覆盖,保留 completed 语义。
	status := "timeout"
	if met {
		status = "done"
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, status)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s 落终态失败: %v", t.ID, err)
	case won:
		log.Printf("[deadline] task %s 收尾完成,终态=%s", t.ID, status)
		if status == "done" {
			emitVerificationSummary(e, t)
		}
	default:
		log.Printf("[deadline] task %s 收尾时已是终态,保留原状态", t.ID)
	}
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
// goalMetDirect=true 表示 met 来自 goal_met（整体收官，不置 goal=met），调用方不能
// 把「仍有 open 目标」当过期声明。
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task) (met, goalMetDirect bool) {
	if e.IsDeleting(t.ID) {
		return false, false
	}
	planner, _ := e.snapshotFor(t)
	// Ready() 而不是 == nil：解析器可能给回一个零值 Planner（测试桩 / failover 路径），
	// 那种 planner 一进 Plan 就会在 SDK 里对 nil provider 解引用。
	for !planner.Ready() {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false, false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false, false
		}
		if e.IsDeleting(t.ID) {
			return false, false
		}
		planner, _ = e.snapshotFor(t)
	}
	// 独立 ctx(不挂 execCancel,避免 pause/硬 cancel 打断这最后一轮),带 Final 注入任务超时词。
	fctx := e.clockCtx(ctx, t, true)
	if !e.beginTaskOperation(t.ID) {
		return false, false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("任务超时收尾·终局判定(第 %d 轮)", e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	met, reason, goalMetDirect, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 终局规划出错: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s 终局判定目标达成: %s", t.ID, reason)
	}
	return met, goalMetDirect
}
