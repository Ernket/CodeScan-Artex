package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 拷打（interrogation）：规划者把某个目标标成 met 的那一刻，后台起一个独立 agent
// 找茬复核「这次完成声明该不该放行」。它回答五个问题——真的做完了吗、完成度多少、
// 是否只是自证、还差哪一层没审到底（找茬）、缺口在哪——并按结论把目标放行或退回。
// 关键口径是**拷打模式**：即使目标字面完成、指标都对得上，它也默认不放行，要继续
// 找出更深一层的可执行审计方向打回去，逼规划者往深里挖；pass 只是找遍了确实
// 没有更深方向时的例外。
//
// 为什么必须由服务端在 prove_goal 之后**另外**起会话，而不是让 planner 自己再想一遍：
// 盖章和复核如果发生在同一段上下文里，复核就只是让模型给自己刚才的判断补一段理由。
// 只有换一个初始上下文、换一个目标（"证伪"而不是"推进"）、并且被明确告知"证据不足
// 就打回"的 agent，才可能给出不一致的结论。这也是为什么它要加载 pua skill。
//
// 触发顺序：prove_goal 把 state 改成 met 之后立即入队（不等结论）。任务是否收尾由
// 引擎的 done 闸门决定：只要本任务还有拷打没出结论就推迟落 done（见
// engine.interrogationsBlockDone），判完再收尾——它同时解决了两个问题：UI 先显示"已完成"
// 几分钟后又翻回 running，以及这中间导出的报告未经复核。拷打 reject 时把目标退回 open
// 并唤醒规划者继续，也就是允许「完成」被打回。

const (
	// settingInterrogationRounds 是系统配置里的「拷打次数」：每个目标从被标记完成到
	// 被接受之间，最多允许几轮拷打。0=关闭；默认 1（一次找茬机会）；上限 5。
	//
	// 为什么不默认更高：每轮都是一次完整 LLM 会话（读态势 + 抽检源码）。默认给 1，
	// 是「让每一次完成都被问一次」的最小成本形态；要更严由人显式调到 2-5。
	settingInterrogationRounds = "interrogation_rounds"

	// defaultInterrogationRounds 见上：一次拷打。
	defaultInterrogationRounds = 1

	// interrogationQueueDepth 是拷打队列容量。满了丢弃并记日志：丢掉一轮拷打只是
	// 少问一次，而阻塞 prove_goal 会把规划者的写回链路卡死在最不该卡的地方。
	interrogationQueueDepth = 64

	// interrogatorMaxTurns 是拷打会话的工具轮数上限。
	//
	// 提示词里"控制在 12 次工具调用以内"是软的，而 agents.max_turns 的默认值是 0
	// （不限）——两边都不硬，唯一兜底的就是 run_seconds。而消费队列是**一个 goroutine
	// 服务所有任务**，一次跑飞的拷打能把全平台的拷打堵十几分钟（队列满 64 之后整批
	// 丢弃），代价落在别人的任务上。这里给一个硬上限。
	interrogatorMaxTurns = 14

	// interrogatorRunSeconds 是单轮拷打的墙钟上限。默认 1200s 对"抽检几条证据 +
	// 交一份结论"来说太长；600s 足够读完态势、抽检 2-3 处源码、写完结论。
	interrogatorRunSeconds = 600

	// settingInterrogatorBudgetSeeded 记录老库的 agent 行已按上面的值补过预算
	// （插入时没写这两列 → 取表默认 0/1200；用户改过的值不再覆盖）。
	settingInterrogatorBudgetSeeded = "interrogator_budget_seeded_v1"
)

// interrogationJob 是一次待跑的拷打。只带 id 不带指针：任务可能已经被删除/归档，
// 消费时必须重新解析。
type interrogationJob struct {
	taskID string
	goalID int64
}

// interrogationRoundsGlobal 读系统配置里的拷打次数（0=关闭）。
//
// 读不到/写坏了都回落到默认值而不是 0：把配置损坏解释成"关闭"，等于让一个功能
// 静默消失，而它的缺席在报告里是看不出来的。
func (s *Server) interrogationRoundsGlobal() int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	v, ok, err := s.m.pg.GetSetting(settingInterrogationRounds)
	if err != nil || !ok {
		return defaultInterrogationRounds
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return defaultInterrogationRounds
	}
	if n > db.MaxInterrogationRounds {
		return db.MaxInterrogationRounds
	}
	return n
}

// taskInterrogationRounds 解析本任务最终生效的拷打次数：任务覆盖 > 系统配置。
// 任务已被删除时返回 0（不再启动新会话）。
func (s *Server) taskInterrogationRounds(t *Task) int {
	if t == nil {
		return 0
	}
	if v := t.interrogationRoundsOverride(); v != nil {
		return *v
	}
	return s.interrogationRoundsGlobal()
}

// enqueueInterrogation 把一次「目标被盖章」放进串行队列。非阻塞：调用方是
// prove_goal 的工具路径，绝不能在这里等一次 LLM 会话。
//
// 入队前后各做一件事，顺序不能换：
//   - beginInterrogation 让「done 等拷打」的闸门立刻看到这一轮（调用发生在 Plan 返回
//     met 之前，所以规划者判完成时它一定已经 +1）；
//   - 落库 pending 标记，供重启恢复（内存队列重启即丢）。
func (s *Server) enqueueInterrogation(taskID string, goalID int64) {
	if s == nil || s.m == nil || s.engine == nil || s.ctx == nil || s.ctx.Err() != nil ||
		goalID <= 0 || strings.TrimSpace(taskID) == "" {
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	// 关闭（0 轮）时不留任何痕迹：没有排队、没有 pending、done 不被推迟。已有残留
	// pending（之前暂停留下的、后来把次数改成 0）要顺手清掉，否则它会被永久算作未出结论。
	if s.taskInterrogationRounds(t) <= 0 {
		if err := t.Store.SetGoalInterrogationPending(goalID, false); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 清理残留 pending 失败：%v", taskID, goalID, err)
		}
		return
	}
	// 同一个 (task, goal) 已经在队列/在跑时不重复入队：恢复自动出队与手动继续两条路
	// 都会调到这里，重复入队会让同一目标跑两轮、把预算和补验轮一起烧掉。
	if !s.markInterrogationQueued(taskID, goalID) {
		return
	}
	s.interroOnce.Do(func() {
		s.interroQ = make(chan interrogationJob, interrogationQueueDepth)
		go s.drainInterrogations(s.interroQ)
	})
	s.engine.beginInterrogation(taskID)
	if err := t.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		// 落库失败不拦这一轮：内存计数还在，done 闸门照样等结论；只是进程重启后
		// 无法恢复这一轮（会以"未验收"形式留在目标状态里，不会被洗成通过）。
		log.Printf("[拷打] 任务 %s 目标 #%d 记录 pending 失败：%v", taskID, goalID, err)
	}
	select {
	case s.interroQ <- interrogationJob{taskID: taskID, goalID: goalID}:
	default:
		// 队满不能静默：目标不会得到拷打，就必须显式标成「未经复核」并写一条活动说明，
		// 否则它在 VerificationSummary 里不进任何桶，会被误读成通过。
		reason := fmt.Sprintf("拷打队列已满（%d 轮排队），本次完成声明未被复核", interrogationQueueDepth)
		if err := t.Store.MarkGoalInterrogationUnverified(goalID, reason); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 队满标记未验收失败：%v", taskID, goalID, err)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未启动：%s · 目标 #%d 标为「未经复核」", reason, goalID)})
		s.finishInterrogationJob(taskID, goalID, false)
		log.Printf("[拷打] 队列已满（%d），任务 %s 目标 #%d 本次未拷打（已标未经复核）",
			interrogationQueueDepth, taskID, goalID)
	}
}

// retryInterrogation 处理「目标已是 met，只是上一轮没跑出结论（没扣预算、标了未经复核）」
// 时模型再次 prove_goal 的重试请求。
//
// 为什么不直接调 enqueueInterrogation：已 met 的目标反复 prove 是异常流量，若每轮都
// 入队一个「计划判定不跑」的作业，reportInterrogationSettled 会每轮写一条活动并唤醒
// 规划者，形成空转。这里先按 planInterrogation 确认预算真的还允许再问一轮，才真正入队；
// 已通过 / 预算用尽 / 目标已不在 met 状态一律静默返回。
func (s *Server) retryInterrogation(taskID string, goalID int64) {
	if s == nil || s.m == nil || s.engine == nil || s.ctx == nil || s.ctx.Err() != nil || goalID <= 0 {
		return
	}
	t, ok := s.m.Task(taskID)
	if !ok || t == nil {
		return
	}
	budget := s.taskInterrogationRounds(t)
	if budget <= 0 {
		return
	}
	goal, err := t.Store.GetNode(goalID)
	if err != nil || goal == nil || goal.Kind != db.KindGoal || goal.State != "met" {
		return
	}
	prev, err := t.Store.GoalInterrogation(goalID)
	if err != nil {
		log.Printf("[拷打] 任务 %s 目标 #%d 重试前读取拷打状态失败：%v", t.ID, goalID, err)
		return
	}
	if plan := planInterrogation(prev, budget); !plan.Run {
		return
	}
	s.enqueueInterrogation(taskID, goalID)
}

// markInterrogationQueued 记录「这个目标的这一轮已在队列/在跑」，重复调用返回 false。
// 与 finishInterrogationJob 里的 clearInterrogationQueued 配对：后者在每轮收尾（含暂停
// 保留 pending 的路径）时清掉，这样暂停恢复后仍可重新入队。
func (s *Server) markInterrogationQueued(taskID string, goalID int64) bool {
	s.interroMu.Lock()
	defer s.interroMu.Unlock()
	if s.interroInflight == nil {
		s.interroInflight = map[string]map[int64]struct{}{}
	}
	goals := s.interroInflight[taskID]
	if goals == nil {
		goals = map[int64]struct{}{}
		s.interroInflight[taskID] = goals
	}
	if _, ok := goals[goalID]; ok {
		return false
	}
	goals[goalID] = struct{}{}
	return true
}

func (s *Server) clearInterrogationQueued(taskID string, goalID int64) {
	s.interroMu.Lock()
	defer s.interroMu.Unlock()
	goals := s.interroInflight[taskID]
	if goals == nil {
		return
	}
	delete(goals, goalID)
	if len(goals) == 0 {
		delete(s.interroInflight, taskID)
	}
}

// drainInterrogations 串行消费拷打队列。
//
// 与漏洞自动复核同一个理由：每次拷打都是一整场 Agent 会话，并发会把握额度/限流
// 打穿，而被打穿的那批恰恰是"来不及复核就放行"的批次——等于把功能失效伪装成通过。
func (s *Server) drainInterrogations(q chan interrogationJob) {
	for {
		select {
		case <-s.ctx.Done():
			return
		case job := <-q:
			s.runInterrogationSafely(job)
		}
	}
}

// runInterrogationSafely 给消费循环兜住 panic：拷打跑的是完整 Agent 会话，panic 可能
// 来自 SDK 或任意一层，而未 recover 的 panic 会带走整个进程（不是"少跑一次拷打"）。
func (s *Server) runInterrogationSafely(job interrogationJob) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d panic: %v\n%s", job.taskID, job.goalID, r, debug.Stack())
		}
	}()
	s.runInterrogation(job)
}

// interrogationContext 返回拷打会话使用的上下文：**服务端 ctx**，不是任务的 per-task
// 执行上下文。
//
// 为什么不能共用 execContextFor：规划者判「全部目标 met」时引擎会 cancelExec
// (AbortGoalMet)，而拷打正是在那次盖章之后才起会话的——那条路是拷打最常见的中断原因
// （一行"拷打未完成：context canceled"，然后按规划者结论放行）。任务的删除/超时由
// runInterrogation 前后的显式检查负责，拷打自己的墙钟由 agents.run_seconds 兜住。
//
// 抽成方法而不是内联，是为了让这条决定可以被用例钉住（见 interrogation_gate_test.go）。
func (s *Server) interrogationContext() context.Context { return s.ctx }

// interrogationPlan 决定这一轮该不该跑、算不算预算内的轮次。
//
// 抽成纯函数是因为它是「reject 到底有多大约束力」的全部：预算用尽后直接采纳，等于
// 规划者的返工从来没被复核过（reject 只买到"再按一次按钮"）。规则：
//   - 预算内（Runs < budget）→ 正常跑，计入预算；
//   - 预算用尽但上一轮判了未通过、且还没补验过 → 给一轮**不计预算**的补验轮，
//     专门确认"上一轮的缺口到底补上没有"；
//   - 其它（已通过 / 已补验过 / 无法判定且无缺口）→ 不再问，由调用方按"未验收"记账。
type interrogationPlan struct {
	Run      bool
	Clearing bool // 补验轮：不占预算，只验上次的缺口
}

func planInterrogation(prev db.GoalInterrogationState, budget int) interrogationPlan {
	if budget <= 0 {
		return interrogationPlan{}
	}
	if prev.Runs < budget {
		return interrogationPlan{Run: true}
	}
	if prev.LastVerdict == "reject" && prev.GapFactID > 0 && prev.FreeRounds < db.MaxFreeInterrogationRounds {
		return interrogationPlan{Run: true, Clearing: true}
	}
	return interrogationPlan{}
}

// runInterrogation 真正跑一轮拷打（串行队列已保证同一时刻只有一个在这里）。
//
// 收尾一律走 finishInterrogationJob：它负责把 pending 标记/计数清掉，并在本任务最后一轮
// 结束时唤醒规划者，让"done 等拷打"那道闸门重新评估。任何提前返回都不能绕过它，
// 否则这个任务的 done 会被一个永远清不掉的 pending 卡住。
func (s *Server) runInterrogation(job interrogationJob) {
	if s == nil || s.m == nil || s.engine == nil || s.ctx == nil || s.ctx.Err() != nil {
		return // 进程关停：队列剩下的轮次由下次启动的 pending 恢复接手
	}
	// 收尾钩子：清 pending 标记、计数减一，最后一轮结束时唤醒规划者。必须装在**任务解析
	// 之前**——这条函数有八九个提前返回（任务已删、目标被删、预算关闭、暂停…），漏一个
	// 就会把这个任务的 done 永久卡在"还有一轮拷打没出结论"。
	// keepPending=true 用于「这一轮没跑/没落地，但任务之后可能继续」：暂停、
	// 删除屏障（删除可能失败后恢复）、进程关停。标记留着，恢复路径重新排队。
	keepPending := false
	defer func() { s.finishInterrogationJob(job.taskID, job.goalID, keepPending) }()

	t, ok := s.m.Task(job.taskID)
	if !ok || t == nil {
		return
	}
	// 删除屏障期间不起会话。但**必须保留 pending 标记**：删除可能失败（drain 超时、
	// DB 错误等），任务恢复后这一轮还没出结论，清掉标记等于把它当验收通过；删除
	// 成功时任务行连同 pending 一起消失，不会留下垃圾。abortTaskDelete 会补排。
	if s.engine.IsDeleting(t.ID) {
		keepPending = true
		return
	}
	// 超时/失败的终态任务不再拷打：它已经不是一个"进行中的交付"，结论落下去只会
	// 复活一个结算完的任务（done 才允许被 reject 打回）。
	if st := t.lifecycleSnapshot(); st.Status == "timeout" || st.Status == "failed" {
		return
	}
	// 暂停中不起会话，但**保留 pending 标记**：恢复时 requeuePendingInterrogations 会
	// 重新排队。之前是"跳过且不计次"，而 met 的目标不会再 prove 一次，于是这一次盖章
	// 就永远没有验收——暂停变成了绕过闸门的后门。
	if s.engine.IsPaused(t.ID) {
		keepPending = true
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打排队中：任务已暂停（恢复后继续复核目标 #%d）", job.goalID)})
		return
	}
	budget := s.taskInterrogationRounds(t)
	if budget <= 0 {
		return
	}
	goal, err := t.Store.GetNode(job.goalID)
	if err != nil || goal == nil || goal.Kind != db.KindGoal {
		return // 目标已被删除
	}
	// 盖章之后目标可能已被别的路径退回（人改目标、上一个目标被拷打退回后规划者重排），
	// 只有当前仍是 met 才值得拷。这一条同时挡住了重复入队的空转。
	if goal.State != "met" {
		return
	}
	prev, err := t.Store.GoalInterrogation(job.goalID)
	if err != nil {
		// 读不到状态就不能判预算（零值会让预算复位、GapFactID 关卡消失），也不能
		// 假装"没问题"：标成未验收，并把原因写给人看。
		log.Printf("[拷打] 任务 %s 目标 #%d 读取拷打状态失败：%v", t.ID, job.goalID, err)
		_ = t.Store.MarkGoalInterrogationUnverified(job.goalID, "读取拷打状态失败，该完成声明未被复核")
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未能开始：读取状态失败（%v）。目标 #%d 标为「未经复核」", err, job.goalID)})
		return
	}
	plan := planInterrogation(prev, budget)
	if !plan.Run {
		s.reportInterrogationSettled(t, job.goalID, prev, budget)
		return
	}
	bundle := s.agentsForTask(t)
	if bundle == nil || bundle.itg == nil || !bundle.itg.Ready() {
		// 没有可用 LLM 就诚实地不拷打：不能让"没跑起来"看起来像"拷打通过"。
		_ = t.Store.MarkGoalInterrogationUnverified(job.goalID, "当前没有可运行的 LLM 配置，该完成声明未被复核")
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未启动：当前没有可运行的 LLM 配置（目标 #%d 标为「未经复核」）", job.goalID)})
		return
	}
	evidenceIDs, err := goalEvidenceIDs(t.Store, job.goalID)
	if err != nil {
		// 读不到证据清单就不能问：空清单会被拷打者当成"规划者没给证据"，把合法完成误打回。
		// 失败方向必须关（标未验收），不能退化成无证据。
		log.Printf("[拷打] 任务 %s 目标 #%d 读取证据清单失败：%v", t.ID, job.goalID, err)
		_ = t.Store.MarkGoalInterrogationUnverified(job.goalID, "读取证据清单失败，该完成声明未被复核")
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未能开始：读取证据清单失败（%v）。目标 #%d 标为「未经复核」", err, job.goalID)})
		return
	}
	goalText := goalPayloadText(goal)
	taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
	req := agent.InterrogationRequest{
		GoalID:     job.goalID,
		GoalText:   goalText,
		Round:      prev.Runs + 1,
		Budget:     budget,
		Clearing:   plan.Clearing,
		PriorRuns:  prev.Runs,
		PriorNote:  prev.LastSummary,
		EvidenceID: evidenceIDs,
		SourceRoot: s.interrogationSourceRoot(t),
		Notes:      s.interrogationNotes(t, goalText),
	}
	if plan.Clearing {
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "round",
			Summary: fmt.Sprintf("补验轮（%d 轮预算已用尽，只验上一轮缺口）· 目标 #%d", budget, job.goalID)})
	} else {
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "round",
			Summary: fmt.Sprintf("第 %d/%d 轮拷打 · 目标 #%d", req.Round, budget, job.goalID)})
	}
	// 用服务端 ctx，**不用**任务的 per-task 执行上下文。
	//
	// execContextFor 拿到的 ctx 会被「规划者判定全部目标 met」时的 cancelExec 取消
	// （engine.go 的 AbortGoalMet），而拷打恰恰是在那一刻之后才起会话的——那条路是
	// 拷打最常见的中断原因，表现为一行"拷打未完成：context canceled"然后按规划者结论
	// 放行。任务被删/超时由 runInterrogation 前后的显式检查负责，拷打自身的墙钟由
	// agents.run_seconds 兜住，都不需要这个 ctx。
	ctx := s.interrogationContext()
	var res agent.InterrogationResult
	var runErr error
	// Begin/End 必须成对且抗 panic：ActiveLLMCalls 参与并发 reconcile 与空闲判定，
	// 漏一次 End 会让这个任务永远"像在调 LLM"。
	func() {
		s.engine.BeginLLMCall(t.ID)
		defer s.engine.EndLLMCall(t.ID)
		res, runErr = bundle.itg.Interrogate(ctx, taskNum, s.m.Assets(), t.Store, req, func(r db.Activity) {
			s.engine.emitActivity(t, r)
		})
	}()
	if runErr != nil {
		// 进程关停导致的中断不是"复核没做成"：留着 pending 标记，下次启动重新排队，
		// 别给它扣一顶「未经复核」的帽子（那会污染完成态，而且要等下一轮 pass 才洗掉）。
		if s.ctx.Err() != nil {
			keepPending = true
			return
		}
		// 失败不计次数（同一目标下次被盖章时还能再问），但必须标"未验收"：这次复核
		// 确实没发生，不能因为"是基础设施的错"就把目标算成被验证过。
		log.Printf("[拷打] 任务 %s 目标 #%d 未能完成：%v", t.ID, job.goalID, runErr)
		_ = t.Store.MarkGoalInterrogationUnverified(job.goalID,
			"拷打会话未能跑完（"+truncateForActivity(runErr.Error(), 120)+"），该完成声明未被复核")
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未完成：%v（不计入拷打次数；目标 #%d 标为「未经复核」）", runErr, job.goalID)})
		return
	}
	// 拷打期间任务可能被删/被替换/被暂停/已收尾：重新解析当前句柄再落地，别对着旧句柄写。
	// 只有当前仍是「进行中」才允许改目标状态与唤醒：超时/失败的终态已经结算完，迟到结论
	// 绝不能把它拉回 running（那会绕过超时上限、重置计时器）。暂停中的任务可以落结论
	// （reject 只改目标、写缺口），但 applyInterrogation 不会解除暂停。
	cur, stillThere := s.m.Task(job.taskID)
	if !stillThere {
		return
	}
	apply, terminal := decideInterrogationApply(cur, s.engine.IsDeleting(job.taskID))
	if !apply {
		if terminal == interrogationDropDeleting {
			// 结论到达时任务正在删除：删除成功则结果随任务消失；删除被中止时这一轮
			// 没落地，必须保留 pending 让 abortTaskDelete 补排，不能当已出结论。
			keepPending = true
		} else if cur != nil && terminal != "" {
			s.dropLateInterrogationResult(cur, job.goalID, terminal)
		}
		return
	}
	s.applyInterrogation(cur, job.goalID, res, plan.Clearing)
}

const interrogationDropDeleting = "deleting"

// dropLateInterrogationResult 收尾「结论到达时任务已落 timeout/failed」的丢弃路径。
//
// 丢弃结果可以（终态已结算，不能把任务拉回 running），但不能只留一条给人看的活动：
// 这一轮确实没验收，目标仍停在 met、状态里却没有痕迹——任务之后若被复活/重判，
// 它就和一个真的通过验收的目标无法区分。必须像其它失败路径一样标「未经复核」。
func (s *Server) dropLateInterrogationResult(cur *Task, goalID int64, terminal string) {
	log.Printf("[拷打] 任务 %s 目标 #%d 的结论在任务收尾（%s）后到达，丢弃本轮结果", cur.ID, goalID, terminal)
	reason := fmt.Sprintf("拷打结论到达时任务已收尾（%s），本轮作废，该完成声明未被复核", terminal)
	if cur.Store != nil {
		if err := cur.Store.MarkGoalInterrogationUnverified(goalID, reason); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 标记未验收失败：%v", cur.ID, goalID, err)
		}
	}
	s.engine.emitActivity(cur, db.Activity{Worker: "interrogator", Kind: "text",
		Summary: fmt.Sprintf("拷打结论到达时任务已收尾（%s），本轮作废；目标 #%d 标为「未经复核」", terminal, goalID)})
}

// decideInterrogationApply 判定拷打结论到达时能否落地：
//   - 句柄为空或任务正在删除 → 丢弃（terminal=interrogationDropDeleting）；
//   - 任务已落 timeout/failed 终态 → 丢弃并返回该状态名（不能把结算完的任务拉回 running）；
//   - 其余（含暂停中、done 后被 reject 拉回）→ 照常落地。
func decideInterrogationApply(cur *Task, deleting bool) (apply bool, terminal string) {
	if cur == nil || deleting {
		return false, interrogationDropDeleting
	}
	switch st := cur.lifecycleSnapshot().Status; st {
	case "timeout", "failed":
		return false, st
	}
	return true, ""
}

// reportInterrogationSettled 处理「这一轮不再跑」的三种收尾：已通过 / 预算用尽仍未通过 /
// 无法判定。三者都必须留下可查的痕迹——尤其后两种，它们是"没验收却放行"。
func (s *Server) reportInterrogationSettled(t *Task, goalID int64, prev db.GoalInterrogationState, budget int) {
	switch {
	case prev.LastVerdict == "pass":
		return // 已经验收通过，无需再问
	case prev.LastVerdict == "reject":
		reason := fmt.Sprintf("拷打预算用尽（%d 轮 + %d 轮补验）且最后一轮未通过，缺口未复审",
			budget, prev.FreeRounds)
		if prev.LastSummary != "" {
			reason += "：" + prev.LastSummary
		}
		if err := t.Store.MarkGoalInterrogationUnverified(goalID, reason); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 标记未验收失败：%v", t.ID, goalID, err)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打次数用尽且最后一轮未通过：目标 #%d 按上限放行，%s（缺口见事实 #%d），"+
				"任务完成态将标注「未经复审」", goalID, reason, prev.GapFactID)})
	default:
		// insufficient / 空判定：模型最省力的选项，绝不能当成通过。
		if err := t.Store.MarkGoalInterrogationUnverified(goalID, "拷打无法判定（insufficient），该完成声明未被验收"); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 标记未验收失败：%v", t.ID, goalID, err)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未能判定目标 #%d（%s）：不按通过计，任务完成态将标注「未经复审」",
				goalID, prev.LastSummary)})
	}
}

// finishInterrogationJob 收尾一轮拷打：清 pending 标记 + 计数减一，清空时唤醒规划者。
//
// keepPending=true 用于"这一轮没跑/没落地但任务可能继续"（暂停、删除屏障、关停）：
// 标记留着，恢复后重新排队。
func (s *Server) finishInterrogationJob(taskID string, goalID int64, keepPending bool) {
	if s == nil || s.m == nil || s.engine == nil {
		return
	}
	s.clearInterrogationQueued(taskID, goalID)
	if t, ok := s.m.Task(taskID); ok && t != nil && goalID > 0 && !keepPending {
		if err := t.Store.SetGoalInterrogationPending(goalID, false); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 清除 pending 失败：%v", taskID, goalID, err)
		}
	}
	if s.engine.endInterrogation(taskID) > 0 {
		return // 本任务还有轮次在排队/在跑，等它们都清了再唤醒一次
	}
	// 唤醒规划者重新评估：结论已出 → 要么可以收尾（done 闸门放行），要么目标已被退回、
	// 该按缺口继续。没有这一步，被推迟的 done 就只能等下一次心跳。
	if t, ok := s.m.Task(taskID); ok && t != nil && !s.engine.IsDeleting(t.ID) {
		t.Notify()
	}
}

// resumePendingInterrogations 在启动时把「重启前没跑完的拷打」重新排队。
//
// 没有这一步，拷打队列的内存性会把"已盖章但没出结论"变成一个静默通过：目标保持 met、
// 任务照常 done，而图里没有任何痕迹说明它没被验收过（pending 标记只解决"看得见"，
// 恢复排队才让它真的被问一次）。
func (s *Server) resumePendingInterrogations() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	rows, err := s.m.pg.PendingInterrogations()
	if err != nil {
		log.Printf("[拷打] 启动恢复：读取 pending 失败：%v", err)
		return
	}
	n := 0
	for _, p := range rows {
		t, ok := s.m.Task(p.TaskID)
		if !ok || t == nil {
			// 任务已删除/不在内存：清掉残留 pending，否则它会被永久算作「未出结论」。
			if err := s.m.pg.ClearGoalInterrogationPending(p.GoalID); err != nil {
				log.Printf("[拷打] 启动恢复：清理任务 %s 目标 #%d 残留 pending 失败：%v", p.TaskID, p.GoalID, err)
			}
			continue
		}
		if st := t.lifecycleSnapshot(); st.Status == "timeout" || st.Status == "failed" {
			// 终态任务不再拷打：标记同样要清掉，不能让一个已结算的任务永久挂着 pending。
			if err := t.Store.SetGoalInterrogationPending(p.GoalID, false); err != nil {
				log.Printf("[拷打] 启动恢复：清理终态任务 %s 目标 #%d 的 pending 失败：%v", p.TaskID, p.GoalID, err)
			}
			continue
		}
		s.enqueueInterrogation(p.TaskID, p.GoalID)
		n++
	}
	if n > 0 {
		log.Printf("[拷打] 启动恢复：重新排队 %d 轮重启前未出结论的拷打", n)
	}
}

// requeuePendingInterrogations 把某个任务下「已入队但没跑完」的拷打重新排队（恢复路径用）。
func (s *Server) requeuePendingInterrogations(t *Task) {
	if s == nil || t == nil || t.Store == nil {
		return
	}
	ids, err := t.Store.PendingInterrogationGoalIDs()
	if err != nil {
		log.Printf("[拷打] 任务 %s 恢复排队：读取 pending 失败：%v", t.ID, err)
		return
	}
	for _, goalID := range ids {
		s.enqueueInterrogation(t.ID, goalID)
	}
	if len(ids) > 0 {
		log.Printf("[拷打] 任务 %s 恢复：重新排队 %d 轮暂停期间未跑的拷打", t.ID, len(ids))
	}
}

// emitVerificationSummary 在任务落 done 时把「有多少目标其实没被验收」说出来。
//
// 为什么放在收尾这一跳而不是只靠每轮活动的日志：完成态是会被导出、被推送、被人当结论
// 引用的那个对象。它自己不说，读的人就会把"任务完成"读成"目标都被验收过"。
func emitVerificationSummary(e *Engine, t *Task) {
	if e == nil || t == nil || t.Store == nil {
		return
	}
	sum, err := t.Store.VerificationSummary()
	if err != nil {
		log.Printf("[拷打] 任务 %s 汇总验收状态失败：%v", t.ID, err)
		return
	}
	if sum.Goals <= 0 {
		return
	}
	// 没有任何目标留下拷打记录（功能关闭 / 目标没有经 prove_goal 盖章）：这不是"验收
	// 通过/不通过"，而是"没做验收"。此时不该冒出一条「0/N 个目标经拷打通过」的误导播报。
	noRecord := sum.Goals - sum.Verified - sum.Unverified - sum.Pending
	if noRecord < 0 {
		noRecord = 0
	}
	if sum.Verified == 0 && sum.Unverified == 0 && sum.Pending == 0 {
		return
	}
	if sum.Unverified == 0 && sum.Pending == 0 && noRecord == 0 {
		e.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("验收汇总：%d/%d 个目标经拷打通过", sum.Verified, sum.Goals)})
		return
	}
	parts := []string{fmt.Sprintf("%d 个目标中 %d 个通过", sum.Goals, sum.Verified)}
	if sum.Unverified > 0 {
		parts = append(parts, fmt.Sprintf("%d 个未经有效验收", sum.Unverified))
	}
	if sum.Pending > 0 {
		parts = append(parts, fmt.Sprintf("%d 轮拷打未出结论", sum.Pending))
	}
	if noRecord > 0 {
		parts = append(parts, fmt.Sprintf("%d 个目标没有拷打记录（未经复核）", noRecord))
	}
	e.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
		Summary: "验收汇总：" + strings.Join(parts, "、") + "——本次完成的验收结论不完整，见各目标「未经复审」标记"})
}


// applyInterrogation 按结论落地：reject 退回目标 + 写一条「拷打发现」事实 + 唤醒规划者；
// pass 放行并清掉「未经复审」标记；insufficient 只放行但显式标成未验收。
func (s *Server) applyInterrogation(t *Task, goalID int64, res agent.InterrogationResult, clearing bool) {
	if t == nil {
		return
	}
	st, err := t.Store.BumpGoalInterrogationRound(goalID, res.Verdict, res.Summary, clearing)
	if err != nil {
		// 状态写不进去就不能按结论改目标：退回/放行都要以「这一轮已记账」为前提，否则
		// 预算不扣、缺口关卡也记不下。此时既不放行也不打回，标成未验收交给收尾汇总说话。
		log.Printf("[拷打] 任务 %s 目标 #%d 记录拷打状态失败：%v", t.ID, goalID, err)
		_ = t.Store.MarkGoalInterrogationUnverified(goalID, "拷打结论写回失败，该完成声明未经有效验收")
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打结论落库失败（%v）· 目标 #%d 保持原状态并标为「未经复核」", err, goalID)})
		return
	}
	roundLabel := fmt.Sprintf("第 %d 轮", st.Runs)
	if clearing {
		roundLabel = "补验轮"
	}
	switch res.Verdict {
	case "reject":
		// 退回目标：先改状态再写事实，顺序反了就会有一瞬间"目标是 met、但图里已经多出
		// 一条说它没做完的证据"，规划者那一轮可能正好在这个窗口里把任务判完成。
		if err := t.Store.SetNodeState(goalID, "open"); err != nil {
			// 目标没能退回，就不能只把结论记在 payload 里：标成未验收并说明，别让一个
			// 已记 reject 的目标继续以 met 静默通过。
			log.Printf("[拷打] 任务 %s 目标 #%d 退回失败：%v", t.ID, goalID, err)
			_ = t.Store.MarkGoalInterrogationUnverified(goalID, "拷打判未通过但目标退回失败，完成声明仍为 met 且未经有效验收")
			s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
				Summary: fmt.Sprintf("拷打未通过但目标 #%d 退回失败（%v）：保持 met 并标为「未经复核」", goalID, err)})
			s.emitInterrogationDetail(t, goalID, res, st)
			return
		}
		factID := s.recordInterrogationGap(t, goalID, res)
		// 关卡：记下缺口事实 id，prove_goal 会要求下一次的证据比它更新（见
		// db.GoalInterrogationState.GapFactID）。没有这一步，规划者原样再盖一次章就能过。
		if factID > 0 {
			if err := t.Store.SetGoalGapFact(goalID, factID); err != nil {
				log.Printf("[拷打] 任务 %s 目标 #%d 记录缺口事实 id 失败：%v（退回后仍可盖旧证据）", t.ID, goalID, err)
			}
		}
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打未通过（完成度 %d%%）·%s：目标 #%d 已退回，缺口 %d 条%s",
				res.Completion, roundLabel, goalID, len(res.Gaps), factSuffix(factID))})
		s.emitInterrogationDetail(t, goalID, res, st)
		// 唤醒规划者继续补：目标已回到 open，它会按「拷打发现」这条事实重新派意图。
		// revert 后任务可能已经是 done（盖章与拷打不同步），reviveTask 负责把终态拉回；
		// 但**暂停中的任务不能被这里解除暂停**（admitTask 会清 paused）——只留缺口和已
		// open 的目标，等用户点继续时规划者自然会看到它们。
		if t.lifecycleSnapshot().Paused || s.engine.IsPaused(t.ID) {
			s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
				Summary: fmt.Sprintf("任务已暂停：目标 #%d 已退回 open、缺口已记录，恢复后按缺口继续", goalID)})
			return
		}
		// 超时收尾进行中：结论只负责改目标、写缺口；终态由 settleTask 统一落（它会看到
		// open 目标并落 timeout）。此时 reviveTask/admitTask 只会改动 queued/paused 等
		// 生命周期字段，随后又被终态覆盖，留下 timeout+queued 之类的脏状态。
		if s.engine.isSettling(t.ID) {
			s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
				Summary: fmt.Sprintf("任务正在超时收尾：目标 #%d 已退回 open、缺口已记录，不再复活任务", goalID)})
			return
		}
		s.reviveTask(t)
		t.Notify()
	case "insufficient":
		// insufficient 是模型最省力的选项（不用给可执行缺口、不用抽检源码），而它是
		// "无法判定"而不是"通过"。目标保持 met（否则会无限重问），但必须标成未验收。
		if err := t.Store.MarkGoalInterrogationUnverified(goalID, "拷打无法判定（"+res.Summary+"）"); err != nil {
			log.Printf("[拷打] 任务 %s 目标 #%d 标记未验收失败：%v", t.ID, goalID, err)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打无法判定（%s）· 目标 #%d 未验收即放行：%s",
				roundLabel, goalID, res.Summary)})
		s.emitInterrogationDetail(t, goalID, res, st)
	default: // pass
		s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "text",
			Summary: fmt.Sprintf("拷打通过（完成度 %d%%）·%s：目标 #%d 逐维找茬后已无更深可执行方向，放行（累计 %d 轮）",
				res.Completion, roundLabel, goalID, st.Runs)})
		s.emitInterrogationDetail(t, goalID, res, st)
	}
}

// recordInterrogationGap 把拷打缺口写成一条 fact 节点，作为规划者下一轮的"材料性新证据"。
//
// 为什么必须落成 fact 而不是只写活动记录：规划者每轮只看态势里的 facts（活动流是给
// 人看的），一条只存在于活动里的"没做完"它根本读不到，于是会把同一个目标原样再盖一次章。
// 不建边：derived_from 的语义是"从事实/发现派生出意图"，这里的事实派生自一次验收，
// 挂错边会污染血缘口径；summary 里带目标 id，规划者据此对得上。
func (s *Server) recordInterrogationGap(t *Task, goalID int64, res agent.InterrogationResult) int64 {
	summary := fmt.Sprintf("[拷打未通过 · 目标 #%d] %s（完成度 %d%%）", goalID, res.Summary, res.Completion)
	detail := "拷打者判定这个目标的完成声明不成立，退回待补。缺口清单：\n- " + strings.Join(res.Gaps, "\n- ")
	payload := map[string]any{
		"summary":    summary,
		"detail":     detail,
		"evidence":   truncateForActivity(res.Evidence, 2000),
		"confidence": "observed",
		"source":     "interrogation",
		"goal_id":    goalID,
		"completion": res.Completion,
	}
	id, err := t.Store.AddNode(db.KindFact, payload, 8, "confirmed", db.InterrogatorAgentKey, nil)
	if err != nil {
		log.Printf("[拷打] 任务 %s 写入拷打发现失败：%v", t.ID, err)
		return 0
	}
	return id
}

// emitInterrogationDetail 把完整结论（缺口、查证过程、第几轮）落成一条带 detail 的
// 活动，供人在任务会话里回看；summary 已经说结论，detail 是"为什么"。
func (s *Server) emitInterrogationDetail(t *Task, goalID int64, res agent.InterrogationResult, st db.GoalInterrogationState) {
	detail := map[string]any{
		"goal_id": goalID, "verdict": res.Verdict, "completion": res.Completion,
		"summary": res.Summary, "gaps": res.Gaps, "runs": st.Runs,
	}
	raw, _ := json.MarshalIndent(detail, "", "  ")
	body := string(raw)
	if ev := strings.TrimSpace(res.Evidence); ev != "" {
		body += "\n\n【查证过程】\n" + ev
	}
	s.engine.emitActivity(t, db.Activity{Worker: "interrogator", Kind: "result",
		NodeID: &goalID, Summary: fmt.Sprintf("拷打结论 · 目标 #%d：%s", goalID, res.Verdict), Detail: body})
}

func factSuffix(factID int64) string {
	if factID <= 0 {
		return ""
	}
	return fmt.Sprintf("，已写入事实 #%d", factID)
}

// goalPayloadText 取目标原文（payload.text），供拷打提示词使用。
func goalPayloadText(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return strings.TrimSpace(p.Text)
}

// goalEvidenceIDs 列出规划者用来证明该目标的证据节点（evidence --proves--> goal）。
//
// 由服务端现查而不是让模型自己找：证据清单是这次验收的输入，如果连"哪些节点被当作
// 证据"都要拷打者从图里猜，它就只能靠 summary 认定，等于没有验收。
//
// 出错必须往上抛（fail-closed）：退化成空清单会被 renderInterrogationInput 写成
// 「规划者没有给出任何证据节点」，把一次合法完成误判成无证据。
func goalEvidenceIDs(ts *db.ExplorationStore, goalID int64) ([]int64, error) {
	if ts == nil || goalID <= 0 {
		return nil, nil
	}
	return ts.ProvesSources(goalID)
}

// interrogationSourceRoot 给出本任务被测源码根的绝对路径（没有源码目录时 ""）。
// 拷打必须能 Read 真实文件，否则"抽检"就退化成复述摘要——那正是它要抓的病。
func (s *Server) interrogationSourceRoot(t *Task) string {
	if abs, ok := s.taskSourceAbs(t); ok {
		return abs
	}
	return ""
}

// interrogationNotes 给拷打者补两条它会用到的口径：目标里的量化要求（覆盖度类目标
// 必须对账）、以及本任务的操作约束条数（约束范围内的"未覆盖"不算缺口）。
func (s *Server) interrogationNotes(t *Task, goalText string) []string {
	var notes []string
	if strings.Contains(goalText, "%") {
		notes = append(notes, "目标里带百分比：必须用 coverage / routes_expected / sourceref/index/routes.txt 这类独立口径对账，禁止沿用 Agent 自己登记的数字。")
	}
	if cs, err := t.Store.ListConstraints(); err == nil && len(cs) > 0 {
		notes = append(notes, fmt.Sprintf("本任务有 %d 条操作约束（见系统注入的约束块）：约束范围外的模块不算缺口。", len(cs)))
	}
	return notes
}

func truncateForActivity(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…（已截断）"
}

// ---- 种子化：agent 行 + 提示词 + 工具绑定 + pua skill ----

// settingInterrogatorSeeded 记录拷打 Agent 已完成种子化（一次性）。
const settingInterrogatorSeeded = "interrogator_agent_seeded_v1"

// settingInterrogatorPuaBound 记录 pua 已绑给拷打 Agent（记的是 agent id，理由同
// finding_reviewer：agent 删了重建会变成新 id，只记布尔值会永久失去补绑机会；
// 用户主动解绑时 id 不变，这里就不再覆盖人的决定）。
const settingInterrogatorPuaBound = "interrogator_pua_bound_v1"

// interrogatorToolKeys 是拷打要绑定的内置工具清单。它们由 wireTools/BuiltinToolSeeds
// 建行，默认只绑给 planner/worker/pentest 之类——而 ToolResolve 会**丢掉**未绑定给该
// agent 的工具行，所以少了这一步，拷打者会拿到一个空工具面（只能靠读态势回答问题）。
func interrogatorToolKeys() []string {
	return []string{
		"graph_overview", "list_findings", "list_facts", "node_detail", "expand_digest",
		"get_worker_output", "get_worker_trace", "search_all_worker_traces",
		"list_goals", "list_assets", "list_untested_assets", "list_companies",
	}
}

// recordInterrogationToolName 是拷打提交结论的工具名（工具本体在 agent 包里）。
const recordInterrogationToolName = "record_interrogation_result"

// seedInterrogator 建立「拷打者」(key=interrogator)：agent 行、默认提示词、读工具绑定、
// 结论工具的 tools 行、pua skill 可见性。
//
// 必须幂等：每次启动都跑，已有行/用户改过的绑定都保留（SeedTool 首插入 only、
// AddAgentToToolBinding 是追加式）。
func (s *Server) seedInterrogator() error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	// 结论工具必须先有 tools 行：没有行的话 ToolResolve 会把它当"未知工具"直接放行给
	// 所有 agent——那等于把"打回目标"的能力开放给每一个会话。
	tsx := agent.NewToolSet(nil, db.InterrogatorAgentKey)
	tool := tsx.InterrogationResultTool()
	schema, err := json.Marshal(tool.InputSchema())
	if err != nil {
		return err
	}
	bindings, err := json.Marshal([]string{db.InterrogatorAgentKey})
	if err != nil {
		return err
	}
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, bindings); err != nil {
		return err
	}
	if err := s.m.pg.AddAgentToToolBinding(db.InterrogatorAgentKey, interrogatorToolKeys()); err != nil {
		return err
	}

	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// 与 finding_reviewer 用同一把 advisory lock 的下一号：并发启动的多个实例只会有一个
	// 真正插入 agent 行（另一个走 ON CONFLICT 后回读）。
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7337741012)`); err != nil {
		return err
	}
	const desc = "拷打者：规划者把目标标记完成时由平台自动起会话，加载 PUA 方法对这次「完成声明」做对抗式验收——真的做完了吗、完成度多少、是否只是自证、缺口在哪；判不通过就把目标退回并唤醒规划者继续。"
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled,max_turns,run_seconds)
	VALUES ($1,'目标拷打',$2,'assistant',false,true,$3,$4)
ON CONFLICT (key) DO NOTHING RETURNING id`, db.InterrogatorAgentKey, desc,
		interrogatorMaxTurns, interrogatorRunSeconds).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id == 0 {
		if err := tx.QueryRow(`SELECT id FROM agents WHERE key=$1`, db.InterrogatorAgentKey).Scan(&id); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	a, err := s.m.pg.GetAgentByKey(db.InterrogatorAgentKey)
	if err != nil || a == nil {
		return err
	}
	// 提示词跟随内置版本升级，但用户改过就保留（见 ensureBuiltinPrompt）。用哈希标记
	// 而不是"首插入 only"，否则之后修提示词（比如补上 evidence 必填）老库永远收不到。
	if err := s.ensureInterrogatorPrompt(a.ID); err != nil {
		return err
	}
	if err := s.bindPuaToInterrogator(a.ID); err != nil {
		return err
	}
	// 预算回填不算种子化失败：标记只在写成功后置位，所以下次启动会重试；把它变成
	// 返回错误会让 pua 绑定这条更重要的接线看起来没做成。
	if err := s.migrateInterrogatorBudget(); err != nil {
		log.Printf("[拷打] 回填会话预算（max_turns/run_seconds）失败：%v", err)
	}
	return nil
}

// settingInterrogatorPromptHash 记录系统最后一次写入拷打提示词的 sha256（同 finding_reviewer）。
const settingInterrogatorPromptHash = "interrogator_prompt_hash"

// ensureInterrogatorPrompt 保证拷打 Agent 的提示词存在，且在仍是系统正文时跟随
// InterrogatorDefaultTmpl 升级；用户编辑过就一个字不动。
func (s *Server) ensureInterrogatorPrompt(agentID int64) error {
	if s == nil || s.m == nil || s.m.pg == nil || agentID <= 0 {
		return nil
	}
	var knownHash string
	if v, ok, err := s.m.pg.GetSetting(settingInterrogatorPromptHash); err == nil && ok {
		knownHash = v
	}
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	newHash, err := ensureBuiltinPrompt(tx, agentID, agent.InterrogatorDefaultTmpl, knownHash)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,$2)
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, settingInterrogatorPromptHash, newHash); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateInterrogatorBudget 给老库的拷打 agent 行补上轮数/时长预算（一次性）。
//
// 为什么需要迁移：seedInterrogator 的 INSERT 最初只写了 key/name/desc/role/builtin/enabled，
// max_turns 与 run_seconds 落到表默认（0=不限轮数、1200s）。on conflict do nothing 之后
// 这一行再也不会被 INSERT 修正，于是"拷打能跑多少轮"实际上没有任何硬约束。
// 只在 max_turns=0 且 run_seconds 还是默认值时修，用户显式调过的不覆盖。
func (s *Server) migrateInterrogatorBudget() error {
	if v, ok, err := s.m.pg.GetSetting(settingInterrogatorBudgetSeeded); err == nil && ok && v == "1" {
		return nil
	}
	if _, err := s.m.pg.Exec(`UPDATE agents SET max_turns=$2, run_seconds=$3
WHERE key=$1 AND max_turns=0 AND run_seconds>=1200`, db.InterrogatorAgentKey,
		interrogatorMaxTurns, interrogatorRunSeconds); err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingInterrogatorBudgetSeeded, "1")
}

// bindPuaToInterrogator 把 pua skill 加进拷打 Agent 的可见 skill（一次性，见 setting 注释）。
func (s *Server) bindPuaToInterrogator(agentID int64) error {
	if agentID <= 0 {
		return nil
	}
	if v, ok, err := s.m.pg.GetSetting(settingInterrogatorPuaBound); err == nil && ok && v == strconv.FormatInt(agentID, 10) {
		return nil
	}
	if err := s.m.pg.ToggleSkillVisibility(agentID, puaSkillName, true); err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingInterrogatorPuaBound, strconv.FormatInt(agentID, 10))
}

// updateTaskInterrogation 设置本任务的「拷打次数」覆盖值。
//
// 请求体 `{"interrogation_rounds": null}` = 清除覆盖、跟随系统配置；`0` = 本任务关闭；
// `1..5` = 本任务每个目标最多被拷打几轮。只影响之后发生的盖章，不打断正在跑的队列——
// 改这个值的动机通常是"这个任务太贵/太重要"，而不是"立刻掐掉手上这一轮"。
func (s *Server) updateTaskInterrogation(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "任务正在删除，无法修改拷打次数")
		return
	}
	defer s.engine.decInflight(t.ID)

	var req struct {
		InterrogationRounds *int `json:"interrogation_rounds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if req.InterrogationRounds != nil {
		v := *req.InterrogationRounds
		if v < 0 || v > db.MaxInterrogationRounds {
			writeErr(w, 400, fmt.Sprintf("拷打次数需在 0 到 %d 之间（0=关闭）", db.MaxInterrogationRounds))
			return
		}
	}
	taskNum, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskNum <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	updated, err := s.m.pg.SetTaskInterrogationRounds(taskNum, req.InterrogationRounds)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if updated != nil {
		t.setInterrogationRoundsOverride(updated.InterrogationRounds)
	}
	effective := s.taskInterrogationRounds(t)
	summary := fmt.Sprintf("拷打次数已改为：%s（本任务每个目标最多拷打 %d 轮）", interrogationRoundsLabel(req.InterrogationRounds), effective)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	writeJSON(w, 200, map[string]any{
		"id":                   t.ID,
		"interrogation_rounds": t.interrogationRoundsOverride(), // null = 跟随系统配置
		"interrogation_rounds_effective": effective,
	})
}

// interrogationRoundsLabel 把覆盖值渲染成人话（用于活动记录与界面）。
func interrogationRoundsLabel(v *int) string {
	if v == nil {
		return "跟随系统配置"
	}
	if *v == 0 {
		return "本任务关闭"
	}
	return fmt.Sprintf("%d 轮", *v)
}
