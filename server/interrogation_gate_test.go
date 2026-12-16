package server

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestPlanInterrogationBudget 钉住「拷打预算怎么算」——这是 reject 到底有没有约束力的
// 全部逻辑。
//
// 背景（修复前）：`prev.Runs >= budget` 就直接采纳规划者结论，而默认预算 1 轮，所以
// 第一次 reject 之后，规划者重新盖一次章就自动通过、不会再被问。reject 于是只买到
// "再按一次按钮"。修复后补一轮**不计预算的补验轮**，只确认上次的缺口有没有补上；
// 累计补验次数有上限（MaxFreeInterrogationRounds），不会把预算变成无限。
func TestPlanInterrogationBudget(t *testing.T) {
	cases := []struct {
		name string
		prev db.GoalInterrogationState
		bud  int
		want interrogationPlan
	}{
		{"关闭", db.GoalInterrogationState{}, 0, interrogationPlan{}},
		{"首轮", db.GoalInterrogationState{}, 1, interrogationPlan{Run: true}},
		{"预算内第二轮", db.GoalInterrogationState{Runs: 1, LastVerdict: "reject", GapFactID: 9}, 2, interrogationPlan{Run: true}},
		{
			"预算用尽后 reject → 补验轮（不计预算）",
			db.GoalInterrogationState{Runs: 1, LastVerdict: "reject", GapFactID: 9},
			1, interrogationPlan{Run: true, Clearing: true},
		},
		{
			"补验轮也 reject 过 → 不再问（按未验收放行，调用方负责标记）",
			db.GoalInterrogationState{Runs: 2, LastVerdict: "reject", GapFactID: 9, FreeRounds: 1},
			1, interrogationPlan{},
		},
		{
			"已通过 → 不再问",
			db.GoalInterrogationState{Runs: 1, LastVerdict: "pass"},
			1, interrogationPlan{},
		},
		{
			"无法判定且没有缺口事实 → 不再问",
			db.GoalInterrogationState{Runs: 1, LastVerdict: "insufficient"},
			1, interrogationPlan{},
		},
		{
			"reject 但没有缺口事实（写事实失败）→ 不能空放补验轮",
			db.GoalInterrogationState{Runs: 1, LastVerdict: "reject"},
			1, interrogationPlan{},
		},
	}
	for _, c := range cases {
		if got := planInterrogation(c.prev, c.bud); got != c.want {
			t.Fatalf("%s: planInterrogation(%+v, %d) = %+v，期望 %+v", c.name, c.prev, c.bud, got, c.want)
		}
	}
}

// TestInterrogationContextSurvivesGoalMet 钉住「拷打不会被自己触发的那个动作取消」。
//
// 机制：prove_goal 盖章 → 引擎判「所有目标 met」→ cancelExec(AbortGoalMet)。拷打是
// 盖章之后才起的异步会话，如果它取的是同一个 per-task 执行上下文，就会在第一次模型
// 调用途中被砍（captureRun 见 ctx.Err() 直接返回），表现为"拷打未完成：context canceled"
// 然后按规划者结论放行——同一个输入，跑不跑得完取决于排队时序，属于最难查的那类失效。
func TestInterrogationContextSurvivesGoalMet(t *testing.T) {
	e := NewEngine(nil)
	const taskID = "42"
	s := &Server{ctx: context.Background(), engine: e}

	// ① 任务执行上下文确实会因为「判定达成」被取消（这就是不能用它的理由）
	execCtx := e.execContextFor(s.ctx, taskID)
	if execCtx.Err() != nil {
		t.Fatal("刚取出的 per-task ctx 应当是活的")
	}
	e.cancelExec(taskID, agent.AbortGoalMet)
	if !errors.Is(context.Cause(execCtx), agent.AbortGoalMet) {
		t.Fatalf("任务执行上下文应被 AbortGoalMet 取消，实际 %v", context.Cause(execCtx))
	}

	// ② 拷打用的上下文不受影响
	if err := s.interrogationContext().Err(); err != nil {
		t.Fatalf("拷打上下文不该被任务完成取消（改用 execContextFor 会立刻红）：%v", err)
	}
	// ③ 它也不该是那个被取消的对象
	if s.interrogationContext() == execCtx {
		t.Fatal("拷打上下文不能复用任务执行上下文")
	}
}

// TestInterrogationsBlockDone 钉住「done 等拷打」：只要还有一轮拷打没出结论，
// 两个收尾点（planner 判 met / goalless 分支）都必须推迟落 done。
func TestInterrogationsBlockDone(t *testing.T) {
	s, task := newInterrogationServer(t)
	e := s.engine

	// 两轮未出结论：先记 2，再用一轮确认"还有一轮时不能放行"
	e.beginInterrogation(task.ID)
	e.beginInterrogation(task.ID)
	if got := e.pendingInterrogations(task.ID); got != 2 {
		t.Fatalf("待出结论的轮数 = %d，期望 2", got)
	}
	if !e.interrogationsBlockDone(task) {
		t.Fatal("还有 2 轮拷打没出结论时，done 必须被挡住")
	}
	if left := e.endInterrogation(task.ID); left != 1 {
		t.Fatalf("扣减后应剩 1 轮，实际 %d", left)
	}
	if !e.interrogationsBlockDone(task) {
		t.Fatal("还剩 1 轮时仍不能放行")
	}
	if left := e.endInterrogation(task.ID); left != 0 {
		t.Fatalf("扣减后应清零，实际 %d", left)
	}
	if e.interrogationsBlockDone(task) {
		t.Fatal("拷打都出结论后不该再挡 done")
	}
	// 多扣一次不能变成负数（否则后续判定会永远为真/永远为假）
	if left := e.endInterrogation(task.ID); left != 0 {
		t.Fatalf("重复扣减应钳在 0，实际 %d", left)
	}
}

// TestFinishInterrogationJobClearsPending 钉住「一轮拷打收尾」这一步：清 pending 标记 +
// 计数减一。
//
// 漏掉前者 → 重启后会反复重排同一轮（而结论早就出了）；漏掉后者 → 这个任务的 done 会被
// 一个永远清不掉的计数永久挡住，界面上就是"目标全绿但任务永远 running"。keepPending=true
// 是暂停路径：标记必须留着，恢复后重新排队，否则这次盖章永远不被验收。
func TestFinishInterrogationJobClearsPending(t *testing.T) {
	s, task := newInterrogationServer(t)
	goalID, err := task.Store.AddGoal(map[string]any{"text": "梳理 order 模块全部接口"}, "goals")
	if err != nil {
		t.Fatalf("add goal: %v", err)
	}

	s.engine.beginInterrogation(task.ID)
	if err := task.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatalf("mark pending: %v", err)
	}
	s.finishInterrogationJob(task.ID, goalID, false)
	if n := s.engine.pendingInterrogations(task.ID); n != 0 {
		t.Fatalf("收尾后待出结论计数应归零，实际 %d（会永久挡住 done）", n)
	}
	if ids, err := task.Store.PendingInterrogationGoalIDs(); err != nil || len(ids) != 0 {
		t.Fatalf("收尾后不应还留 pending 标记: %v %v", ids, err)
	}

	// 暂停路径：计数清掉，但标记留着（恢复后重新排队）
	s.engine.beginInterrogation(task.ID)
	if err := task.Store.SetGoalInterrogationPending(goalID, true); err != nil {
		t.Fatalf("mark pending: %v", err)
	}
	s.finishInterrogationJob(task.ID, goalID, true)
	if ids, err := task.Store.PendingInterrogationGoalIDs(); err != nil || len(ids) != 1 {
		t.Fatalf("暂停时 pending 标记必须保留（否则这次盖章永远不被验收）: %v %v", ids, err)
	}
	_ = task.Store.SetGoalInterrogationPending(goalID, false)
}

// TestSeedInterrogatorRunBudget 钉住「拷打会话有硬轮数与墙钟上限」。
//
// 修复前：seedInterrogator 的 INSERT 只写 key/name/desc/role/builtin/enabled，max_turns
// 与 run_seconds 落到表默认（0=不限轮数 / 1200s）。而消费队列是**一个 goroutine 服务所有
// 任务**，一次跑飞的拷打会把全平台的拷打堵十几分钟，代价落在别人的任务上。提示词里
// "控制在 12 次工具调用以内"是软的，只有这两列是硬的。
//
// 用例先把库恢复成"老库形态"（agent 行存在、预算为默认值、迁移标记缺失），再跑一次
// 种子化，断言迁移把预算补上——这正是老库升级时会走的路径。
func TestSeedInterrogatorRunBudget(t *testing.T) {
	s, _ := newInterrogationServer(t)
	pg := s.m.pg
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingInterrogatorBudgetSeeded); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE agents SET max_turns=0, run_seconds=1200 WHERE key=$1`, db.InterrogatorAgentKey); err != nil {
		t.Fatal(err)
	}
	if err := s.seedInterrogator(); err != nil {
		t.Fatalf("seedInterrogator: %v", err)
	}
	var maxTurns, runSecs int
	if err := pg.QueryRow(`SELECT max_turns, run_seconds FROM agents WHERE key=$1`, db.InterrogatorAgentKey).
		Scan(&maxTurns, &runSecs); err != nil {
		t.Fatalf("读取拷打 agent 预算: %v", err)
	}
	if maxTurns != interrogatorMaxTurns {
		t.Fatalf("max_turns = %d，期望 %d（0 = 不限轮数，会把串行队列拖死）", maxTurns, interrogatorMaxTurns)
	}
	if runSecs != interrogatorRunSeconds {
		t.Fatalf("run_seconds = %d，期望 %d", runSecs, interrogatorRunSeconds)
	}
}

// newInterrogationServer 起一个能落活动记录的最小 Server + 一个真实任务。
//
// 活动写入要经过 t.Store.AppendActivity（见 engine.appendActivity），所以任务必须是
// 库里的真行，不能用裸结构体凑。
func newInterrogationServer(t *testing.T) (*Server, *Task) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{pg: pg, dir: td, tasks: map[string]*Task{}}
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m),
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}

	pty, err := pg.CreateTask("拷打闸门", "梳理 order 模块全部接口并逐条确认权限", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = pg.DeleteTask(pty.ID)
	})
	m.LoadExisting()
	task, ok := m.Task(strconv.FormatInt(pty.ID, 10))
	if !ok || task == nil {
		t.Fatalf("任务 %d 未能从库里加载", pty.ID)
	}
	return s, task
}
