package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// newReviewServer 起一个带自动复核 Agent 的最小 Server：两条 agent（retester +
// finding_reviewer）、三个复核工具都绑到 finding_reviewer，然后是漏洞行。
//
// 工具行必须自己 seed：seedFindingReviewer 只做「追加绑定」，tools 行不存在时它静默
// 无效，reviewAgentReady 会把每一轮复核都当成"工具没配好"跳过——那会让所有用例变成
// 永远通过的空跑。
func newReviewServer(t *testing.T) (*Server, int64) {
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
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: td, tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	// hostToolSeeds 那条链路在真实启动时先跑；这里直接按最终形态 seed 成两个 agent。
	for _, tl := range s.findingRetestTools() {
		schema, _ := json.Marshal(tl.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey, db.FindingReviewAgentKey})
		if err := pg.SeedTool(tl.Name(), tl.Description(), schema, bindings); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.seedFindingReviewer(); err != nil {
		t.Fatal(err)
	}
	// 同包用例共用同一个库，且禁用状态会跟着库活下去：这里强制回到"配置齐全"，
	// 否则一个禁用 agent 的用例就能让后续用例全部静默跳过。
	if _, err := pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, db.FindingReviewAgentKey); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tools SET enabled=true WHERE key = ANY($1::text[])`, s.findingReviewToolKeys()); err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(0, 0, "review-server", "自动复核测试", "high", "summary", "original proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return s.findingRetestTools(), agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	agent.PromptOverride = func(string) (string, bool) { return agent.FindingReviewerDefaultPrompt, true }
	t.Cleanup(func() {
		cancel()
		waitRetestIdle(t, s)
		agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = oldAugment, oldResolve, oldPrompt
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = pg.DeleteFinding(fid)
		pg.Close()
	})
	return s, fid
}

// waitForReviewRows 等自动复核队列把会话跑完（队列是异步的，直接断言会读到 0 行）。
func waitForReviewRows(t *testing.T, s *Server, fid int64, want int) []*db.FindingRetest {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var rows []*db.FindingRetest
	for time.Now().Before(deadline) {
		var err error
		rows, err = s.m.pg.ListFindingRetests(fid)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) >= want {
			waitRetestIdle(t, s)
			return rows
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected %d review rows, got %d", want, len(rows))
	return nil
}

// TestAutomaticReviewCreatesConversationAndAllowsRetryAfterFailure 覆盖两件事：
//  1. 自动复核确实起了一个 agent_key=finding_reviewer 的会话，且行被标记 automatic；
//  2. 复核失败（模型没存结论 → 会话结束被判 failed）之后**还能再跑**。
//     第 2 点是旧代码最严重的坑：automatic 的全生命周期唯一索引会让失败一次就永久封死。
func TestAutomaticReviewCreatesConversationAndAllowsRetryAfterFailure(t *testing.T) {
	s, fid := newReviewServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("复核完毕，未保存结论")}}, "end_turn", llm.Usage{}, nil
	}})

	s.runFindingReview(fid)
	rows := waitForReviewRows(t, s, fid, 1)
	r := rows[0]
	if !r.Automatic {
		t.Fatal("review row is not marked automatic")
	}
	if r.Status != "failed" || r.Error == "" {
		t.Fatalf("expected sealed failure: status=%q error=%q", r.Status, r.Error)
	}
	if r.OriginalSeverity != db.SeverityHigh {
		t.Fatalf("original severity not carried from snapshot: %q", r.OriginalSeverity)
	}
	if r.ConversationID == nil {
		t.Fatal("missing conversation")
	}
	var agentKey string
	if err := s.m.pg.QueryRow(`SELECT agent_key FROM conversations WHERE id=$1`, *r.ConversationID).Scan(&agentKey); err != nil {
		t.Fatal(err)
	}
	if agentKey != db.FindingReviewAgentKey {
		t.Fatalf("conversation ran under %q, want %q", agentKey, db.FindingReviewAgentKey)
	}

	// 同一漏洞再触发一次：上一轮 failed 且没落结论，不算"已复核过"，必须允许重跑。
	s.runFindingReview(fid)
	rows = waitForReviewRows(t, s, fid, 2)
	if !rows[0].Automatic {
		t.Fatalf("retry did not create a new automatic review: %+v", rows[0])
	}
}

// TestAutomaticReviewAppliesSeverityAndBlocksRerun 覆盖复核的产出面：
// confirmed 必须带等级 → 漏洞等级被改写、状态改成已确认；同一证据版本下不再重跑；
// 证据版本变了才允许重跑。
func TestAutomaticReviewAppliesSeverityAndBlocksRerun(t *testing.T) {
	s, fid := newReviewServer(t)
	ctx := t.Context()

	r, conv, created, err := s.m.pg.CreateFindingReview(ctx, fid, nil)
	if err != nil || !created || conv == nil {
		t.Fatalf("create automatic review: created=%v err=%v", created, err)
	}
	if _, err := s.m.pg.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.RecordFindingReviewResult(ctx, conv.ID, db.VerdictConfirmed,
		"黑盒不可达，降级为 low", "入口段：接口 permission=内部接口（UserController.java:42）", db.SeverityLow); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}

	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Severity != db.SeverityLow || f.Status != db.FindingConfirmed {
		t.Fatalf("severity/status not applied: %q / %q", f.Severity, f.Status)
	}
	rows, _ := s.m.pg.ListFindingRetests(fid)
	if len(rows) != 1 || rows[0].ReviewedSeverity != db.SeverityLow || rows[0].OriginalSeverity != db.SeverityHigh {
		t.Fatalf("severity audit trail wrong: %+v", rows)
	}

	fresh, err := s.m.pg.HasFreshAutomaticReview(fid)
	if err != nil || !fresh {
		t.Fatalf("completed review on current evidence should be fresh: %v %v", fresh, err)
	}

	// 证据绑定被改 → 旧结论不再回答"现在还是不是这个级别"，应当允许重跑。
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	fresh, err = s.m.pg.HasFreshAutomaticReview(fid)
	if err != nil {
		t.Fatal(err)
	}
	if fresh {
		t.Fatal("review on stale evidence still counted as fresh; auto re-review would never run")
	}
}

// TestAutomaticReviewSkipsStaleFindingSnapshot 复核期间证据被改时，结论留存但不改漏洞。
func TestAutomaticReviewSkipsStaleFindingSnapshot(t *testing.T) {
	s, fid := newReviewServer(t)
	ctx := t.Context()

	r, conv, created, err := s.m.pg.CreateFindingReview(ctx, fid, nil)
	if err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	if _, err := s.m.pg.StartFindingRetest(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	// 复核跑起来之后，人改了证据（快照里的 evidence_version 已经过期）。
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+1, severity='critical' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.RecordFindingReviewResult(ctx, conv.ID, db.VerdictConfirmed, "s", "e", db.SeverityLow); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	if f.Severity != db.SeverityCritical || f.Status != db.FindingPending {
		t.Fatalf("stale review overwrote the finding: severity=%q status=%q", f.Severity, f.Status)
	}
	rows, _ := s.m.pg.ListFindingRetests(fid)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("stale conclusion should be recorded with a reason: %+v", rows)
	}
}

// TestReviewResultSeverityRules 锁住"自动复核必须带等级、其他结论不许带"的口径。
func TestReviewResultSeverityRules(t *testing.T) {
	s, fid := newReviewServer(t)
	ctx := t.Context()

	mk := func() (*db.FindingRetest, *db.Conversation) {
		r, conv, created, err := s.m.pg.CreateFindingReview(ctx, fid, nil)
		if err != nil || !created {
			t.Fatalf("create: created=%v err=%v", created, err)
		}
		if _, err := s.m.pg.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		// 立刻封存：同一漏洞同时只能有一条在飞复核，上一条留着会让下一条建不出来。
		t.Cleanup(func() { _, _ = s.m.pg.Exec(`UPDATE finding_retests SET status='stopped' WHERE id=$1`, r.ID) })
		return r, conv
	}
	seal := func(r *db.FindingRetest) {
		t.Helper()
		if err := s.m.pg.FinishFindingRetest(r.ID, "stopped", "test"); err != nil {
			t.Fatal(err)
		}
	}

	if r, conv := mk(); func() bool {
		defer seal(r)
		err := s.m.pg.RecordFindingReviewResult(ctx, conv.ID, db.VerdictConfirmed, "s", "e", "")
		return err == nil
	}() {
		t.Fatal("confirmed without severity accepted")
	}
	if r, conv := mk(); func() bool {
		defer seal(r)
		err := s.m.pg.RecordFindingReviewResult(ctx, conv.ID, db.VerdictRefuted, "s", "e", db.SeverityLow)
		return err == nil
	}() {
		t.Fatal("refuted with severity accepted")
	}
	if r, conv := mk(); func() bool {
		defer seal(r)
		err := s.m.pg.RecordFindingReviewResult(ctx, conv.ID, db.VerdictConfirmed, "s", "e", "严重")
		return err == nil
	}() {
		t.Fatal("non-canonical severity accepted")
	}
}

// TestRecordResultToolSplitsManualAndAutomatic 锁住工具层的分流：
// 自动复核会话能改等级，人工复核会话带上 severity 就被拒。
func TestRecordResultToolSplitsManualAndAutomatic(t *testing.T) {
	s, fid := newReviewServer(t)
	ctx := t.Context()
	tool := s.findingRetestTools()[1]
	if tool.Name() != "record_finding_retest_result" {
		t.Fatalf("tool order changed: %s", tool.Name())
	}

	// 自动复核：带 severity 的 confirmed 成功，等级被写回。
	auto, autoConv, created, err := s.m.pg.CreateFindingReview(ctx, fid, nil)
	if err != nil || !created {
		t.Fatalf("create automatic: created=%v err=%v", created, err)
	}
	if _, err := s.m.pg.StartFindingRetest(ctx, auto.ID); err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(intercept.WithConvID(ctx, autoConv.ID),
		json.RawMessage(`{"verdict":"confirmed","summary":"黑盒可达但影响有限","evidence":"攻击链闭合，危害仅限本人数据","severity":"medium"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("automatic review rejected severity: %v %+v", err, res.Content)
	}
	if err := s.m.pg.FinishFindingRetest(auto.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if f, _ := s.m.pg.GetFinding(fid); f == nil || f.Severity != db.SeverityMedium {
		t.Fatalf("severity not applied: %+v", f)
	}

	// 人工复核：同一份输入必须被拒，且不落结论。
	man, manConv, created, err := s.m.pg.CreateFindingRetest(ctx, fid, "")
	if err != nil || !created {
		t.Fatalf("create manual: created=%v err=%v", created, err)
	}
	if _, err := s.m.pg.StartFindingRetest(ctx, man.ID); err != nil {
		t.Fatal(err)
	}
	res, err = tool.Call(intercept.WithConvID(ctx, manConv.ID),
		json.RawMessage(`{"verdict":"confirmed","summary":"s","evidence":"e","severity":"low"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("manual review accepted a severity")
	}
	rows, _ := s.m.pg.ListFindingRetests(fid)
	for _, row := range rows {
		if row.ID == man.ID && row.Verdict != "" {
			t.Fatalf("rejected call still stored a verdict: %+v", row)
		}
	}
	if err := s.m.pg.FinishFindingRetest(man.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
}

// TestReviewResultSchemaReachesTheModel 覆盖最隐蔽的一处失效：tools 行的 schema 会
// 覆盖代码里的 objSchema（ToolResolve 用 DB 的值装饰工具）。老库那行是没有任何等级
// 参数的三参 schema，只改 Go 代码的话模型永远看不到 severity，自动复核就永远交不出
// 等级——功能"上线了"但从不生效。
func TestReviewResultSchemaReachesTheModel(t *testing.T) {
	s, _ := newReviewServer(t)

	// 回到老库的状态：把 severity 从行里摘掉，清掉迁移标记。
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema = schema #- '{properties,severity}' WHERE key='record_finding_retest_result'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingReviewResultSeverity); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateReviewResultToolSchema(); err != nil {
		t.Fatal(err)
	}

	tool, err := s.m.pg.GetTool("record_finding_retest_result")
	if err != nil || tool == nil {
		t.Fatalf("tool row missing: %v", err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if len(schema.Properties["severity"]) == 0 {
		t.Fatal("severity not added to the persisted tool schema; the model would never send it")
	}
	// 二次执行必须幂等（迁移标记生效）。
	if err := s.migrateReviewResultToolSchema(); err != nil {
		t.Fatal(err)
	}
}

// TestReviewAgentSamplingSeedsReviewerAndPua 锁住种子化的产出：agent 行、提示词、
// 工具绑定、pua skill 可见性。
func TestReviewAgentSamplingSeedsReviewerAndPua(t *testing.T) {
	s, _ := newReviewServer(t)

	a, err := s.m.pg.GetAgentByKey(db.FindingReviewAgentKey)
	if err != nil || a == nil || !a.Enabled {
		t.Fatalf("review agent not seeded: %+v err=%v", a, err)
	}
	prompt, err := s.m.pg.CurrentPrompt(a.ID)
	if err != nil || prompt != agent.FindingReviewerDefaultPrompt {
		t.Fatalf("review prompt not seeded: %v", err)
	}
	for _, key := range s.findingReviewToolKeys() {
		tool, err := s.m.pg.GetTool(key)
		if err != nil || tool == nil || !tool.Enabled {
			t.Fatalf("tool %s missing: %v", key, err)
		}
		if !contains(tool.Agents, db.FindingReviewAgentKey) {
			t.Fatalf("tool %s not bound to reviewer: %v", key, tool.Agents)
		}
		if !contains(tool.Agents, db.FindingRetestAgentKey) {
			t.Fatalf("tool %s lost its retester binding: %v", key, tool.Agents)
		}
	}
	names, err := s.m.pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range names {
		if n == puaSkillName {
			found = true
		}
	}
	if !found {
		t.Fatalf("pua skill not bound to reviewer: %v", names)
	}
}

// TestReviewAgentReadyExplainsWhatIsMissing 缺 agent / 缺工具时要给出可操作原因，
// 而不是静默不跑——自动复核是后台行为，人不会有第二次机会发现它没跑。
func TestReviewAgentReadyExplainsWhatIsMissing(t *testing.T) {
	s, _ := newReviewServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{}, nil
	}})
	if reason, ok := s.reviewAgentReady(db.FindingReviewAgentKey); !ok {
		t.Fatalf("ready server reported not ready: %s", reason)
	}
	// 同包用例共用一套 DB：这里改的 agent/tool 必须还原，否则后面依赖"配置齐全"的
	// 用例会因为复核被前置检查直接跳过而读到 0 行。
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key=$1`, "record_finding_retest_result")
		_, _ = s.m.pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, db.FindingReviewAgentKey)
	})
	if _, err := s.m.pg.Exec(`UPDATE tools SET enabled=false WHERE key=$1`, "record_finding_retest_result"); err != nil {
		t.Fatal(err)
	}
	reason, ok := s.reviewAgentReady(db.FindingReviewAgentKey)
	if ok || reason == "" {
		t.Fatalf("disabled tool not reported: ok=%v reason=%q", ok, reason)
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key=$1`, "record_finding_retest_result"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE agents SET enabled=false WHERE key=$1`, db.FindingReviewAgentKey); err != nil {
		t.Fatal(err)
	}
	if reason, ok := s.reviewAgentReady(db.FindingReviewAgentKey); ok || reason == "" {
		t.Fatalf("disabled agent not reported: ok=%v reason=%q", ok, reason)
	}
}

// stubFindings 用来隔离「落库成功才触发」这条规则：它不开数据库，只回一个假结果。
type stubFindings struct{ out *db.RecordedFinding }

func (f stubFindings) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return f.out, nil
}

// TestReviewRecorderTriggersOnlyOnNewFinding 重复上报（Deduped）不得重复触发复核：
// worker 反复 report 同一条会让队列被同一条漏洞刷满，而结论不会因此更可信。
func TestReviewRecorderTriggersOnlyOnNewFinding(t *testing.T) {
	s, fid := newReviewServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})

	deduped := findingReviewRecorder{FindingRecorder: stubFindings{out: &db.RecordedFinding{FindingID: fid, Deduped: true}}, server: s}
	if _, err := deduped.Record(t.Context(), db.RecordFindingInput{}, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if rows, _ := s.m.pg.ListFindingRetests(fid); len(rows) != 0 {
		t.Fatalf("deduped report still triggered a review: %+v", rows)
	}

	fresh := findingReviewRecorder{FindingRecorder: stubFindings{out: &db.RecordedFinding{FindingID: fid}}, server: s}
	if _, err := fresh.Record(t.Context(), db.RecordFindingInput{}, nil); err != nil {
		t.Fatal(err)
	}
	rows := waitForReviewRows(t, s, fid, 1)
	if !rows[0].Automatic {
		t.Fatalf("new finding did not trigger an automatic review: %+v", rows[0])
	}
}

// TestReviewQueueIsSerial 显式把并发上限设为 1 时必须一次只跑一条（默认上限是 3，
// 需要更高吞吐时由管理员调大，但绝不能越过配置值）。这里用 LLM 调用计数验证
// "最大同时在跑 1 条"。
func TestReviewQueueIsSerial(t *testing.T) {
	s, fid := newReviewServer(t)
	resetFindingReviewSettings(t, s)
	if err := s.m.pg.SetSetting(settingFindingReviewMaxAgents, "1"); err != nil {
		t.Fatal(err)
	}
	var inFlight, peak int
	done := make(chan struct{}, 4)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		inFlight++
		if inFlight > peak {
			peak = inFlight
		}
		time.Sleep(30 * time.Millisecond)
		inFlight--
		done <- struct{}{}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})

	// 同一漏洞只能有一条在飞复核，所以用三条不同漏洞才能验证串行。
	ids := []int64{fid}
	for i := 0; i < 2; i++ {
		id, err := s.m.pg.AddFinding(0, 0, "review-serial-"+strconv.Itoa(i), "串行测试", "medium", "s", "p", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		t.Cleanup(func(id int64) func() { return func() {} }(id))
	}
	t.Cleanup(func() {
		for _, id := range ids[1:] {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
			_, _ = s.m.pg.DeleteFinding(id)
		}
	})
	for _, id := range ids {
		s.enqueueFindingReview(id)
	}
	for _, id := range ids {
		waitForReviewRows(t, s, id, 1)
	}
	if peak > 1 {
		t.Fatalf("reviews overlapped: peak concurrency %d", peak)
	}
}

// TestAutomaticReviewSkipsRangeFindings 区间证据是「两个固定提交之间的 diff」，复核 Agent
// 只看得到期末 tip：对一条中途已修复的发现，看 tip 会得出"漏洞不存在"，而结论会直接改
// 写漏洞状态。人工路径用 409 挡住了，自动路径必须同样跳过。
func TestAutomaticReviewSkipsRangeFindings(t *testing.T) {
	s, fid := newReviewServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("不应被调用")}}, "end_turn", llm.Usage{}, nil
	}})
	if _, err := s.m.pg.Exec(`UPDATE findings SET history_impact='{"mode":"change_range"}'::jsonb WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	s.enqueueFindingReview(fid)
	time.Sleep(300 * time.Millisecond)
	if rows, err := s.m.pg.ListFindingRetests(fid); err != nil || len(rows) != 0 {
		t.Fatalf("range finding got an automatic review: %+v err=%v", rows, err)
	}
	ids, err := s.m.pg.ListFindingsNeedingAutomaticReview(time.Now().Add(-time.Hour), 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if id == fid {
			t.Fatal("range finding must not be listed for startup resume")
		}
	}
}

// TestReviewAgentReadyWithoutPacketTool save_finding_packet 只用来补报文，人工复核里也是
// 可选的；它不能成为自动复核的硬前置，否则用户关掉一个可选工具就会让整条链路静默停摆。
func TestReviewAgentReadyWithoutPacketTool(t *testing.T) {
	s, _ := newReviewServer(t)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{}, nil
	}})
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key=$1`, saveFindingPacketTool)
	})
	if _, err := s.m.pg.Exec(`UPDATE tools SET enabled=false WHERE key=$1`, saveFindingPacketTool); err != nil {
		t.Fatal(err)
	}
	if reason, ok := s.reviewAgentReady(db.FindingReviewAgentKey); !ok {
		t.Fatalf("packet tool is optional but blocked the review: %s", reason)
	}
}

// TestReviewRepairsPuaBindingOnlyForRecreatedAgent 开关记的是 agent id：用户主动解绑要
// 尊重（id 没变），删 agent 后重建要补绑（新 id ≠ 旧 id）。
func TestReviewRepairsPuaBindingOnlyForRecreatedAgent(t *testing.T) {
	s, _ := newReviewServer(t)
	a, err := s.m.pg.GetAgentByKey(db.FindingReviewAgentKey)
	if err != nil || a == nil {
		t.Fatalf("review agent missing: %+v err=%v", a, err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, a.ID, puaSkillName)
		_, _ = s.m.pg.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, a.ID, puaSkillName)
		_ = s.m.pg.SetSetting(settingFindingReviewerPuaBound, strconv.FormatInt(a.ID, 10))
	})
	if err := s.m.pg.SetSetting(settingFindingReviewerPuaBound, strconv.FormatInt(a.ID, 10)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, a.ID, puaSkillName); err != nil {
		t.Fatal(err)
	}
	if err := s.bindPuaToReviewer(); err != nil {
		t.Fatal(err)
	}
	names, err := s.m.pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if contains(names, puaSkillName) {
		t.Fatalf("intentional unbind was overwritten: %v", names)
	}
	// 重建后是旧 id（库里可能还留着最初的布尔值 "1"）→ 必须补绑。
	if err := s.m.pg.SetSetting(settingFindingReviewerPuaBound, "1"); err != nil {
		t.Fatal(err)
	}
	if err := s.bindPuaToReviewer(); err != nil {
		t.Fatal(err)
	}
	names, err = s.m.pg.AgentSkillNames(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(names, puaSkillName) {
		t.Fatalf("pua not rebound after agent recreate: %v", names)
	}
}

// TestReviewAgentGetsTurnBudgetOnce 复核是单 worker 串行队列，max_turns=0（不设限）配
// run_seconds=1200 会让一条复核最坏占满 20 分钟；迁移设 32 轮，且只做一次。
func TestReviewAgentGetsTurnBudgetOnce(t *testing.T) {
	s, _ := newReviewServer(t)
	t.Cleanup(func() {
		_ = s.m.pg.SetAgentMaxTurns(db.FindingReviewAgentKey, 32)
		_ = s.m.pg.SetSetting(settingReviewerTurnBudget, "1")
	})
	if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingReviewerTurnBudget); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetAgentMaxTurns(db.FindingReviewAgentKey, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.applyReviewerTurnBudget(); err != nil {
		t.Fatal(err)
	}
	a, err := s.m.pg.GetAgentByKey(db.FindingReviewAgentKey)
	if err != nil || a == nil || a.MaxTurns != 32 {
		t.Fatalf("turn budget not applied: %+v err=%v", a, err)
	}
	if err := s.m.pg.SetAgentMaxTurns(db.FindingReviewAgentKey, 8); err != nil {
		t.Fatal(err)
	}
	if err := s.applyReviewerTurnBudget(); err != nil {
		t.Fatal(err)
	}
	if a, err = s.m.pg.GetAgentByKey(db.FindingReviewAgentKey); err != nil || a == nil || a.MaxTurns != 8 {
		t.Fatalf("user turn budget overwritten: %+v err=%v", a, err)
	}
}
