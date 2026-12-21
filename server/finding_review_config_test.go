package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// resetFindingReviewSettings 让每个用例从默认配置（开启、1 个并发、全部等级）开始，
// 并在结束时清掉写过的设置，避免同包用例共用数据库时互相影响。
func resetFindingReviewSettings(t *testing.T, s *Server) {
	t.Helper()
	keys := []string{
		settingFindingReviewEnabled,
		settingFindingReviewMaxAgents,
		settingFindingReviewSeverities,
		settingReviewBootAt,
	}
	clear := func() {
		for _, key := range keys {
			if _, err := s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
				t.Errorf("reset setting %s: %v", key, err)
			}
		}
		s.wakeFindingReviewScheduler()
	}
	clear()
	t.Cleanup(clear)
}

func setFindingReviewSettings(t *testing.T, s *Server, enabled bool, maxAgents int, severities []string) {
	t.Helper()
	if err := s.m.pg.SetBool(settingFindingReviewEnabled, enabled); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetSetting(settingFindingReviewMaxAgents, strconv.Itoa(maxAgents)); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetSetting(settingFindingReviewSeverities, strings.Join(severities, ",")); err != nil {
		t.Fatal(err)
	}
	s.wakeFindingReviewScheduler()
}

func addReviewConfigFinding(t *testing.T, s *Server, severity string) int64 {
	t.Helper()
	id, err := s.m.pg.AddFinding(0, 0, "review-config-"+severity, "复核配置测试-"+severity, severity, "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
		_, _ = s.m.pg.DeleteFinding(id)
	})
	return id
}

type reviewSettingsPayload struct {
	Enabled    bool     `json:"finding_review_enabled"`
	MaxAgents  int      `json:"finding_review_max_agents"`
	Severities []string `json:"finding_review_severities"`
}

func decodeReviewSettings(t *testing.T, body []byte) reviewSettingsPayload {
	t.Helper()
	var out reviewSettingsPayload
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode settings payload: %v (%s)", err, body)
	}
	return out
}

// TestFindingReviewSettingsDefaultsAndCorruptFallback 锁住向后兼容的默认值：升级后
// 未写过配置的库仍是"开启、逐条串行、复核全部等级"，与引入配置前一致；被写坏的
// 配置回落到安全默认值，而不是让功能静默消失。
func TestFindingReviewSettingsDefaultsAndCorruptFallback(t *testing.T) {
	s, _ := newReviewServer(t)
	resetFindingReviewSettings(t, s)

	if defaultFindingReviewMaxAgents != 3 {
		t.Fatalf("default max agents constant = %d, want 3", defaultFindingReviewMaxAgents)
	}
	payload := s.settingsPayload()
	if payload[settingFindingReviewEnabled] != true {
		t.Fatalf("default enabled = %v, want true", payload[settingFindingReviewEnabled])
	}
	if payload[settingFindingReviewMaxAgents] != 3 {
		t.Fatalf("default max agents = %v, want 3", payload[settingFindingReviewMaxAgents])
	}
	if got, ok := payload[settingFindingReviewSeverities].([]string); !ok || !slices.Equal(got, findingReviewAllSeverities) {
		t.Fatalf("default severities = %#v, want %v", payload[settingFindingReviewSeverities], findingReviewAllSeverities)
	}

	for key, value := range map[string]string{
		settingFindingReviewEnabled:    "not-a-bool",
		settingFindingReviewMaxAgents:  "not-a-number",
		settingFindingReviewSeverities: "urgent,unknown",
	} {
		if err := s.m.pg.SetSetting(key, value); err != nil {
			t.Fatal(err)
		}
	}
	if !s.findingReviewEnabled() || s.findingReviewMaxAgents() != defaultFindingReviewMaxAgents ||
		!slices.Equal(s.findingReviewSeverities(), findingReviewAllSeverities) {
		t.Fatalf("corrupt settings did not fall back: enabled=%v max=%d sev=%v",
			s.findingReviewEnabled(), s.findingReviewMaxAgents(), s.findingReviewSeverities())
	}
	if err := s.m.pg.SetSetting(settingFindingReviewMaxAgents, "999"); err != nil {
		t.Fatal(err)
	}
	if got := s.findingReviewMaxAgents(); got != maxFindingReviewAgents {
		t.Fatalf("oversized max agents = %d, want clamp to %d", got, maxFindingReviewAgents)
	}
	if err := s.m.pg.SetSetting(settingFindingReviewSeverities, "low, high,low"); err != nil {
		t.Fatal(err)
	}
	if got := s.findingReviewSeverities(); !slices.Equal(got, []string{db.SeverityHigh, db.SeverityLow}) {
		t.Fatalf("stored severities normalized to %v", got)
	}
}

func TestNormalizeFindingReviewSeverities(t *testing.T) {
	got, err := normalizeFindingReviewSeverities([]string{" LOW ", "high", "critical", "high", "medium"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow}
	if !slices.Equal(got, want) {
		t.Fatalf("normalized = %v, want %v", got, want)
	}
	for _, bad := range [][]string{nil, {}, {""}, {"urgent"}, {"critical", "info"}} {
		if _, err := normalizeFindingReviewSeverities(bad); err == nil {
			t.Fatalf("invalid severities %v accepted", bad)
		}
	}
}

// TestFindingReviewSettingsAPIPersistsAndValidates 覆盖后台系统配置接口：三项都能
// 单独/一起保存并在 GET 中回显；非法并发数或范围返回 400，且同一次 PUT 里任何一项
// 非法都不会留下半截配置。
func TestFindingReviewSettingsAPIPersistsAndValidates(t *testing.T) {
	s, _ := newReviewServer(t)
	resetFindingReviewSettings(t, s)

	put := func(body string) (int, reviewSettingsPayload) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.putSettings(rec, req)
		if rec.Code != http.StatusOK {
			return rec.Code, reviewSettingsPayload{}
		}
		return rec.Code, decodeReviewSettings(t, rec.Body.Bytes())
	}
	get := func() reviewSettingsPayload {
		t.Helper()
		rec := httptest.NewRecorder()
		s.getSettings(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET settings: %d %s", rec.Code, rec.Body)
		}
		return decodeReviewSettings(t, rec.Body.Bytes())
	}

	if got := get(); !got.Enabled || got.MaxAgents != 3 || !slices.Equal(got.Severities, findingReviewAllSeverities) {
		t.Fatalf("unexpected defaults: %+v", got)
	}
	code, got := put(`{"finding_review_enabled":false}`)
	if code != http.StatusOK || got.Enabled || got.MaxAgents != 3 || !slices.Equal(got.Severities, findingReviewAllSeverities) {
		t.Fatalf("disable: code=%d payload=%+v", code, got)
	}
	code, got = put(`{"finding_review_max_agents":4,"finding_review_severities":["medium","high","critical","high"]}`)
	wantScope := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium}
	if code != http.StatusOK || got.Enabled || got.MaxAgents != 4 || !slices.Equal(got.Severities, wantScope) {
		t.Fatalf("save scope/max: code=%d payload=%+v", code, got)
	}
	// 部分 PUT 不重置其它字段：只改范围时并发数与开关保持原值。
	code, got = put(`{"finding_review_severities":["critical","high"]}`)
	if code != http.StatusOK || got.Enabled || got.MaxAgents != 4 || !slices.Equal(got.Severities, []string{db.SeverityCritical, db.SeverityHigh}) {
		t.Fatalf("partial update: code=%d payload=%+v", code, got)
	}
	// 恢复到带三类范围的配置，后面验证非法请求不会改动它。
	code, got = put(`{"finding_review_max_agents":4,"finding_review_severities":["critical","high","medium"]}`)
	if code != http.StatusOK || got.MaxAgents != 4 || !slices.Equal(got.Severities, wantScope) {
		t.Fatalf("restore: code=%d payload=%+v", code, got)
	}
	for _, bad := range []string{
		`{"finding_review_max_agents":0}`,
		`{"finding_review_max_agents":-1}`,
		`{"finding_review_max_agents":33}`,
		`{"finding_review_severities":[]}`,
		`{"finding_review_severities":["urgent"]}`,
		`{"finding_review_severities":["critical",""]}`,
		// 一次 PUT 里开关合法、并发数非法：整条请求拒绝，开关也不能被改掉。
		`{"finding_review_enabled":true,"finding_review_max_agents":99}`,
	} {
		if code, _ := put(bad); code != http.StatusBadRequest {
			t.Fatalf("invalid PUT %s => %d, want 400", bad, code)
		}
	}
	if got = get(); got.Enabled || got.MaxAgents != 4 || !slices.Equal(got.Severities, wantScope) {
		t.Fatalf("invalid PUT changed stored settings: %+v", got)
	}
	code, got = put(`{"finding_review_enabled":true}`)
	if code != http.StatusOK || !got.Enabled || got.MaxAgents != 4 || !slices.Equal(got.Severities, wantScope) {
		t.Fatalf("enable again: code=%d payload=%+v", code, got)
	}
}

// TestFindingReviewDisabledSkipsAutomaticButKeepsManual：关闭总开关后，新漏洞的
// 自动复核（入队与直接触发两条路）都不再起会话；人工发起复核不受影响。
func TestFindingReviewDisabledSkipsAutomaticButKeepsManual(t *testing.T) {
	s, fid := newReviewServer(t)
	resetFindingReviewSettings(t, s)
	setFindingReviewSettings(t, s, false, 1, findingReviewAllSeverities)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls.Add(1)
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})

	s.enqueueFindingReview(fid)
	s.runFindingReview(fid)
	time.Sleep(200 * time.Millisecond)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 || calls.Load() != 0 {
		t.Fatalf("disabled auto review still ran: rows=%d calls=%d", len(rows), calls.Load())
	}

	w := retestRequest(s.startFindingRetest, http.MethodPost, fid, `{}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("manual retest while auto review disabled: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	rows, err = s.m.pg.ListFindingRetests(fid)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Automatic {
		t.Fatalf("manual retest should be created unaffected by auto switch: %+v", rows)
	}
	if calls.Load() == 0 {
		t.Fatal("manual retest did not run")
	}
}

// TestFindingReviewScopeFiltersBySeverity：范围只保留严重/高危/中危时，低危漏洞
// 不自动复核；三档范围内的漏洞正常复核，直接触发与启动补跑查询同样遵守范围。
func TestFindingReviewScopeFiltersBySeverity(t *testing.T) {
	s, highID := newReviewServer(t)
	resetFindingReviewSettings(t, s)
	scope := []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium}
	setFindingReviewSettings(t, s, true, 1, scope)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})

	lowID := addReviewConfigFinding(t, s, db.SeverityLow)
	criticalID := addReviewConfigFinding(t, s, db.SeverityCritical)
	mediumID := addReviewConfigFinding(t, s, db.SeverityMedium)
	// 低危排在最前：若没有被范围过滤，它会最先建出复核记录。
	for _, id := range []int64{lowID, criticalID, mediumID, highID} {
		s.enqueueFindingReview(id)
	}
	for _, id := range []int64{criticalID, mediumID, highID} {
		rows := waitForReviewRows(t, s, id, 1)
		if !rows[0].Automatic {
			t.Fatalf("finding #%d review is not automatic: %+v", id, rows[0])
		}
	}
	rows, err := s.m.pg.ListFindingRetests(lowID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("low finding outside scope got automatic review: %+v", rows)
	}
	// 绕过队列直接调用也必须遵守范围。
	s.runFindingReview(lowID)
	if rows, err = s.m.pg.ListFindingRetests(lowID); err != nil || len(rows) != 0 {
		t.Fatalf("direct run reviewed out-of-scope finding: %+v err=%v", rows, err)
	}
	since := time.Now().UTC().Add(-time.Hour)
	highIDs, err := s.m.pg.ListFindingsNeedingAutomaticReview(since, 500, db.SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(highIDs, lowID) {
		t.Fatalf("low finding leaked into high-only resume query: %v", highIDs)
	}
	lowIDs, err := s.m.pg.ListFindingsNeedingAutomaticReview(since, 500, db.SeverityLow)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(lowIDs, lowID) {
		t.Fatalf("low finding missing from low-only resume query: %v", lowIDs)
	}
}

// TestFindingReviewResumeHonorsSwitchAndScope：重启补跑也必须遵守总开关与范围；
// 关闭期间不补跑，范围外的漏洞不补跑，恢复开关并放开范围后才补跑。
func TestFindingReviewResumeHonorsSwitchAndScope(t *testing.T) {
	s, fid := newReviewServer(t)
	resetFindingReviewSettings(t, s)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	since := time.Now().UTC().Add(-time.Hour)
	markBoot := func() {
		t.Helper()
		if err := s.m.pg.SetSetting(settingReviewBootAt, since.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	noReviewRow := func() {
		t.Helper()
		rows, err := s.m.pg.ListFindingRetests(fid)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Fatalf("finding resumed unexpectedly: %+v", rows)
		}
	}

	setFindingReviewSettings(t, s, false, 1, findingReviewAllSeverities)
	markBoot()
	s.ResumePendingFindingReviews()
	time.Sleep(200 * time.Millisecond)
	noReviewRow()

	setFindingReviewSettings(t, s, true, 1, []string{db.SeverityLow})
	markBoot()
	s.ResumePendingFindingReviews()
	time.Sleep(200 * time.Millisecond)
	noReviewRow()

	setFindingReviewSettings(t, s, true, 1, findingReviewAllSeverities)
	markBoot()
	s.ResumePendingFindingReviews()
	rows := waitForReviewRows(t, s, fid, 1)
	if !rows[0].Automatic {
		t.Fatalf("resumed review is not automatic: %+v", rows[0])
	}
}

// TestFindingReviewConcurrencyHonorsConfiguredMaxAgents：显式设为 1 时逐条串行；
// 调大上限后排队中的复核立即补位；同时在跑的复核数不超过配置值，调大本身不会越过新上限。
func TestFindingReviewConcurrencyHonorsConfiguredMaxAgents(t *testing.T) {
	s, fid := newReviewServer(t)
	resetFindingReviewSettings(t, s)
	if err := s.m.pg.SetSetting(settingFindingReviewMaxAgents, "1"); err != nil {
		t.Fatal(err)
	}
	ids := []int64{fid, addReviewConfigFinding(t, s, db.SeverityHigh), addReviewConfigFinding(t, s, db.SeverityMedium)}

	started := make(chan struct{}, len(ids))
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var mu sync.Mutex
	inFlight, peak, calls := 0, 0, 0
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		mu.Lock()
		inFlight++
		calls++
		if inFlight > peak {
			peak = inFlight
		}
		mu.Unlock()
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			mu.Lock()
			inFlight--
			mu.Unlock()
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		mu.Lock()
		inFlight--
		mu.Unlock()
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	waitStarted := func(timeout time.Duration) bool {
		select {
		case <-started:
			return true
		case <-time.After(timeout):
			return false
		}
	}
	expectNoStart := func(what string) {
		t.Helper()
		select {
		case <-started:
			t.Fatalf("%s: more reviews started than the configured limit allows", what)
		case <-time.After(180 * time.Millisecond):
		}
	}

	for _, id := range ids {
		s.enqueueFindingReview(id)
	}
	if !waitStarted(5 * time.Second) {
		t.Fatal("first review did not start")
	}
	expectNoStart("max agents = 1")

	// 调到 2：正在跑的第一条不受影响，第二条应立即补位，但第三条必须继续排队。
	if err := s.m.pg.SetSetting(settingFindingReviewMaxAgents, "2"); err != nil {
		t.Fatal(err)
	}
	s.wakeFindingReviewScheduler()
	if !waitStarted(5 * time.Second) {
		t.Fatal("second review did not start after raising max agents to 2")
	}
	expectNoStart("max agents = 2")
	mu.Lock()
	gotPeak := peak
	mu.Unlock()
	if gotPeak != 2 {
		t.Fatalf("peak concurrency = %d, want 2", gotPeak)
	}

	releaseAll()
	// 前两条跑完后第三条才拿到名额；等三条都落库并收尾。
	if !waitStarted(5 * time.Second) {
		t.Fatal("third review did not start after slots were released")
	}
	for _, id := range ids {
		waitForReviewRows(t, s, id, 1)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		remaining, total := inFlight, calls
		mu.Unlock()
		if remaining == 0 && total == len(ids) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reviews did not finish: inFlight=%d calls=%d", remaining, total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	gotPeak = peak
	mu.Unlock()
	if gotPeak > 2 {
		t.Fatalf("reviews overlapped past max agents: peak=%d", gotPeak)
	}
}

// TestFindingReviewDefaultConcurrencyIsThree：未配置并发上限时默认最多同时运行
// 3 个复核 Agent——前三条并行开跑，第四条必须等名额释放后才能启动。
func TestFindingReviewDefaultConcurrencyIsThree(t *testing.T) {
	s, fid := newReviewServer(t)
	resetFindingReviewSettings(t, s)
	if v, ok, err := s.m.pg.GetSetting(settingFindingReviewMaxAgents); err != nil || ok {
		t.Fatalf("default test requires unset max agents: value=%q ok=%v err=%v", v, ok, err)
	}
	if got := s.findingReviewMaxAgents(); got != 3 {
		t.Fatalf("unset max agents = %d, want default 3", got)
	}
	ids := []int64{
		fid,
		addReviewConfigFinding(t, s, db.SeverityHigh),
		addReviewConfigFinding(t, s, db.SeverityMedium),
		addReviewConfigFinding(t, s, db.SeverityLow),
	}

	started := make(chan struct{}, len(ids))
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseAll()
	var mu sync.Mutex
	inFlight, peak, calls := 0, 0, 0
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		mu.Lock()
		inFlight++
		calls++
		if inFlight > peak {
			peak = inFlight
		}
		mu.Unlock()
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			mu.Lock()
			inFlight--
			mu.Unlock()
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		mu.Lock()
		inFlight--
		mu.Unlock()
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	waitStarted := func(timeout time.Duration) bool {
		select {
		case <-started:
			return true
		case <-time.After(timeout):
			return false
		}
	}

	for _, id := range ids {
		s.enqueueFindingReview(id)
	}
	for i := 0; i < 3; i++ {
		if !waitStarted(5 * time.Second) {
			t.Fatalf("default concurrency: review %d did not start", i+1)
		}
	}
	// 默认上限是 3：前三条都在跑时，第四条不能提前启动。
	select {
	case <-started:
		t.Fatal("default concurrency exceeded 3: fourth review started while three were still running")
	case <-time.After(200 * time.Millisecond):
	}
	mu.Lock()
	gotPeak := peak
	mu.Unlock()
	if gotPeak != 3 {
		t.Fatalf("default peak concurrency = %d, want 3", gotPeak)
	}

	releaseAll()
	if !waitStarted(5 * time.Second) {
		t.Fatal("fourth review did not start after a slot was released")
	}
	for _, id := range ids {
		waitForReviewRows(t, s, id, 1)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		remaining, total := inFlight, calls
		mu.Unlock()
		if remaining == 0 && total == len(ids) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("reviews did not finish: inFlight=%d calls=%d", remaining, total)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	gotPeak = peak
	mu.Unlock()
	if gotPeak != 3 {
		t.Fatalf("reviews overlapped past default max agents: peak=%d, want 3", gotPeak)
	}
}
