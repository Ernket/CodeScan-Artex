package db

import (
	"testing"
	"time"
)

func TestToolUsageLedger(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	const (
		toolA = "zz_test_tool_usage_a"
		toolB = "zz_test_tool_usage_b"
	)
	cleanup := func() {
		_, _ = d.Exec(`DELETE FROM tool_usage WHERE tool_key IN ($1,$2)`, toolA, toolB)
	}
	cleanup()
	defer cleanup()

	rows := []*ToolUsage{
		{ToolKey: toolA, AgentKey: "worker", TaskID: 991, ExplorationID: 5, IntentID: 7},
		{ToolKey: toolA, AgentKey: "planner", TaskID: 992, ExplorationID: 6},
		{ToolKey: toolA, AgentKey: "chatbot", SessionID: "conv-1"},
		{ToolKey: toolB, AgentKey: "worker", TaskID: 991},
	}
	for _, row := range rows {
		if err := d.InsertToolUsage(row); err != nil {
			t.Fatalf("insert %s: %v", row.ToolKey, err)
		}
	}

	counts, err := d.ToolUsageCounts()
	if err != nil {
		t.Fatal(err)
	}
	if got := counts[toolA]; got != 3 {
		t.Errorf("%s calls: want 3, got %d", toolA, got)
	}
	if got := counts[toolB]; got != 1 {
		t.Errorf("%s calls: want 1, got %d", toolB, got)
	}
}

// ---- 第 3 轮新增：账本的结果维度（status / 耗时 / 入参摘要 / 错误分类） ----

// openUsageDB opens the package test database with the cleanup order this repo
// learned the hard way: declare Close FIRST, deletions SECOND, so LIFO runs the
// deletions while the pool is still open. (A `defer d.Close()` that runs before a
// t.Cleanup deletion deletes on a closed pool and fails silently, leaving rows behind
// for the next run.)
func openUsageDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	return d
}

// TestToolUsageRecordsOutcome pins the outcome contract: one row per call carrying
// status / latency / argument fingerprint / error class, plus a structural check that
// nothing which could leak the arguments was added to the table.
func TestToolUsageRecordsOutcome(t *testing.T) {
	d := openUsageDB(t)
	key := t.Name() + "_outcome"
	cleanup := func() { _, _ = d.Exec(`DELETE FROM tool_usage WHERE tool_key=$1`, key) }
	defer d.Close()
	cleanup() // 清掉上一次失败运行留下的行
	defer cleanup()

	rows := []*ToolUsage{
		{ToolKey: key, AgentKey: "worker", Status: "ok", LatencyMs: 12, ArgsDigest: "aaaaaaaaaaaa"},
		{ToolKey: key, AgentKey: "worker", Status: "ok", LatencyMs: 30, ArgsDigest: "bbbbbbbbbbbb"},
		{ToolKey: key, AgentKey: "worker", Status: "error", LatencyMs: 18, ArgsDigest: "cccccccccccc", ErrorKind: "args_invalid_json"},
	}
	for _, r := range rows {
		if err := d.InsertToolUsage(r); err != nil {
			t.Fatalf("InsertToolUsage: %v", err)
		}
	}

	var (
		total, errors int
		avg           int
	)
	if err := d.QueryRow(`
SELECT COUNT(*), COUNT(*) FILTER (WHERE status='error'),
       COALESCE(ROUND(AVG(latency_ms) FILTER (WHERE latency_ms>0)),0)
FROM tool_usage WHERE tool_key=$1`, key).Scan(&total, &errors, &avg); err != nil {
		t.Fatal(err)
	}
	if total != 3 || errors != 1 {
		t.Fatalf("total=%d errors=%d, want 3/1", total, errors)
	}
	if avg != 20 { // (12+30+18)/3 = 20
		t.Fatalf("avg latency=%d, want 20", avg)
	}

	var status, digest, kind string
	if err := d.QueryRow(`SELECT status, COALESCE(args_digest,''), COALESCE(error_kind,'')
FROM tool_usage WHERE tool_key=$1 AND status='error'`, key).Scan(&status, &digest, &kind); err != nil {
		t.Fatal(err)
	}
	if status != "error" || digest != "cccccccccccc" || kind != "args_invalid_json" {
		t.Fatalf("unexpected error row: status=%q digest=%q kind=%q", status, digest, kind)
	}

	// 账本里不得出现参数正文：用 information_schema 反证"没有正文列"。
	var extraTextCols int
	if err := d.QueryRow(`
SELECT COUNT(*) FROM information_schema.columns
WHERE table_name='tool_usage' AND data_type IN ('text','jsonb')
  AND column_name NOT IN ('tool_key','agent_key','session_id','status','args_digest','error_kind')`).Scan(&extraTextCols); err != nil {
		t.Fatal(err)
	}
	if extraTextCols != 0 {
		t.Fatalf("tool_usage 出现了预期外的文本列: %d", extraTextCols)
	}
}

// TestToolUsageStatsAggregates ranks per tool and never invents outcomes for rows
// written before the status column existed (they count as calls with unknown status,
// never as successes).
func TestToolUsageStatsAggregates(t *testing.T) {
	d := openUsageDB(t)
	okKey := t.Name() + "_ok"
	badKey := t.Name() + "_bad"
	legacyKey := t.Name() + "_legacy"
	keys := []string{okKey, badKey, legacyKey}
	cleanup := func() { _, _ = d.Exec(`DELETE FROM tool_usage WHERE tool_key = ANY($1)`, keys) }
	defer d.Close()
	cleanup()
	defer cleanup()

	for _, r := range []*ToolUsage{
		{ToolKey: okKey, Status: "ok", LatencyMs: 10},
		{ToolKey: okKey, Status: "ok", LatencyMs: 20},
		{ToolKey: okKey, Status: "error", LatencyMs: 200, ErrorKind: "tool_error"},
		{ToolKey: badKey, Status: "error", LatencyMs: 5, ErrorKind: "tool_error"},
		{ToolKey: legacyKey}, // 老数据：status=''
	} {
		if err := d.InsertToolUsage(r); err != nil {
			t.Fatal(err)
		}
	}

	stats, err := d.ToolUsageStats()
	if err != nil {
		t.Fatal(err)
	}
	if st := stats[okKey]; st == nil || st.Calls != 3 || st.Errors != 1 || st.AvgLatencyMs == nil || *st.AvgLatencyMs != 15 {
		t.Fatalf("%s: %+v", okKey, st)
	}
	if st := stats[badKey]; st == nil || st.Calls != 1 || st.Errors != 1 || st.AvgLatencyMs != nil {
		t.Fatalf("%s: %+v", badKey, st)
	}
	if st := stats[legacyKey]; st == nil || st.Calls != 1 || st.Errors != 0 || st.AvgLatencyMs != nil {
		t.Fatalf("%s 应只算调用、不算失败: %+v", legacyKey, st)
	}
}

// TestToolUsageKeepsLongDigest verifies a longer-than-expected fingerprint survives a
// round trip (no implicit truncation or CHECK constraint sneaks in later).
func TestToolUsageKeepsLongDigest(t *testing.T) {
	d := openUsageDB(t)
	key := t.Name() + "_digest"
	cleanup := func() { _, _ = d.Exec(`DELETE FROM tool_usage WHERE tool_key=$1`, key) }
	defer d.Close()
	cleanup()
	defer cleanup()

	long := ""
	for i := 0; i < 400; i++ {
		long += "a"
	}
	if err := d.InsertToolUsage(&ToolUsage{ToolKey: key, Status: "ok", ArgsDigest: long}); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var got string
	if err := d.QueryRow(`SELECT args_digest FROM tool_usage WHERE tool_key=$1`, key).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(long) {
		t.Fatalf("digest 长度=%d want %d", len(got), len(long))
	}
	_ = time.Now() // 保持 time 导入在任何断言调整后仍被使用
}
