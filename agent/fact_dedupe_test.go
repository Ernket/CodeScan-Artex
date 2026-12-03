package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestRecordFactDeduplicatesIdenticalResubmission pins the tool-level half of the
// round-5 change: the same fact submitted twice (identical summary/evidence/detail,
// same intent) yields ONE node, the second call says so, and it is NOT counted as a
// write — otherwise a replayed submission would look like progress.
func TestRecordFactDeduplicatesIdenticalResubmission(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("fact dedupe tool", "去重", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "审 /api/user 的鉴权"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	tool := ts.recordFact()

	args, _ := json.Marshal(map[string]any{
		"intent_id":  intentID,
		"summary":    "/api/user 未做鉴权，任意登录用户可读他人数据",
		"detail":     "UserController.get 没有任何鉴权注解，直接按 id 查库。",
		"evidence":   "src/main/java/com/x/UserController.java:88",
		"confidence": "observed",
	})
	res, err := tool.Call(context.Background(), args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "fact recorded:") {
		t.Fatalf("首次写入应成功: %q", res.Flatten())
	}
	if got := ts.Writes().Facts; got != 1 {
		t.Fatalf("首次写入应计 1 次写回，实际 %d", got)
	}

	// 原样再交一次（重试/回放的典型形态）。
	res, err = tool.Call(context.Background(), args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("重复提交不应报错: %q", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "deduplicated") {
		t.Fatalf("重复提交应明确告知已去重: %q", res.Flatten())
	}
	if got := ts.Writes().Facts; got != 1 {
		t.Fatalf("重复提交不得计入写回量，实际 %d", got)
	}

	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND dedupe_key IS NOT NULL`,
		task.ExplorationID, db.KindFact).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("应只落 1 条 fact，实际 %d", rows)
	}
}

// TestRecordFactKeepsDistinctFacts: dedupe must not swallow加料 —不同证据或不同
// detail 是不同材料，必须各自落库。
func TestRecordFactKeepsDistinctFacts(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("fact dedupe keep", "不同材料", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	intentID, err := store.AddIntent(map[string]any{"summary": "审鉴权面"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	tool := ts.recordFact()

	base := map[string]any{"intent_id": intentID, "summary": "同一句话的结论", "evidence": "A.java:1"}
	variants := []map[string]any{
		base,
		{"intent_id": intentID, "summary": "同一句话的结论", "evidence": "B.java:2"},                                         // 证据不同
		{"intent_id": intentID, "summary": "同一句话的结论", "evidence": "A.java:1", "detail": "补了细节"},                       // 细节不同
		{"intent_id": intentID, "summary": "同一句话的结论", "evidence": "A.java:1", "detail": "", "confidence": "inferred"}, // 只改标注
	}
	for i, v := range variants {
		raw, _ := json.Marshal(v)
		if _, err := tool.Call(context.Background(), raw, nil); err != nil {
			t.Fatal(err)
		}
		_ = i
	}
	// 期望：1 与 4 视为同一份结论（只有 confidence 不同），2、3 各自独立 → 3 条。
	if got := ts.Writes().Facts; got != 3 {
		t.Fatalf("写回计数=%d want 3（1 与 4 合并）", got)
	}
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind=$2 AND dedupe_key IS NOT NULL`,
		task.ExplorationID, db.KindFact).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 3 {
		t.Fatalf("facts=%d want 3", rows)
	}
}
