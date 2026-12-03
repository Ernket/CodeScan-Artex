package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestReportFindingDeduplicatesIdenticalReport 是工具层的幂等契约：同一任务里
// 「漏洞类别 + 证据」相同的第二次上报，返回已有记录、明确告知已去重、且不算一次写回。
func TestReportFindingDeduplicatesIdenticalReport(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("finding dedupe tool", "去重", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	payload := map[string]any{
		"vulnclass": "越权", "severity": "high",
		"summary":  "/api/order 未校验订单归属",
		"evidence": "src/main/java/com/x/OrderController.java:57",
	}

	out1 := callReportFinding(t, ts, payload)
	id1 := findingIDFrom(t, out1)
	if id1 == 0 {
		t.Fatal("首次上报应成功")
	}
	if got := ts.Writes().Findings; got != 1 {
		t.Fatalf("首次上报应计 1 次写回，实际 %d", got)
	}

	// 原样再报一次（重试/回放的典型形态）。
	raw, _ := json.Marshal(payload)
	res, err := ts.addFinding().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("重复上报不应报错: %q", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "deduplicated") {
		t.Fatalf("重复上报应明确告知已去重: %q", res.Flatten())
	}
	out2 := reportFindingResult(t, res.Flatten())
	if out2["deduped"] != true {
		t.Fatalf("返回体应带 deduped=true: %v", out2)
	}
	if got := findingIDFrom(t, out2); got != id1 {
		t.Fatalf("应返回已有漏洞 id: %d vs %d", got, id1)
	}
	if got := ts.Writes().Findings; got != 1 {
		t.Fatalf("重复上报不得计入写回量，实际 %d", got)
	}

	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND dedupe_key IS NOT NULL`, task.ID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("应只落 1 条漏洞，实际 %d", rows)
	}
}

// TestReportFindingKeepsDistinctDefects: 去重只针对"同类别 + 同证据"，换证据或换类别
// 都是新缺陷，必须各自落库。
func TestReportFindingKeepsDistinctDefects(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("finding dedupe distinct", "不同缺陷", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	base := map[string]any{"vulnclass": "SQL注入", "severity": "high", "summary": "拼接 SQL", "evidence": "src/Dao.java:12"}
	variants := []map[string]any{
		base,
		{"vulnclass": "SQL注入", "severity": "high", "summary": "拼接 SQL", "evidence": "src/OtherDao.java:40"}, // 换证据
		{"vulnclass": "命令注入", "severity": "high", "summary": "拼接命令", "evidence": "src/Dao.java:12"},         // 换类别
	}
	ids := map[int64]bool{}
	for _, v := range variants {
		out := callReportFinding(t, ts, v)
		ids[findingIDFrom(t, out)] = true
	}
	if len(ids) != 3 {
		t.Fatalf("三种不同缺陷应各自建记录，实际 %d 条", len(ids))
	}
	if got := ts.Writes().Findings; got != 3 {
		t.Fatalf("写回计数=%d want 3", got)
	}
}

// TestFindingDedupeKeyIgnoresCaseAndWhitespace: 类别大小写、证据空白差异不应绕过幂等。
func TestFindingDedupeKeyIgnoresCaseAndWhitespace(t *testing.T) {
	a := findingDedupeKey("SQL注入", "src/Dao.java:12")
	b := findingDedupeKey("  sql注入 ", "src/Dao.java:12\n")
	if a != b {
		t.Fatalf("规范化后应同键: %q vs %q", a, b)
	}
	if a == findingDedupeKey("SQL注入", "src/Dao.java:13") {
		t.Fatal("证据不同不应同键")
	}
	if len(a) != 16 {
		t.Fatalf("键长应为 16，实际 %d", len(a))
	}
}
