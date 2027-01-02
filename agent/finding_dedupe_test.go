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

// TestFindingDedupeKeyIgnoresCaseAndWhitespace: 类别大小写、证据空白差异不应绕过幂等；
// 证据里能解析出 path:line 时使用任务内位置键（不再因换措辞而重复）。
func TestFindingDedupeKeyIgnoresCaseAndWhitespace(t *testing.T) {
	a := findingDedupeKey("SQL注入", "src/Dao.java:12", "", "")
	b := findingDedupeKey("  sql注入 ", "src/Dao.java:12\n", "", "")
	if a != b {
		t.Fatalf("规范化后应同键: %q vs %q", a, b)
	}
	if a != "loc:src/Dao.java:12:sql注入" {
		t.Fatalf("应使用位置键，实际 %q", a)
	}
	if a == findingDedupeKey("SQL注入", "src/Dao.java:13", "", "") {
		t.Fatal("证据不同位置不应同键")
	}
	// 同一位置换措辞、换证据文本仍是同一处缺陷（位置键不依赖证据措辞）。
	c := findingDedupeKey("SQL注入", "见 src/Dao.java:12，拼接 SQL 字符串", "", "")
	if c != a {
		t.Fatalf("同一位置换措辞应同键: %q vs %q", a, c)
	}
	// source/ 前缀与 ./ 归一化后仍是同一位置。
	d := findingDedupeKey("SQL注入", "source/src/Dao.java:12", "", "")
	if d != a {
		t.Fatalf("路径归一化后应同键: %q vs %q", a, d)
	}
	// 没有位置时退回文本哈希（16 位十六进制）。
	fallback := findingDedupeKey("SQL注入", "没有坐标的说明文本", "", "")
	if len(fallback) != 16 {
		t.Fatalf("兜底文本键长应为 16，实际 %d (%q)", len(fallback), fallback)
	}
	if fallback != findingDedupeKey("  sql注入 ", "没有坐标的说明文本\n", "", "") {
		t.Fatal("兜底文本键应忽略大小写与空白")
	}
}

// TestFindingDedupeKeyUsesSourceLead: 有位置（source_lead 或 evidence 中的
// path:line）时统一用 loc:<path>:<line>:<vulnclass>；rule_id 不进入键，所以同一
// 位置填/不填 source_lead 都命中同一条记录。
func TestFindingDedupeKeyUsesSourceLead(t *testing.T) {
	lead := "audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:88"
	a := findingDedupeKey("SQL注入", "第一次证据文本", lead, "")
	b := findingDedupeKey("SQL注入", "完全不同的证据措辞", lead, "")
	if a != b {
		t.Fatalf("同一位置同一类别应同键: %q vs %q", a, b)
	}
	if a != "loc:src/main/java/com/x/UserController.java:88:sql注入" {
		t.Fatalf("位置键应为 loc:<path>:<line>:<vulnclass>，实际 %q", a)
	}
	// rule_id 不进键：同位置换规则/只给 evidence 都命中同一键。
	sameLocOtherRule := findingDedupeKey("SQL注入", "第一次证据文本", "audit.java.command-taint@src/main/java/com/x/UserController.java:88", "")
	if sameLocOtherRule != a {
		t.Fatalf("rule_id 不应影响去重键: %q vs %q", sameLocOtherRule, a)
	}
	withEvidenceOnly := findingDedupeKey("SQL注入", "src/main/java/com/x/UserController.java:88 片段", "", "audit.java.sql-concat-taint")
	if withEvidenceOnly != a {
		t.Fatalf("不填 source_lead 只给证据位置应与填 lead 同键: %q vs %q", withEvidenceOnly, a)
	}
	// 不同类别即使同一位置也是不同缺陷。
	otherClass := findingDedupeKey("命令注入", "第一次证据文本", lead, "")
	if otherClass == a {
		t.Fatalf("不同 vulnclass 不应同键: %q", otherClass)
	}
	other := findingDedupeKey("SQL注入", "第一次证据文本", "audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:89", "")
	if other == a {
		t.Fatal("不同行不应同键")
	}
	// source_lead 只有 path:line（无 rule）时仍用 vulnclass。
	bare := findingDedupeKey("SQL注入", "", "src/main/java/com/x/UserController.java:88", "")
	if bare != a {
		t.Fatalf("无 rule 的 lead 应与带 rule 同键，实际 %q", bare)
	}
}
