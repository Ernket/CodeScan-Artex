package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestKBCuratorIngestMessageHasRequiredFields 验证派给入库员的消息里
// 把 kb_add 要的三件套和 POC 要素都写全了。
//
// 入库员只有 kb_search / kb_get / kb_add 三个工具，读不到 findings 表。
// 消息里少东西，它就只能瞎猜或者直接拒绝落库 —— 等于白跑一轮。
func TestKBCuratorIngestMessageHasRequiredFields(t *testing.T) {
	taskID := int64(604)
	f := &db.DBFinding{
		ID:        1234,
		TaskID:    &taskID,
		VulnClass: "sqli",
		Name:      "登录处布尔盲注",
		Severity:  "high",
		Summary:   "username 参数存在布尔盲注，可逐字符外带",
		Evidence:  "payload: admin' AND 1=1 -- - 返回 200，AND 1=2 返回 500",
		Report:    "## 复现\n1. POST /login\n2. ...",
	}

	msg := kbCuratorIngestMessage(f, taskID)

	must := []string{
		"已经过验证",             // 说明这条是 verified 来的
		"finding_id: 1234",  // 溯源
		"task#604",          // 归属任务
		"sqli",              // vuln_class
		"high",              // severity
		"登录处布尔盲注",           // 名称
		"username 参数存在布尔盲注", // 摘要
		"admin' AND 1=1",    // 证据里的 payload
		"category",          // 三件套 1
		"asset_target",      // 三件套 2
		"verified: true",    // 三件套 3
		"verified_note",     // 判据说明
		"engagement_id",     // 归属
		"kb_search",         // 先查重
		"kb_add",            // 再落库
	}
	for _, m := range must {
		if !strings.Contains(msg, m) {
			t.Fatalf("消息里缺少 %q\n---\n%s", m, msg)
		}
	}

	// 不能把 other 当成唯一建议 —— kb_add 会拒 category=other
	if !strings.Contains(msg, "不能是 other") {
		t.Fatalf("应明确禁止 category=other\n---\n%s", msg)
	}
}

// TestClip 验证截断留标记，免得 agent 以为内容就这么多。
func TestClip(t *testing.T) {
	short := "abc"
	if got := clip(short, 10); got != short {
		t.Fatalf("短文本不该改: %q", got)
	}
	long := strings.Repeat("x", 100)
	got := clip(long, 10)
	if !strings.HasPrefix(got, strings.Repeat("x", 10)) {
		t.Fatalf("应保留前 10 个字符: %q", got)
	}
	if !strings.Contains(got, "已截断") {
		t.Fatalf("截断处要有标记: %q", got)
	}
}

// TestKBCuratorIngestMessageNoTask 任务已删（TaskID=nil）时也要能拼出消息。
func TestKBCuratorIngestMessageNoTask(t *testing.T) {
	f := &db.DBFinding{ID: 9, VulnClass: "xss", Severity: "low", Summary: "反射型 XSS"}
	msg := kbCuratorIngestMessage(f, 0)
	if !strings.Contains(msg, "finding_id: 9") {
		t.Fatalf("缺 finding_id\n%s", msg)
	}
	if strings.Contains(msg, "task#0") {
		t.Fatalf("没有任务时不该写 task#0\n%s", msg)
	}
	if !strings.Contains(msg, "kb_add") {
		t.Fatalf("缺落库指令\n%s", msg)
	}
}
