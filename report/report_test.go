package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestMarkdownIncludesSourceFields(t *testing.T) {
	const rule = "audit.java.sql-concat-taint"
	const lead = "audit.java.sql-concat-taint@src/main/java/UserController.java:88"
	node := &db.Node{
		ID: 7,
		Payload: []byte(`{
			"vulnclass":"SQL注入",
			"name":"SQL 注入",
			"severity":"high",
			"summary":"拼接 SQL",
			"source_rule_id":"` + rule + `",
			"source_lead":"` + lead + `",
			"evidence":{"poc":"stmt.executeQuery(sql)"}
		}`),
	}
	fv := parseFinding(node)
	if fv.SourceRuleID != rule || fv.SourceLead != lead {
		t.Fatalf("parseFinding source fields = %q / %q", fv.SourceRuleID, fv.SourceLead)
	}
	md := Markdown(Input{
		Title:       "任务",
		Goal:        "目标",
		GeneratedAt: time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC),
		Findings:    []*db.Node{node},
	})
	for _, want := range []string{
		"### 1. [HIGH] SQL 注入",
		"- **来源规则**：" + rule,
		"- **来源线索**：" + lead,
		"**PoC / 证据：**",
		"stmt.executeQuery(sql)",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q:\n%s", want, md)
		}
	}
}

func TestMarkdownOmitsSourceFieldsWhenAbsent(t *testing.T) {
	node := &db.Node{
		ID:      8,
		Payload: []byte(`{"vulnclass":"越权","name":"未鉴权","severity":"medium","summary":"s"}`),
	}
	md := Markdown(Input{Title: "t", GeneratedAt: time.Now(), Findings: []*db.Node{node}})
	if strings.Contains(md, "来源规则") || strings.Contains(md, "来源线索") {
		t.Fatalf("source labels should be omitted when empty:\n%s", md)
	}
}
