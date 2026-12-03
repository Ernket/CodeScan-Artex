package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// =====================================================================
// 工具入参解码的两条硬约束（见 agent/args.go）：
//   1. 任何 handler 都不许用 `_ = json.Unmarshal(...)` 吞掉**模型给的参数**；
//   2. 每个 handler 都必须把"参数解不开"报成可诊断的错误（带 marker/长度/摘要），
//      而不是零值静默执行、也不是回一句与故障无关的业务提示。
// =====================================================================

// allowSwallowedDecode 是"允许吞错"的唯一形态：解的是数据库里存的节点 payload。
// 老库的 payload 可能缺字段/格式更旧，零值是合理降级；这与"模型这次调用的参数被
// max_tokens 截断"完全是两件事，绝不能共用一条静默路径。
var allowSwallowedDecode = regexp.MustCompile(`^_ = json\.Unmarshal\(\w+\.Payload, &`)

// anySwallowedDecode 匹配所有 `_ = json.Unmarshal(`；不在白名单里的都要报出来。
var anySwallowedDecode = regexp.MustCompile(`_ = json\.Unmarshal\(`)

// TestToolHandlersDoNotSwallowDecodeErrors is the static regression guard for the
// call sites migrated to decodeToolArgs. It used to only look for the literal
// `_ = json.Unmarshal(in,` — which let one handler survive for a whole round just by
// naming its parameter `raw` (agent/tools_digest.go's expand_digest, where a truncated
// call degraded into "#0 不是 digest 节点"). Now every swallowed decode must be a
// *.Payload one.
func TestToolHandlersDoNotSwallowDecodeErrors(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if !anySwallowedDecode.MatchString(line) {
				continue
			}
			checked++
			trimmed := strings.TrimSpace(line)
			if allowSwallowedDecode.MatchString(trimmed) {
				continue
			}
			t.Errorf("%s:%d 仍在使用 `_ = json.Unmarshal(...)` 且不是 payload 解码，请改用 decodeToolArgs：%s",
				filepath.Base(f), i+1, trimmed)
		}
	}
	if checked == 0 {
		// 一个都没扫到说明正则或文件集失效了，这条守卫会变成永远通过的空测试。
		t.Fatal("没有扫描到任何 `_ = json.Unmarshal(`，静态守卫已失效")
	}
}

// TestToolHandlersReportTruncatedArgs walks the four handlers that were still on raw
// json.Unmarshal (the two biggest-payload tools among them: report_finding /
// insert_assets) and asserts a cut-off argument list comes back as the diagnostic
// naming the tool — not as a business error about the missing field, and never as a
// silent zero-value run.
func TestToolHandlersReportTruncatedArgs(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("args decode 2", "参数解析诊断", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	cases := []struct {
		tool string
		call func() (actool.Result, error)
	}{
		{
			tool: "report_finding",
			// 被 max_tokens 截断的典型形态：JSON 写到一半就没了。
			call: func() (actool.Result, error) {
				return ts.addFinding().Call(context.Background(),
					json.RawMessage(`{"vulnclass":"SQL注入","name":"登录处 SQL 注入","severity":"high","summary":"拼 SQL","evidence":`), nil)
			},
		},
		{
			tool: "insert_assets",
			call: func() (actool.Result, error) {
				return ts.insertAssets().Call(context.Background(),
					json.RawMessage(`{"assets":[{"type":"domain",`), nil)
			},
		},
		{
			tool: "add_company_scope",
			call: func() (actool.Result, error) {
				return ts.addCompanyScope().Call(context.Background(),
					json.RawMessage(`{"company":"ACME","scope":`), nil)
			},
		},
		{
			tool: "expand_digest",
			call: func() (actool.Result, error) {
				return ts.expandDigest().Call(context.Background(),
					json.RawMessage(`{"id":`), nil)
			},
		},
	}
	for _, c := range cases {
		res, err := c.call()
		if err != nil {
			t.Fatalf("%s: 不应返回 transport error: %v", c.tool, err)
		}
		if !res.IsError {
			t.Fatalf("%s: 截断参数必须返回工具错误，得到 %q", c.tool, res.Flatten())
		}
		text := res.Flatten()
		for _, want := range []string{ArgsErrorMarkerJSON, "参数无法解析", c.tool, "拆小"} {
			if !strings.Contains(text, want) {
				t.Fatalf("%s: 工具错误缺少 %q:\n%s", c.tool, want, text)
			}
		}
	}
}

func TestAssetToolsDecodeLabels(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("args label", "解码标签", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	for _, tool := range []actool.CoreTool{ts.addTaskScope(), ts.listUntestedAssets(), ts.listAssets(), ts.listCompanies()} {
		t.Run(tool.Name(), func(t *testing.T) {
			res, err := tool.Call(t.Context(), json.RawMessage(`{"key":`), nil)
			if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "（工具 "+tool.Name()+"）") {
				t.Fatalf("解码报错必须点名 %s: %s (%v)", tool.Name(), res.Flatten(), err)
			}
		})
	}
}

// TestProveGoalReportsTruncatedArgs walks the real handler end-to-end (with a real
// exploration store, like the coverage-gate tests): a cut-off argument list must come
// back as a diagnostic naming the tool, not as "goal_id 和 evidence_id 必填".
func TestProveGoalReportsTruncatedArgs(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("args decode", "参数解析诊断", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)

	// 被 max_tokens 截断的典型形态：JSON 写到一半。
	res, err := ts.proveGoal().Call(context.Background(),
		json.RawMessage(`{"goal_id":1,"evidence_id":`), nil)
	if err != nil {
		t.Fatalf("不应返回 transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("应返回工具错误，得到 %q", res.Flatten())
	}
	text := res.Flatten()
	for _, want := range []string{"参数无法解析", "prove_goal", "截断", "拆小"} {
		if !strings.Contains(text, want) {
			t.Fatalf("工具错误缺少 %q:\n%s", want, text)
		}
	}

	// 对照：完整参数不应命中这条诊断（会走到"目标不存在"这类业务校验）。
	okRes, err := ts.proveGoal().Call(context.Background(),
		json.RawMessage(`{"goal_id":999999,"evidence_id":999998,"reason":"x"}`), nil)
	if err != nil {
		t.Fatalf("不应返回 transport error: %v", err)
	}
	if strings.Contains(okRes.Flatten(), "参数无法解析") {
		t.Fatalf("合法 JSON 被误判为解析失败:\n%s", okRes.Flatten())
	}
	if !okRes.IsError {
		t.Fatal("不存在的目标应被业务校验拦下")
	}
}
