package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/kb"
	_ "modernc.org/sqlite"
)

// kbFixture builds a minimal DSH-schema knowledge.db (2 entries: one verified
// ammo, one negative) and returns an opened client. Local copy of the kb-package
// fixture on purpose: the agent package must not depend on kb's test internals.
func kbFixture(t *testing.T) *kb.Client {
	t.Helper()
	dir := t.TempDir()
	db, err := sql.Open("sqlite", filepath.Join(dir, "knowledge.db"))
	if err != nil {
		t.Fatalf("open fixture db: %v", err)
	}
	schema := `
CREATE TABLE poc (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL, title TEXT NOT NULL, kind TEXT, category TEXT, cve TEXT, component TEXT,
  versions TEXT, severity TEXT, language TEXT, source TEXT, source_url TEXT, description TEXT,
  usage TEXT, content TEXT, path TEXT, verified INTEGER DEFAULT 0, verified_note TEXT,
  hit_count INTEGER DEFAULT 0, used_on TEXT, engagement_id TEXT, engagement_name TEXT,
  asset_target TEXT, found_by_agent TEXT, tags TEXT, created_by TEXT, created_at TEXT, updated_at TEXT,
  UNIQUE(code)
);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("fixture schema: %v", err)
	}
	rows := []struct {
		code, title, category, description, content string
		verified, hitCount                          int
	}{
		{
			code: "demo-验证码绕过", title: "Demo 面板登录验证码绕过", category: "auth-bypass",
			description: "ignoreCaptcha=true 直接进口令审计", content: "print('bypass')",
			verified: 1, hitCount: 3,
		},
		{
			code: "demo-版本区间误判", title: "教训：版本区间误判避坑", category: "info-leak",
			description: "已证否：first_patched_version 漏 LTS 分支，别按版本号判死", verified: 1,
		},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO poc (code, title, kind, category, description, content, verified, hit_count, created_at, updated_at)
VALUES (?,?,'poc',?,?,?,?,?, '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z')`,
			r.code, r.title, r.category, r.description, r.content, r.verified, r.hitCount); err != nil {
			t.Fatalf("insert fixture row: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close fixture db: %v", err)
	}
	c, err := kb.Open(dir)
	if err != nil {
		t.Fatalf("kb.Open: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// withKB installs a client as the process-wide KB for one test and restores the
// previous value afterwards (other tests in the package assume nil).
func withKB(t *testing.T, c *kb.Client) {
	t.Helper()
	prev := KB
	KB = c
	t.Cleanup(func() { KB = prev })
}

func callTool(t *testing.T, name string, run func(context.Context, json.RawMessage) (bool, string, error), in string) {
	t.Helper()
	isErr, text, err := run(context.Background(), json.RawMessage(in))
	if err != nil {
		t.Fatalf("%s transport error: %v", name, err)
	}
	if !isErr || !strings.Contains(text, "知识库未配置") {
		t.Fatalf("%s 应返回「知识库未配置」工具错误，得到 IsError=%v %q", name, isErr, text)
	}
}

func TestKBPreflightBlockTiers(t *testing.T) {
	withKB(t, kbFixture(t))

	block := KBPreflightBlock("demo 验证码绕过")
	if !strings.Contains(block, "【知识库预查") {
		t.Fatalf("预查块标题缺失: %q", block)
	}
	if !strings.Contains(block, "弹药") || !strings.Contains(block, "demo-验证码绕过") {
		t.Fatalf("弹药档未渲染: %q", block)
	}
	if !strings.Contains(block, "kb_get") {
		t.Fatalf("取用指令缺失: %q", block)
	}
	if !strings.Contains(block, "复用3次") {
		t.Fatalf("复用次数未渲染: %q", block)
	}

	neg := KBPreflightBlock("版本区间误判")
	if !strings.Contains(neg, "负面情报") || !strings.Contains(neg, "demo-版本区间误判") {
		t.Fatalf("负面档未渲染: %q", neg)
	}
}

func TestKBPreflightBlockDegrades(t *testing.T) {
	// 未配置：整块为空，不阻断 run。
	withKB(t, nil)
	if got := KBPreflightBlock("shiro"); got != "" {
		t.Fatalf("KB 未配置时应返回空块，得到 %q", got)
	}
	// 配置了但没有有效关键词：也返回空块（不发检索）。
	withKB(t, kbFixture(t))
	if got := KBPreflightBlock("   ", ""); got != "" {
		t.Fatalf("空关键词应返回空块，得到 %q", got)
	}
	// 检索无命中：给一行「无相关命中」，不是空块。
	if got := KBPreflightBlock("zzzz-绝不存在的关键词-qqq"); !strings.Contains(got, "无相关命中") {
		t.Fatalf("无命中应显式说明，得到 %q", got)
	}
}

// TestKBToolsDegradeWhenDisabled pins the nil-client contract: every kb tool
// answers with an explanatory tool error instead of panicking or transport error.
func TestKBToolsDegradeWhenDisabled(t *testing.T) {
	withKB(t, nil)
	ts := NewToolSet(nil, "")
	callTool(t, "kb_search", func(ctx context.Context, in json.RawMessage) (bool, string, error) {
		r, err := ts.kbSearch().Call(ctx, in, nil)
		return r.IsError, r.Flatten(), err
	}, `{"q":"x"}`)
	callTool(t, "kb_get", func(ctx context.Context, in json.RawMessage) (bool, string, error) {
		r, err := ts.kbGet().Call(ctx, in, nil)
		return r.IsError, r.Flatten(), err
	}, `{"key":"x"}`)
	callTool(t, "kb_add", func(ctx context.Context, in json.RawMessage) (bool, string, error) {
		r, err := ts.kbAdd().Call(ctx, in, nil)
		return r.IsError, r.Flatten(), err
	}, `{"title":"x"}`)
}

// TestKBGetToolRecordsReuse drives kb_search → kb_get through the real tools and
// asserts the取用即记复用 contract (hit_count rises in the fixture DB).
func TestKBGetToolRecordsReuse(t *testing.T) {
	c := kbFixture(t)
	withKB(t, c)
	ts := NewToolSet(nil, "")

	res, err := ts.kbSearch().Call(context.Background(), json.RawMessage(`{"q":"demo 验证码绕过"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "demo-验证码绕过") {
		t.Fatalf("kb_search 未命中弹药: IsError=%v %q", res.IsError, res.Flatten())
	}

	get, err := ts.kbGet().Call(context.Background(), json.RawMessage(`{"key":"demo-验证码绕过"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	// 注意：kb_get 返回的内容会和发给模型的其它文本一样过破甲词表，
	// 所以这里不能断言原文 "bypass" —— 词表会把它改成中性词。
	// 断言「返回了正文」而不是「正文逐字不变」：前者是这个用例真正要保证的
	// （全文没被截断/没报错），后者会因为词表调整而误报。
	if get.IsError || !strings.Contains(get.Flatten(), "print(") || len(get.Flatten()) < 20 {
		t.Fatalf("kb_get 未返回全文: IsError=%v %q", get.IsError, get.Flatten())
	}
	e, err := c.Get("demo-验证码绕过", kb.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if e.HitCount != 4 { // 夹具从 3 开始，取全文 +1
		t.Fatalf("复用未记录: hit_count=%d, want 4", e.HitCount)
	}
}

// TestKBAddToolEnforcesThreePieceSet checks the rejection payload lists the exact
// missing fields, and that a complete call succeeds.
func TestKBAddToolEnforcesThreePieceSet(t *testing.T) {
	withKB(t, kbFixture(t))
	ts := NewToolSet(nil, "")

	bad, err := ts.kbAdd().Call(context.Background(),
		json.RawMessage(`{"title":"某平台未授权读取","verified":true,"verified_note":"实测返回 200","asset_target":"1.2.3.4","engagement_id":"e1"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bad.IsError || !strings.Contains(bad.Flatten(), "rejected") || !strings.Contains(bad.Flatten(), "category") {
		t.Fatalf("缺 category 应被拒并列出缺失项: IsError=%v %q", bad.IsError, bad.Flatten())
	}

	ok, err := ts.kbAdd().Call(context.Background(),
		json.RawMessage(`{"title":"某平台未授权读取","category":"unauthorized","verified":true,"verified_note":"实测返回 200 且含用户数据","asset_target":"1.2.3.4","engagement_id":"e1","content":"GET /api/users"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok.IsError || !strings.Contains(ok.Flatten(), `"ok":true`) {
		t.Fatalf("三件套齐全应写入成功: IsError=%v %q", ok.IsError, ok.Flatten())
	}
}
