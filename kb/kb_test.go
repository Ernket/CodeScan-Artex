package kb

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// newTestKB builds a fixture knowledge.db (the DSH 28-column schema + FTS5
// mirror) in a temp dir and returns an opened Client plus the dir.
func newTestKB(t *testing.T) (*Client, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "knowledge.db")
	db, err := sql.Open("sqlite", dbPath)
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
);
CREATE VIRTUAL TABLE poc_fts USING fts5(poc_id UNINDEXED, title, cve, component, versions, tags, description, content);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("fixture schema: %v", err)
	}
	rows := []struct {
		code, title, category, component, description, tags, verifiedNote, engagement, asset, content string
		verified                                                                                      int
		hitCount                                                                                      int
	}{
		{
			code: "1panel-面板登录验证码绕过", title: "1Panel 面板登录验证码绕过（ignoreCaptcha=true → ErrAuth）",
			category: "auth-bypass", component: "1Panel", description: "绕过面板登录验证码后进入口令审计",
			tags: "1panel,验证码", verifiedNote: "bzp88 实测通过", engagement: "bzp88", asset: "bzp88.com",
			content: "print('1panel bypass')", verified: 1, hitCount: 3,
		},
		{
			code: "phpwind-7.3.2-后台-getshell", title: "PHPWind 7.3.2 后台 Getshell 优先级手册",
			category: "rce", component: "phpwind", description: "权限自检判据清单 + P0 SQL OUTFILE",
			tags: "phpwind,getshell",
		},
		{
			code: "1panel-版本区间误判避坑", title: "教训：1Panel 版本区间误判避坑指南",
			category: "info-leak", component: "1Panel",
			description: "已证否：GHSA first_patched_version 漏掉 LTS 分支，路由集合差集法才是正确判据",
			verified:    1,
		},
		{
			code: "sclub-403-referer-绕过", title: "SCLUB 403 站点规则可被本站 Referer 绕过",
			category: "auth-bypass", component: "sclub", description: "探测假阴性：403 需要本站 referer", verified: 1,
		},
	}
	for _, r := range rows {
		if _, err := db.Exec(`INSERT INTO poc (code, title, kind, category, component, description, tags, verified, verified_note, engagement_name, asset_target, content, hit_count, created_at, updated_at)
VALUES (?,?, 'poc', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z')`,
			r.code, r.title, r.category, r.component, r.description, r.tags, r.verified, r.verifiedNote, r.engagement, r.asset, r.content, r.hitCount); err != nil {
			t.Fatalf("insert fixture row: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close fixture db: %v", err)
	}

	c, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, dir
}

func bucketCodes(es []*Entry) []string {
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Code)
	}
	return out
}

func hasCode(es []*Entry, code string) bool {
	for _, e := range es {
		if e.Code == code {
			return true
		}
	}
	return false
}

func TestSearchStrictAndTiers(t *testing.T) {
	c, _ := newTestKB(t)
	res, err := c.Search(SearchOptions{Query: "1panel 验证码"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if !hasCode(res.Ammo, "1panel-面板登录验证码绕过") {
		t.Fatalf("strict hit missing from ammo: ammo=%v playbook=%v negative=%v",
			bucketCodes(res.Ammo), bucketCodes(res.Playbook), bucketCodes(res.Negative))
	}
	if hasCode(res.Ammo, "1panel-版本区间误判避坑") {
		t.Fatal("strict AND should not match the version-only entry")
	}
	// The verified, non-negative entry must be ammo (not playbook).
	if len(res.Playbook) != 0 {
		t.Fatalf("expected no playbook hits, got %v", bucketCodes(res.Playbook))
	}
}

func TestSearchLooseChineseBigrams(t *testing.T) {
	c, _ := newTestKB(t)
	res, err := c.Search(SearchOptions{Query: "面板登录绕过验证码"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if !hasCode(res.Ammo, "1panel-面板登录验证码绕过") {
		t.Fatalf("loose CJK bigram search missed the entry: ammo=%v playbook=%v",
			bucketCodes(res.Ammo), bucketCodes(res.Playbook))
	}
}

func TestSearchNegativeBucket(t *testing.T) {
	c, _ := newTestKB(t)
	res, err := c.Search(SearchOptions{Query: "1panel 版本"})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if !hasCode(res.Negative, "1panel-版本区间误判避坑") {
		t.Fatalf("negative-marker entry not in negative bucket: negative=%v ammo=%v",
			bucketCodes(res.Negative), bucketCodes(res.Ammo))
	}
	if hasCode(res.Ammo, "1panel-版本区间误判避坑") {
		t.Fatal("negative entry must not surface as ammo")
	}
}

func TestSearchFiltersAndEscape(t *testing.T) {
	c, _ := newTestKB(t)
	// category filter
	res, err := c.Search(SearchOptions{Query: "绕过", Categories: []string{"auth-bypass"}})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	for _, e := range append(append(res.Ammo, res.Playbook...), res.Negative...) {
		if e.Category != "auth-bypass" {
			t.Fatalf("category filter leaked: %s (%s)", e.Code, e.Category)
		}
	}
	// LIKE wildcards in the query must not error or over-match
	if _, err := c.Search(SearchOptions{Query: "50%_off 100%"}); err != nil {
		t.Fatalf("wildcard query errored: %v", err)
	}
	// verified filter
	verified := true
	res, err = c.Search(SearchOptions{Query: "1panel", Verified: &verified})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	for _, e := range append(append(res.Ammo, res.Playbook...), res.Negative...) {
		if !e.Verified {
			t.Fatalf("verified filter leaked: %s", e.Code)
		}
	}
}

func TestGetRecordsReuse(t *testing.T) {
	c, dir := newTestKB(t)
	e, err := c.Get("1panel-面板登录验证码绕过", GetOptions{CountReuse: true, UsedOn: "ARTEX task#9/i2"})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if e.Content == "" {
		t.Fatal("expected inline content")
	}
	if e.HitCount != 4 {
		t.Fatalf("hit_count not incremented: %d", e.HitCount)
	}
	if e.Polarity != "positive" {
		t.Fatalf("expected positive polarity, got %q", e.Polarity)
	}
	// verify the write actually landed in the database
	db, err := sql.Open("sqlite", filepath.Join(dir, "knowledge.db"))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db.Close()
	var hc int
	var used string
	if err := db.QueryRow(`SELECT hit_count, COALESCE(used_on,'') FROM poc WHERE code=?`, e.Code).Scan(&hc, &used); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if hc != 4 || used != "ARTEX task#9/i2" {
		t.Fatalf("reuse not persisted: hit_count=%d used_on=%q", hc, used)
	}
	// by id
	byID, err := c.Get("1", GetOptions{})
	if err != nil || byID == nil || byID.Code != e.Code {
		t.Fatalf("get by id: %v %+v", err, byID)
	}
	// unknown key
	if _, err := c.Get("no-such-code", GetOptions{}); err == nil {
		t.Fatal("expected error for unknown code")
	}
}

func TestGetContentFromFile(t *testing.T) {
	c, dir := newTestKB(t)
	// point row 4 at a payload file with no inline content
	rel := filepath.Join("pocs", "sclub-403-referer-绕过", "poc.sh")
	abs := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte("curl -e http://site/ ..."), 0o644); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "knowledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE poc SET content='', path=? WHERE code='sclub-403-referer-绕过'`, abs); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	e, err := c.Get("sclub-403-referer-绕过", GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if e.Content != "curl -e http://site/ ..." {
		t.Fatalf("file fallback failed: %q", e.Content)
	}
}

func TestAddValidatesThreePieceSet(t *testing.T) {
	c, _ := newTestKB(t)
	_, err := c.Add(AddInput{Title: "只有标题"})
	var missing *MissingError
	if !errors.As(err, &missing) {
		t.Fatalf("expected MissingError, got %v", err)
	}
	for _, want := range []string{"category", "engagement", "asset_target", "verified"} {
		found := false
		for _, m := range missing.Missing {
			if len(m) >= len(want) && m[:len(want)] == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing list lacks %q: %v", want, missing.Missing)
		}
	}
	// 资料类（polarity=context）免 verified / verified_note，可正常入库。
	if _, err := c.Add(AddInput{
		Title: "第三方框架阅读笔记", Category: "rce", Polarity: "context",
		EngagementName: "https://example.com/repo", AssetTarget: "repo",
	}); err != nil {
		t.Fatalf("context entry should be accepted without verified: %v", err)
	}
	// 实测类只给 verified 不给证据，仍要拦 verified_note。
	_, err = c.Add(AddInput{
		Title: "实测但没证据", Category: "rce", Polarity: "positive",
		EngagementName: "e", AssetTarget: "a", Verified: true,
	})
	if !errors.As(err, &missing) {
		t.Fatalf("verified without note must be rejected, got %v", err)
	}
	found := false
	for _, m := range missing.Missing {
		if len(m) >= len("verified_note") && m[:len("verified_note")] == "verified_note" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing list lacks verified_note: %v", missing.Missing)
	}
	// category=other is rejected
	_, err = c.Add(AddInput{
		Title: "x", Category: "other", EngagementName: "e", AssetTarget: "a",
		Verified: true, VerifiedNote: "ok",
	})
	if !errors.As(err, &missing) {
		t.Fatalf("category=other must be rejected, got %v", err)
	}
}

func TestAddCreatesMergesAndKeepsReuse(t *testing.T) {
	c, dir := newTestKB(t)
	in := AddInput{
		Title: "测试平台 反序列化 RCE", Category: "deserialization", CVE: "CVE-2026-0001",
		Component: "testplat", Description: "desc v1", Usage: "python poc.py -u URL",
		Content: "print('exp')", Language: "python",
		EngagementName: "测试靶标", AssetTarget: "test.example.com",
		Verified: true, VerifiedNote: "实测回显 id=0",
	}
	res, err := c.Add(in)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	if !res.Created {
		t.Fatal("first add should create")
	}
	if _, err := os.Stat(res.Path); err != nil {
		t.Fatalf("payload file missing: %v", err)
	}
	if filepath.Ext(res.Path) != ".py" {
		t.Fatalf("language→filename mapping wrong: %s", res.Path)
	}
	// reuse then merge: hit_count must survive
	if _, err := c.Get(res.Code, GetOptions{CountReuse: true, UsedOn: "ARTEX task#1"}); err != nil {
		t.Fatalf("Get: %v", err)
	}
	in.Usage = "desc v2"
	res2, err := c.Add(in)
	if err != nil {
		t.Fatalf("Add(merge): %v", err)
	}
	if res2.Created {
		t.Fatal("second add should merge, not create")
	}
	e, err := c.Get(res.Code, GetOptions{})
	if err != nil {
		t.Fatalf("Get after merge: %v", err)
	}
	if e.HitCount != 1 {
		t.Fatalf("merge clobbered hit_count: %d", e.HitCount)
	}
	if e.Usage != "desc v2" {
		t.Fatalf("merge did not update usage: %q", e.Usage)
	}
	// FTS row must exist (searchable by a term only in the new entry)
	fts, err := sql.Open("sqlite", filepath.Join(dir, "knowledge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer fts.Close()
	var n int
	if err := fts.QueryRow(`SELECT count(*) FROM poc_fts WHERE poc_id = ?`, ftsPocID(res.ID)).Scan(&n); err != nil {
		t.Fatalf("fts query: %v", err)
	}
	if n != 1 {
		t.Fatalf("fts row missing: %d", n)
	}
}

func TestExtractTerms(t *testing.T) {
	terms := extractTerms("对 http://154.39.66.9:8080 的 1Panel 面板测试登录验证码绕过")
	got := map[string]bool{}
	for _, tm := range terms {
		got[tm.text] = true
	}
	for _, want := range []string{"154.39.66.9", "8080", "1panel", "面板", "登录", "验证", "绕过"} {
		if !got[want] {
			t.Fatalf("term %q missing from %+v", want, terms)
		}
	}
	if got["http"] {
		t.Fatal("stopword http must be dropped")
	}
}

func TestSlugCode(t *testing.T) {
	if got := slugCode("1Panel 面板登录验证码绕过（ignoreCaptcha=true → ErrAuth）", ""); got == "" || !within("x", filepath.Join("x", got)) {
		t.Fatalf("slugCode produced an unusable code: %q", got)
	}
	if got := slugCode("", "CVE-2026-0001"); got != "cve-2026-0001" {
		t.Fatalf("slugCode cve fallback: %q", got)
	}
}

func TestPathsSurviveCopiedKnowledgeBase(t *testing.T) {
	c, dir := newTestKB(t)
	in := AddInput{
		Title: "路径可移植性", Category: "methodology", Polarity: "context",
		EngagementName: "e", AssetTarget: "a", Content: "echo hi", Language: "bash",
	}
	res, err := c.Add(in)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	var stored string
	if err := c.db.QueryRow(`SELECT path FROM poc WHERE code=?`, res.Code).Scan(&stored); err != nil {
		t.Fatalf("read path: %v", err)
	}
	if filepath.IsAbs(stored) {
		t.Fatalf("stored path should be relative, got %q", stored)
	}
	// 模拟“库被拷到另一台机器”：把 path 改成别处的绝对路径。
	foreign := filepath.Join("C:", "Users", "someone", ".dsh", "redteam", filepath.FromSlash(stored))
	if _, err := c.db.Exec(`UPDATE poc SET path=? WHERE code=?`, foreign, res.Code); err != nil {
		t.Fatal(err)
	}
	e, err := c.Get(res.Code, GetOptions{})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if e.Content != "echo hi" {
		t.Fatalf("legacy absolute path should rebase to local pocs, content=%q", e.Content)
	}
	if !within(filepath.Join(dir, "pocs"), e.Path) {
		t.Fatalf("resolved path should live under local pocs, got %q", e.Path)
	}
}

func TestContextEntryNeedsNoVerified(t *testing.T) {
	c, _ := newTestKB(t)
	if _, err := c.Add(AddInput{
		Title: "资料类", Category: "recon", Polarity: "context",
		EngagementName: " https://example.com/repo ", AssetTarget: "repo",
	}); err != nil {
		t.Fatalf("context entry: %v", err)
	}
	_, err := c.Add(AddInput{
		Title: "实测缺证据", Category: "recon", Polarity: "positive",
		EngagementName: "e", AssetTarget: "a", Verified: true,
	})
	var missing *MissingError
	if !errors.As(err, &missing) {
		t.Fatalf("verified without note must fail, got %v", err)
	}
}
