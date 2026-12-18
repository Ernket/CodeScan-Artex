// Package kb gives ARTEX read-write access to the cross-target red-team
// knowledge base (the DSH "redteam" arsenal): a SQLite database
// (<dir>/knowledge.db, table poc + FTS5 index poc_fts) plus a pocs/ directory
// holding each entry's payload file.
//
// Design rules (agreed with the operator, do not relax):
//   - never ALTER the foreign DSH schema: write only columns DSH already defines;
//     polarity / category overrides live in ARTEX's own sidecar store
//     (MetaStore), not in this database;
//   - the DSH desktop app may have the same database open: WAL + busy_timeout,
//     short transactions, INSERT ... ON CONFLICT(code) DO UPDATE;
//   - entries must stay reusable across targets: Add enforces the mandatory
//     "three-piece set" (category, engagement+asset_target,
//     verified+verified_note) and returns the missing fields to the caller.
package kb

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	_ "modernc.org/sqlite"
)

// Categories is the DSH poc.category enum (also used to validate backfills).
// "other" is a valid stored value but a rejected backfill category.
var Categories = []string{
	"rce", "deserialization", "file-upload", "sqli", "unauthorized",
	"auth-bypass", "weak-password", "ssrf", "xxe", "path-traversal",
	"info-leak", "privesc", "tunnel",
	// 2026-10 新增：原 other 里沉淀的方法论/侦察/前端逆向/应用审计/环境/WAF/协议类
	"methodology", "recon", "frontend-reverse", "app-audit", "env", "waf", "protocol",
	"other",
}

// ValidCategory reports whether code is one of the DSH category enum values.
func ValidCategory(code string) bool {
	for _, c := range Categories {
		if c == code {
			return true
		}
	}
	return false
}

// negativeMarkers / contextMarkers are ported from the DSH kb core (kb.mjs
// guessPolarity). A negative hit demotes an entry to the "negative" bucket —
// "we tried this, it does not work" notes are the most expensive knowledge to
// rediscover, so they must never be buried under ammo.
//
// The bare "否" from the original list is deliberately dropped: it false-hits on
// common titles like "验证码是否为唯一前置" and would mislabel real ammo.
var negativeMarkers = []string{
	"已证否", "证否", "否证", "证伪", "排除表", "先验排除", "假阳性", "恒假",
	"不可行", "不成立", "不通", "死路", "坑位", "已穷尽", "穷尽", "未命中", "无面",
	"负面情报", "别试", "不用试", "排除结论", "边界修正", "修正实测",
}

var contextMarkers = []string{"判据", "清单", "对照", "总表", "索引", "手册", "地图", "说明", "结论表", "矩阵", "口径"}

// GuessPolarity classifies an entry as positive / negative / context from its
// free text, mirroring the DSH core. verified=true upgrades a clean entry to
// positive (ready-to-use ammo).
func GuessPolarity(text string, verified bool) string {
	t := strings.ToLower(text)
	for _, m := range negativeMarkers {
		if strings.Contains(t, m) {
			return "negative"
		}
	}
	for _, m := range contextMarkers {
		if strings.Contains(t, m) {
			return "context"
		}
	}
	if verified {
		return "positive"
	}
	return "context"
}

// GuessCategory infers a DSH poc.category from free text (port of the DSH
// kb.mjs guessCategory, same priority order). Returns "other" when nothing fits.
func GuessCategory(text string) string {
	t := strings.ToLower(text)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(t, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("反序列化", "deserial", "shiro", "fastjson", "weblogic", "log4j", "jackson"):
		return "deserialization"
	case has("文件上传", "file-upload", "fileupload", "upload", "getshell", "webshell", "写马"):
		return "file-upload"
	case has("sql 注入", "sqli", "sql注入", "注入拖库", "union select"):
		return "sqli"
	case has("弱口令", "爆破", "brute", "默认口令", "默认凭据", "hydra"):
		return "weak-password"
	case has("隧道", "socks", "suo5", "frp", "chisel", "regeorg", "代理", "proxy"):
		return "tunnel"
	case has("未授权", "unauth", "免认证", "免鉴权", "未鉴权", "无鉴权", "零鉴权"):
		return "unauthorized"
	case has("越权", "认证绕过", "鉴权绕过", "jwt", "逻辑漏洞", "验证码绕过", "auth-bypass", "idor"):
		return "auth-bypass"
	case has("rce", "命令执行", "代码执行", "表达式注入", "模板注入", "ssti", "命令注入", "远程执行"):
		return "rce"
	case has("ssrf", "服务端请求伪造"):
		return "ssrf"
	case has("xxe", "外部实体"):
		return "xxe"
	case has("任意文件读", "文件读取", "目录穿越", "路径穿越", "path traversal", "lfi", "任意文件下载"):
		return "path-traversal"
	case has("提权", "横向", "pass-the-hash", "mimikatz", "impacket", "凭据复用"):
		return "privesc"
	case has("信息泄露", "配置泄露", "敏感信息", "源码泄露", "泄露", "leak"):
		return "info-leak"
	}
	return "other"
}

// Meta is an ARTEX-side override for one entry. Both fields are optional.
type Meta struct {
	Polarity string // positive | negative | context
	Category string // DSH category override
}

// MetaStore persists ARTEX-side entry overrides (implemented by the server on
// top of ARTEX's PostgreSQL; the DSH database is never schema-modified).
type MetaStore interface {
	// LookupKB returns overrides for the given codes (missing codes omitted).
	LookupKB(codes []string) (map[string]Meta, error)
	// SaveKB upserts an override. Empty strings keep the existing value.
	SaveKB(code, polarity, category string) error
}

// Client is a handle on a knowledge base directory. Safe for concurrent use
// (one SQLite connection, serialized).
type Client struct {
	db      *sql.DB
	dir     string
	pocsDir string

	hasFTS      bool
	hasPolarity bool
	hasReuseLog bool

	meta MetaStore
}

// Open opens the knowledge base rooted at dir (the DSH redteam home, i.e. the
// directory containing knowledge.db and pocs/). An empty dir returns (nil, nil)
// — the feature stays disabled. A missing database returns an error.
func Open(dir string) (*Client, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	dbPath := filepath.Join(dir, "knowledge.db")
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("knowledge.db 不存在: %s", dbPath)
	}
	// Same DSN shape the traffic store uses: the driver splits at the first '?',
	// so keep the path free of query-looking characters (true for a filesystem path).
	dsn := "file:" + dbPath + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开知识库失败: %w", err)
	}
	// One connection: writes are serialized in-process and SQLite handles the
	// cross-process side via busy_timeout.
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接知识库失败: %w", err)
	}
	c := &Client{db: db, dir: dir, pocsDir: filepath.Join(dir, "pocs")}
	c.probe()
	return c, nil
}

// probe detects optional schema features (added by newer kb.mjs versions) so the
// client works with both the original 28-column table and migrated copies.
func (c *Client) probe() {
	rows, err := c.db.Query(`PRAGMA table_info(poc)`)
	if err == nil {
		cols := map[string]bool{}
		for rows.Next() {
			var (
				cid, notnull, pk int
				name, ctype      string
				dflt             sql.NullString
			)
			if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil {
				cols[name] = true
			}
		}
		_ = rows.Close()
		c.hasPolarity = cols["polarity"]
		c.hasReuseLog = cols["reuse_log"]
	}
	var n int
	if err := c.db.QueryRow(`SELECT count(*) FROM poc_fts`).Scan(&n); err == nil {
		c.hasFTS = true
	}
}

// Close releases the database handle.
func (c *Client) Close() error {
	if c == nil || c.db == nil {
		return nil
	}
	return c.db.Close()
}

// SetMetaStore wires the ARTEX-side override store (optional).
func (c *Client) SetMetaStore(m MetaStore) {
	if c != nil {
		c.meta = m
	}
}

// Dir returns the knowledge base root directory.
func (c *Client) Dir() string {
	if c == nil {
		return ""
	}
	return c.dir
}

// Stats is a snapshot for startup logs.
type Stats struct {
	Total    int
	Verified int
	Reused   int
	Negative int
}

// Stats computes the library-wide counters (one full scan; cheap at this scale).
func (c *Client) Stats() (Stats, error) {
	var st Stats
	if c == nil {
		return st, fmt.Errorf("知识库未启用")
	}
	if err := c.db.QueryRow(`SELECT count(*), COALESCE(SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END),0), COALESCE(SUM(hit_count),0) FROM poc`).
		Scan(&st.Total, &st.Verified, &st.Reused); err != nil {
		return st, err
	}
	rows, err := c.db.Query(`SELECT code, title, COALESCE(description,'') FROM poc`)
	if err == nil {
		for rows.Next() {
			var code, title, desc string
			if err := rows.Scan(&code, &title, &desc); err == nil {
				if GuessPolarity(code+" "+title+" "+desc, false) == "negative" {
					st.Negative++
				}
			}
		}
		_ = rows.Close()
	}
	return st, nil
}

// Entry is one knowledge base row (plus computed fields).
type Entry struct {
	ID           int64  `json:"id"`
	Code         string `json:"code"`
	Title        string `json:"title"`
	Kind         string `json:"kind,omitempty"`
	Category     string `json:"category,omitempty"`
	CVE          string `json:"cve,omitempty"`
	Component    string `json:"component,omitempty"`
	Versions     string `json:"versions,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Language     string `json:"language,omitempty"`
	Source       string `json:"source,omitempty"`
	Description  string `json:"description,omitempty"`
	Usage        string `json:"usage,omitempty"`
	Path         string `json:"path,omitempty"`
	Verified     bool   `json:"verified"`
	VerifiedNote string `json:"verified_note,omitempty"`
	HitCount     int    `json:"hit_count"`
	UsedOn       string `json:"used_on,omitempty"`

	EngagementID   string `json:"engagement_id,omitempty"`
	EngagementName string `json:"engagement_name,omitempty"`
	AssetTarget    string `json:"asset_target,omitempty"`
	FoundByAgent   string `json:"found_by_agent,omitempty"`
	Tags           string `json:"tags,omitempty"`
	CreatedBy      string `json:"created_by,omitempty"`
	CreatedAt      string `json:"created_at,omitempty"`
	UpdatedAt      string `json:"updated_at,omitempty"`

	HasContent bool `json:"has_content"`
	// Polarity is the effective polarity (override > stored > heuristic).
	Polarity string `json:"polarity"`
	// Score is the search relevance (not persisted).
	Score int `json:"-"`
	// Content is filled by Get only.
	Content string `json:"-"`

	storedPolarity string
}

// GetOptions controls one Get call.
type GetOptions struct {
	// CountReuse records one reuse (hit_count+1, used_on, updated_at). The
	// "take = record reuse" hook; default off in callers that only inspect.
	CountReuse bool
	// UsedOn describes where it was used, e.g. "ARTEX task#12/i34". Empty keeps
	// the previous value.
	UsedOn string
}

// Get fetches one entry by id (all-digits) or code, including its full content
// (inline column, falling back to the file under pocs/). With CountReuse it
// records one reuse; a failed counter write is logged, never returned (the
// content itself is still delivered).
func (c *Client) Get(key string, opts GetOptions) (*Entry, error) {
	if c == nil {
		return nil, fmt.Errorf("知识库未启用")
	}
	raw := strings.TrimSpace(key)
	if raw == "" {
		return nil, fmt.Errorf("key 不能为空")
	}
	sel := `SELECT ` + c.entryColumns() + `, COALESCE(content,'') FROM poc WHERE `
	var row *sql.Row
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil && strconv.FormatInt(n, 10) == raw {
		row = c.db.QueryRow(sel+`id = ?`, n)
	} else {
		row = c.db.QueryRow(sel+`code = ?`, raw)
	}
	e, content, err := c.scanEntryWithContent(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("知识库中没有条目: %s", raw)
		}
		return nil, err
	}
	if e.Path != "" {
		e.Path = c.resolvePath(e.Path)
	}
	if content == "" && e.Path != "" {
		if b, err := c.readPocFile(e.Path); err == nil {
			content = b
		} else {
			log.Printf("[kb] 读取正文失败 %s: %v", e.Path, err)
		}
	}
	e.Content = content
	e.HasContent = content != ""
	// Effective polarity: ARTEX sidecar override > stored column > heuristic.
	p := ""
	if c.meta != nil {
		if m, err := c.meta.LookupKB([]string{e.Code}); err == nil {
			if mm, ok := m[e.Code]; ok {
				p = mm.Polarity
			}
		}
	}
	if p == "" {
		p = e.storedPolarity
	}
	if p == "" {
		p = GuessPolarity(e.Code+" "+e.Title+" "+e.Description, e.Verified)
	}
	e.Polarity = p
	if opts.CountReuse {
		if err := c.markUsed(e.ID, opts.UsedOn); err != nil {
			log.Printf("[kb] 记复用失败 %s: %v", e.Code, err)
		} else {
			e.HitCount++
		}
	}
	return e, nil
}

// markUsed implements the "take = record reuse" write: hit_count+1, used_on,
// updated_at, and the reuse_log tail when the (optional) column exists.
func (c *Client) markUsed(id int64, usedOn string) error {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	usedOn = strings.TrimSpace(usedOn)
	if c.hasReuseLog {
		var cur string
		_ = c.db.QueryRow(`SELECT COALESCE(reuse_log,'') FROM poc WHERE id=?`, id).Scan(&cur)
		var arr []string
		if cur != "" {
			_ = json.Unmarshal([]byte(cur), &arr)
		}
		if usedOn != "" {
			arr = append([]string{usedOn + " @ " + now}, arr...)
			if len(arr) > 50 {
				arr = arr[:50]
			}
			if b, err := json.Marshal(arr); err == nil {
				_, err = c.db.Exec(`UPDATE poc SET hit_count=COALESCE(hit_count,0)+1, used_on=COALESCE(?, used_on), reuse_log=?, updated_at=? WHERE id=?`,
					nullIfEmpty(usedOn), string(b), now, id)
				return err
			}
		}
	}
	_, err := c.db.Exec(`UPDATE poc SET hit_count=COALESCE(hit_count,0)+1, used_on=COALESCE(?, used_on), updated_at=? WHERE id=?`,
		nullIfEmpty(usedOn), now, id)
	return err
}

// entryColumns returns the metadata column list (+ optional polarity column).
func (c *Client) entryColumns() string {
	cols := `id, code, title, COALESCE(kind,''), COALESCE(category,''), COALESCE(cve,''),
		COALESCE(component,''), COALESCE(versions,''), COALESCE(severity,''), COALESCE(language,''),
		COALESCE(source,''), COALESCE(description,''), COALESCE(usage,''), COALESCE(path,''),
		COALESCE(verified,0), COALESCE(verified_note,''), COALESCE(hit_count,0), COALESCE(used_on,''),
		COALESCE(engagement_id,''), COALESCE(engagement_name,''), COALESCE(asset_target,''),
		COALESCE(found_by_agent,''), COALESCE(tags,''), COALESCE(created_by,''),
		COALESCE(created_at,''), COALESCE(updated_at,'')`
	if c.hasPolarity {
		cols += `, COALESCE(polarity,'')`
	}
	return cols
}

// scanTargets returns the Scan destinations for entryColumns. scan must stay in
// lockstep with the column order above.
func (c *Client) scanTargets(e *Entry) []any {
	out := []any{
		&e.ID, &e.Code, &e.Title, &e.Kind, &e.Category, &e.CVE,
		&e.Component, &e.Versions, &e.Severity, &e.Language,
		&e.Source, &e.Description, &e.Usage, &e.Path,
		&e.Verified, &e.VerifiedNote, &e.HitCount, &e.UsedOn,
		&e.EngagementID, &e.EngagementName, &e.AssetTarget,
		&e.FoundByAgent, &e.Tags, &e.CreatedBy,
		&e.CreatedAt, &e.UpdatedAt,
	}
	if c.hasPolarity {
		out = append(out, &e.storedPolarity)
	}
	return out
}

// scanEntryWithContent scans the metadata columns plus the content column, which
// callers append after entryColumns().
func (c *Client) scanEntryWithContent(row *sql.Row) (*Entry, string, error) {
	e := &Entry{}
	var content string
	targets := append(c.scanTargets(e), &content)
	if err := row.Scan(targets...); err != nil {
		return nil, "", err
	}
	e.HasContent = content != ""
	return e, content, nil
}

// resolvePath maps a stored payload path onto this machine's KB directory.
// New entries store pocs/<code>/<file>; legacy rows may hold an absolute path
// from another machine (e.g. C:\Users\me\.dsh\redteam\pocs\...). If the stored
// location is gone, rebase the tail after the last "pocs" element onto the
// current pocs dir, so a copied knowledge base keeps working.
func (c *Client) resolvePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	cand := p
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(c.dir, cand)
	}
	cand = filepath.Clean(cand)
	if within(c.pocsDir, cand) {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	segs := strings.Split(filepath.ToSlash(p), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "pocs" || i == len(segs)-1 {
			continue
		}
		rebased := filepath.Join(append([]string{c.pocsDir}, segs[i+1:]...)...)
		if within(c.pocsDir, rebased) {
			if _, err := os.Stat(rebased); err == nil {
				return rebased
			}
		}
		break
	}
	return cand
}

// readPocFile reads a payload file, refusing anything outside pocsDir.
func (c *Client) readPocFile(p string) (string, error) {
	target := c.resolvePath(p)
	if target == "" {
		return "", fmt.Errorf("path 为空")
	}
	target = filepath.Clean(target)
	rel, err := filepath.Rel(c.pocsDir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("path 越界: %s", p)
	}
	b, err := os.ReadFile(target)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// --- helpers ---

func nullIfEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

// escapeLike escapes LIKE wildcards for `LIKE ? ESCAPE '\'`.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// truncateRunes cuts s to at most n runes (CJK-safe), appending … when cut.
func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// slugCode derives a stable filesystem/id-safe code from a title(+cve), keeping
// CJK letters, ASCII letters/digits, dot, dash and underscore (port of the DSH
// kb.mjs slugCode, with dash runs collapsed).
func slugCode(title, cve string) string {
	r := []rune(strings.TrimSpace(title))
	if len(r) > 60 {
		r = r[:60]
	}
	raw := strings.TrimSpace(string(r))
	if raw == "" {
		raw = strings.TrimSpace(cve)
	} else if cve = strings.TrimSpace(cve); cve != "" {
		raw += "-" + cve
	}
	if raw == "" {
		raw = "poc"
	}
	var b strings.Builder
	lastDash := false
	for _, ch := range raw {
		ok := unicode.IsLetter(ch) || unicode.IsDigit(ch) || ch == '.' || ch == '-' || ch == '_'
		if ok {
			b.WriteRune(ch)
			lastDash = ch == '-'
			continue
		}
		if !lastDash {
			b.WriteRune('-')
			lastDash = true
		}
	}
	s := strings.Trim(b.String(), ".-")
	s = strings.ToLower(s)
	if sr := []rune(s); len(sr) > 80 {
		s = strings.Trim(string(sr[:80]), ".-")
	}
	if s == "" {
		s = "poc"
	}
	return s
}

// within reports whether target stays inside root.
func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
