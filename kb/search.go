package kb

import (
	"sort"
	"strings"
)

// SearchOptions narrows one search. Query terms are extracted with
// extractTerms (ASCII words / CVE / IP / domain / CJK runs + bigrams).
type SearchOptions struct {
	Query       string
	Categories  []string
	Kind        string
	Verified    *bool
	Tag         string
	Component   string
	CVE         string
	Engagement  string
	AssetTarget string
	Language    string
	Source      string
	// Polarity filters on the effective polarity (positive|negative|context).
	Polarity []string

	// Limit caps the total number of returned entries (default 20, max 200).
	Limit int
	// Tag filters on a comma-separated tags substring.
	// SearchContent additionally matches the entry content (scripts); off by
	// default so pre-flight lookups stay cheap.
	SearchContent bool
}

// Result is one tiered search outcome.
type Result struct {
	Ammo     []*Entry `json:"ammo"`
	Playbook []*Entry `json:"playbook"`
	Negative []*Entry `json:"negative"`
	Stats    Stats    `json:"stats"`
	Hint     string   `json:"hint"`
}

// Total returns the number of matched entries across all buckets.
func (r *Result) Total() int {
	if r == nil {
		return 0
	}
	return len(r.Ammo) + len(r.Playbook) + len(r.Negative)
}

type term struct {
	text   string
	strong bool
}

// asciiStopwords / cjkStopwords drop noise tokens produced by intent summaries.
var asciiStopwords = map[string]bool{
	"http": true, "https": true, "www": true, "the": true, "and": true,
	"for": true, "with": true, "from": true, "this": true, "that": true,
	"test": true, "target": true, "check": true, "scan": true, "com": true,
	"net": true, "org": true,
}

var cjkStopwords = map[string]bool{
	"的": true, "了": true, "和": true, "与": true, "或": true, "及": true,
	"对": true, "在": true, "是": true, "有": true, "无": true,
	"测试": true, "检测": true, "检查": true, "尝试": true, "确认": true,
	"目标": true, "任务": true, "进行": true, "通过": true, "使用": true,
	"利用": true, "这个": true, "那个": true, "一个": true, "我们": true,
	"可能": true, "是否": true, "存在": true, "扫描": true, "探测": true,
	"哪些": true, "如何": true, "怎么": true, "什么": true, "需要": true,
	"可以": true, "不能": true, "没有": true,
}

var cjkStopChars = map[rune]bool{'的': true, '了': true, '是': true, '和': true, '与': true, '或': true, '在': true, '有': true, '对': true, '及': true}

// extractTerms splits a free-form query (often a Chinese intent summary) into
// search terms. Strong terms (ASCII words, CVE/IP/domain, whole CJK runs) drive
// the strict pass; CJK bigrams provide recall in the loose fallback.
func extractTerms(q string) []term {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []term
	add := func(s string, strong bool) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, term{text: s, strong: strong})
	}

	var cjkRuns []string
	var ascii, curCJK strings.Builder
	flushASCII := func() {
		w := strings.Trim(ascii.String(), ".-_")
		ascii.Reset()
		if len(w) < 2 || asciiStopwords[w] {
			return
		}
		// CVE id and dotted/quoted identifiers are strong; so are plain words >=3.
		add(w, len(w) >= 3)
	}
	flushCJK := func() {
		if curCJK.Len() > 0 {
			cjkRuns = append(cjkRuns, curCJK.String())
			curCJK.Reset()
		}
	}
	for _, r := range q {
		switch {
		case r < 128 && (isAlnum(r) || r == '-' || r == '.' || r == '_'):
			flushCJK()
			ascii.WriteRune(r)
		case isCJK(r):
			flushASCII()
			curCJK.WriteRune(r)
		default: // everything else (: / spaces, punctuation) separates tokens
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()

	for _, run := range cjkRuns {
		if len([]rune(run)) < 2 {
			continue
		}
		if !cjkStopwords[run] && len([]rune(run)) <= 8 {
			add(run, true)
		}
		// overlapping bigrams (skip stopword chars / stopword bigrams)
		rs := []rune(run)
		for i := 0; i+2 <= len(rs); i++ {
			bg := string(rs[i : i+2])
			if cjkStopwords[bg] || cjkStopChars[rs[i]] || cjkStopChars[rs[i+1]] {
				continue
			}
			add(bg, false)
		}
	}
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

func isAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
}

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) || (r >= 0xF900 && r <= 0xFAFF)
}

// Search runs the two-pass retrieval and returns tiered results.
//
// Pass 1 (strict): all strong terms must match somewhere in the metadata
// (content too when SearchContent). High precision for "1panel 验证码绕过"-style
// queries.
// Pass 2 (loose, only when pass 1 is empty): any term may match; rows are scored
// by matched-term count and field weights, and rows matching a single weak term
// are dropped when the query has >=3 terms.
func (c *Client) Search(opts SearchOptions) (*Result, error) {
	res := &Result{}
	if c == nil {
		return res, nil // disabled: empty result, callers render a no-hit note
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	terms := extractTerms(opts.Query)

	var rows []*Entry
	var err error
	if len(terms) > 0 {
		rows, err = c.query(opts, terms, true)
		if err == nil && len(rows) == 0 {
			rows, err = c.query(opts, terms, false)
		}
	} else {
		rows, err = c.query(opts, nil, false)
	}
	if err != nil {
		return nil, err
	}

	if len(terms) > 0 {
		rows = c.scoreAndFilter(rows, terms, opts.SearchContent)
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}

	// ARTEX-side polarity overrides (sidecar), best-effort.
	overrides := map[string]Meta{}
	if c.meta != nil && len(rows) > 0 {
		codes := make([]string, 0, len(rows))
		for _, e := range rows {
			codes = append(codes, e.Code)
		}
		if m, err := c.meta.LookupKB(codes); err == nil {
			overrides = m
		}
	}
	for _, e := range rows {
		e.Path = c.resolvePath(e.Path)
		p := overrides[e.Code].Polarity
		if p == "" {
			p = e.storedPolarity
		}
		if p == "" {
			p = GuessPolarity(e.Code+" "+e.Title+" "+e.Description, e.Verified)
		}
		e.Polarity = p
		if len(opts.Polarity) > 0 && !containsStr(opts.Polarity, p) {
			continue
		}
		switch {
		case p == "negative":
			res.Negative = append(res.Negative, e)
		case e.Verified || p == "positive":
			res.Ammo = append(res.Ammo, e)
		default:
			res.Playbook = append(res.Playbook, e)
		}
	}

	if st, err := c.Stats(); err == nil {
		res.Stats = st
	}
	switch {
	case len(res.Ammo) > 0 || len(res.Playbook) > 0:
		res.Hint = `弹药/打法命中：取全文用 kb_get("<code>")（会自动记一次复用）；命中即用，不要重新手搓。`
	case len(res.Negative) > 0:
		res.Hint = "只命中负面情报：这条路已被证明走不通，换面。"
	default:
		res.Hint = "库里没有命中：先查本机 nuclei 模板，再上网或手搓，验证有效后用 kb_add 回填。"
	}
	return res, nil
}

// query runs one SQL pass. strict ANDs the strong terms; loose ORs all terms.
func (c *Client) query(opts SearchOptions, terms []term, strict bool) ([]*Entry, error) {
	where := []string{}
	args := []any{}

	// filters
	if len(opts.Categories) > 0 {
		ph := make([]string, 0, len(opts.Categories))
		for _, cat := range opts.Categories {
			ph = append(ph, "?")
			args = append(args, cat)
		}
		where = append(where, "COALESCE(NULLIF(category,''),'other') IN ("+strings.Join(ph, ",")+")")
	}
	if opts.Kind != "" {
		where = append(where, "kind = ?")
		args = append(args, opts.Kind)
	}
	if opts.Verified != nil {
		if *opts.Verified {
			where = append(where, "verified = 1")
		} else {
			where = append(where, "COALESCE(verified,0) = 0")
		}
	}
	if opts.Tag != "" {
		where = append(where, `tags LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(opts.Tag)+"%")
	}
	if opts.Component != "" {
		where = append(where, `component LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(opts.Component)+"%")
	}
	if opts.CVE != "" {
		where = append(where, `cve LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(opts.CVE)+"%")
	}
	if opts.Engagement != "" {
		where = append(where, `(engagement_id = ? OR engagement_name LIKE ? ESCAPE '\')`)
		args = append(args, opts.Engagement, "%"+escapeLike(opts.Engagement)+"%")
	}
	if opts.AssetTarget != "" {
		where = append(where, `asset_target LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(opts.AssetTarget)+"%")
	}
	if opts.Language != "" {
		where = append(where, "language = ?")
		args = append(args, opts.Language)
	}
	if opts.Source != "" {
		where = append(where, "source = ?")
		args = append(args, opts.Source)
	}

	// terms
	if len(terms) > 0 {
		fields := []string{"title", "code", "cve", "component", "versions", "tags", "description", "usage", "asset_target"}
		if opts.SearchContent {
			fields = append(fields, "content")
		}
		cond := func(t term) (string, []any) {
			ors := make([]string, 0, len(fields))
			var a []any
			pat := "%" + escapeLike(t.text) + "%"
			for _, f := range fields {
				ors = append(ors, f+` LIKE ? ESCAPE '\'`)
				a = append(a, pat)
			}
			return "(" + strings.Join(ors, " OR ") + ")", a
		}
		if strict {
			var strong []term
			for _, t := range terms {
				if t.strong {
					strong = append(strong, t)
				}
				if len(strong) >= 6 {
					break
				}
			}
			if len(strong) == 0 {
				return nil, nil
			}
			parts := make([]string, 0, len(strong))
			for _, t := range strong {
				s, a := cond(t)
				parts = append(parts, s)
				args = append(args, a...)
			}
			where = append(where, strings.Join(parts, " AND "))
		} else {
			parts := make([]string, 0, len(terms))
			for _, t := range terms {
				s, a := cond(t)
				parts = append(parts, s)
				args = append(args, a...)
			}
			where = append(where, "("+strings.Join(parts, " OR ")+")")
		}
	}

	clause := ""
	if len(where) > 0 {
		clause = " WHERE " + strings.Join(where, " AND ")
	}
	sqlLimit := 500
	if strict {
		sqlLimit = 200
	}
	sqlText := "SELECT " + c.entryColumns() + ", COALESCE(content,'') FROM poc" + clause +
		" ORDER BY COALESCE(verified,0) DESC, COALESCE(hit_count,0) DESC, COALESCE(updated_at,'') DESC, id DESC LIMIT ?"
	args = append(args, sqlLimit)

	rows, err := c.db.Query(sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Entry
	for rows.Next() {
		e := &Entry{}
		var content string
		if err := rows.Scan(append(c.scanTargets(e), &content)...); err != nil {
			return nil, err
		}
		e.HasContent = content != ""
		e.Content = content // used for scoring when SearchContent; stripped later
		out = append(out, e)
	}
	return out, rows.Err()
}

// scoreAndFilter computes relevance, drops noise, and sorts. Content is kept on
// the entries for scoring but cleared afterwards (callers get metadata only).
func (c *Client) scoreAndFilter(rows []*Entry, terms []term, searchContent bool) []*Entry {
	minMatch := 1
	if len(terms) >= 3 {
		minMatch = 2
	}
	type scored struct {
		e       *Entry
		score   int
		matched int
	}
	var ss []scored
	for _, e := range rows {
		score, matched := scoreEntry(e, terms, searchContent)
		if matched < minMatch {
			continue
		}
		e.Score = score
		ss = append(ss, scored{e: e, score: score, matched: matched})
	}
	sort.SliceStable(ss, func(i, j int) bool {
		a, b := ss[i], ss[j]
		if a.score != b.score {
			return a.score > b.score
		}
		if a.e.Verified != b.e.Verified {
			return a.e.Verified
		}
		if a.e.HitCount != b.e.HitCount {
			return a.e.HitCount > b.e.HitCount
		}
		return a.e.UpdatedAt > b.e.UpdatedAt
	})
	out := make([]*Entry, 0, len(ss))
	for _, s := range ss {
		s.e.Content = "" // metadata-only payload downstream
		out = append(out, s.e)
	}
	return out
}

type haystack struct {
	title, code, cve, component, versions, tags, desc, usage, asset, content string
}

func newHaystack(e *Entry) haystack {
	l := strings.ToLower
	return haystack{
		title: l(e.Title), code: l(e.Code), cve: l(e.CVE), component: l(e.Component),
		versions: l(e.Versions), tags: l(e.Tags), desc: l(e.Description),
		usage: l(e.Usage), asset: l(e.AssetTarget), content: l(e.Content),
	}
}

// scoreEntry returns the relevance score and the number of distinct terms that
// matched (strong terms weigh double).
func scoreEntry(e *Entry, terms []term, searchContent bool) (int, int) {
	h := newHaystack(e)
	score, matched := 0, 0
	for _, t := range terms {
		w := 1
		if t.strong {
			w = 2
		}
		hit := false
		if strings.Contains(h.title, t.text) || strings.Contains(h.code, t.text) {
			score += 3 * w
			hit = true
		}
		if strings.Contains(h.component, t.text) || strings.Contains(h.tags, t.text) ||
			strings.Contains(h.cve, t.text) || strings.Contains(h.asset, t.text) {
			score += 2 * w
			hit = true
		}
		if strings.Contains(h.versions, t.text) || strings.Contains(h.desc, t.text) || strings.Contains(h.usage, t.text) {
			score += 1 * w
			hit = true
		}
		if searchContent && h.content != "" && strings.Contains(h.content, t.text) {
			score += 1 * w
			hit = true
		}
		if hit {
			matched++
		}
	}
	return score, matched
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// Brief renders one entry as the compact decision payload the agents see (the
// port of the DSH kb.mjs brief(): no content, fields trimmed).
func Brief(e *Entry) map[string]any {
	b := map[string]any{
		"id":        e.ID,
		"code":      e.Code,
		"title":     truncateRunes(e.Title, 160),
		"category":  e.Category,
		"polarity":  e.Polarity,
		"verified":  e.Verified,
		"hit_count": e.HitCount,
	}
	if e.CVE != "" {
		b["cve"] = e.CVE
	}
	if e.Component != "" {
		b["component"] = e.Component
	}
	if e.Severity != "" {
		b["severity"] = e.Severity
	}
	if e.Kind != "" {
		b["kind"] = e.Kind
	}
	if e.VerifiedNote != "" {
		b["verified_note"] = truncateRunes(e.VerifiedNote, 200)
	}
	if e.Usage != "" {
		b["usage"] = truncateRunes(e.Usage, 240)
	} else if e.Description != "" {
		b["description"] = truncateRunes(e.Description, 200)
	}
	if e.EngagementName != "" || e.EngagementID != "" {
		b["engagement"] = firstNonEmpty(e.EngagementName, e.EngagementID)
	}
	if e.AssetTarget != "" {
		b["asset_target"] = truncateRunes(e.AssetTarget, 120)
	}
	b["has_content"] = e.HasContent
	return b
}

// ResultJSON renders a Result as the tiered payload for the agent tools.
func ResultJSON(r *Result) map[string]any {
	return map[string]any{
		"buckets": map[string]any{
			"ammo":     briefs(r.Ammo),
			"playbook": briefs(r.Playbook),
			"negative": briefs(r.Negative),
		},
		"counts": map[string]int{"ammo": len(r.Ammo), "playbook": len(r.Playbook), "negative": len(r.Negative)},
		"stats": map[string]int{
			"total": r.Stats.Total, "verified": r.Stats.Verified,
			"reused": r.Stats.Reused, "negative": r.Stats.Negative,
		},
		"hint": r.Hint,
	}
}

func briefs(es []*Entry) []map[string]any {
	out := make([]map[string]any, 0, len(es))
	for _, e := range es {
		out = append(out, Brief(e))
	}
	return out
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
