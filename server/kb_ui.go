package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/kb"
)

// ── 知识库只读浏览页（/system/kb）────────────────────────────────────────────
// 这组接口纯读：浏览绝不记复用（CountReuse 保持 false）——「取用即记复用」是
// agent kb_get 的契约，人工翻看不能污染 hit_count 的语义。

// kbStatus serves GET /api/kb/status — page header + enable/disable state.
func (s *Server) kbStatus(w http.ResponseWriter, r *http.Request) {
	if s.kb == nil {
		writeJSON(w, 200, map[string]any{
			"enabled": false,
			"hint":    "知识库未配置：在 config.json 里设置 knowledge_dir（或环境变量 ARTEX_KB_DIR）指向包含 knowledge.db 的目录，重启 ARTEX 后生效。",
		})
		return
	}
	st, err := s.kb.Stats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"enabled":    true,
		"dir":        s.kb.Dir(),
		"total":      st.Total,
		"verified":   st.Verified,
		"reused":     st.Reused,
		"negative":   st.Negative,
		"categories": kb.Categories,
		"kinds":      []string{"poc", "exp", "script", "template", "payload"},
		"polarities": []string{"positive", "context", "negative"},
	})
}

// kbSearch serves GET /api/kb/search — tiered browse/search for the UI. An empty
// q browses by filters; content=0 disables body matching (faster).
func (s *Server) kbSearch(w http.ResponseWriter, r *http.Request) {
	if s.kb == nil {
		writeErr(w, 503, "知识库未启用（config.json 未配置 knowledge_dir）")
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 100)
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	opts := kb.SearchOptions{
		Query:         strings.TrimSpace(q.Get("q")),
		Categories:    kbCSV(q.Get("category")),
		Kind:          strings.TrimSpace(q.Get("kind")),
		Tag:           strings.TrimSpace(q.Get("tag")),
		Component:     strings.TrimSpace(q.Get("component")),
		CVE:           strings.TrimSpace(q.Get("cve")),
		Language:      strings.TrimSpace(q.Get("language")),
		Source:        strings.TrimSpace(q.Get("source")),
		Polarity:      kbCSV(q.Get("polarity")),
		SearchContent: q.Get("content") != "0",
		Limit:         limit,
	}
	if v := q.Get("verified"); v == "1" || v == "true" {
		b := true
		opts.Verified = &b
	}
	res, err := s.kb.Search(opts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"q":        opts.Query,
		"ammo":     kbEntriesJSON(res.Ammo),
		"playbook": kbEntriesJSON(res.Playbook),
		"negative": kbEntriesJSON(res.Negative),
		"stats": map[string]int{
			"total": res.Stats.Total, "verified": res.Stats.Verified,
			"reused": res.Stats.Reused, "negative": res.Stats.Negative,
		},
		"hint": res.Hint,
	})
}

// kbEntry serves GET /api/kb/entry?code=… (or ?id=…) — full entry incl. content.
// Deliberately does NOT record a reuse.
func (s *Server) kbEntry(w http.ResponseWriter, r *http.Request) {
	if s.kb == nil {
		writeErr(w, 503, "知识库未启用（config.json 未配置 knowledge_dir）")
		return
	}
	key := strings.TrimSpace(r.URL.Query().Get("code"))
	if key == "" {
		key = strings.TrimSpace(r.URL.Query().Get("id"))
	}
	if key == "" {
		writeErr(w, 400, "code 或 id 至少给一个")
		return
	}
	e, err := s.kb.Get(key, kb.GetOptions{}) // CountReuse=false：页面浏览不算取用
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	out := kbEntryJSON(e)
	out["content"] = e.Content
	writeJSON(w, 200, out)
}

// kbEntriesJSON renders search rows (no content — that comes from kbEntry).
func kbEntriesJSON(es []*kb.Entry) []map[string]any {
	out := make([]map[string]any, 0, len(es))
	for _, e := range es {
		out = append(out, kbEntryJSON(e))
	}
	return out
}

func kbEntryJSON(e *kb.Entry) map[string]any {
	if e == nil {
		return map[string]any{}
	}
	m := map[string]any{
		"id": e.ID, "code": e.Code, "title": e.Title,
		"kind": e.Kind, "category": e.Category, "polarity": e.Polarity,
		"cve": e.CVE, "component": e.Component, "versions": e.Versions,
		"severity": e.Severity, "language": e.Language, "source": e.Source,
		"description": e.Description, "usage": e.Usage, "path": e.Path,
		"verified": e.Verified, "verified_note": e.VerifiedNote,
		"hit_count": e.HitCount, "used_on": e.UsedOn,
		"engagement_id": e.EngagementID, "engagement_name": e.EngagementName,
		"asset_target": e.AssetTarget, "found_by_agent": e.FoundByAgent,
		"tags": e.Tags, "created_by": e.CreatedBy,
		"created_at": e.CreatedAt, "updated_at": e.UpdatedAt,
		"has_content": e.HasContent,
	}
	return m
}

// kbCSV splits a comma-separated filter value (escaping不是问题——这些是枚举值).
func kbCSV(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// kbCreateEntry serves POST /api/kb/entry — manual entry from the UI form.
// 人工录入走 kb.AddInput.Manual：只强制 title + category，已验证时才要证据。
func (s *Server) kbCreateEntry(w http.ResponseWriter, r *http.Request) {
	if s.kb == nil {
		writeErr(w, 503, "知识库未启用（config.json 未配置 knowledge_dir）")
		return
	}
	var req struct {
		Title          string `json:"title"`
		Code           string `json:"code"`
		Kind           string `json:"kind"`
		Category       string `json:"category"`
		CVE            string `json:"cve"`
		Component      string `json:"component"`
		Versions       string `json:"versions"`
		Severity       string `json:"severity"`
		Language       string `json:"language"`
		Source         string `json:"source"`
		SourceURL      string `json:"source_url"`
		Description    string `json:"description"`
		Usage          string `json:"usage"`
		Content        string `json:"content"`
		Filename       string `json:"filename"`
		Verified       bool   `json:"verified"`
		VerifiedNote   string `json:"verified_note"`
		EngagementID   string `json:"engagement_id"`
		EngagementName string `json:"engagement_name"`
		AssetTarget    string `json:"asset_target"`
		FoundByAgent   string `json:"found_by_agent"`
		Tags           string `json:"tags"`
		Polarity       string `json:"polarity"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	res, err := s.kb.Add(kb.AddInput{
		Title: req.Title, Code: req.Code, Kind: req.Kind, Category: req.Category,
		CVE: req.CVE, Component: req.Component, Versions: req.Versions, Severity: req.Severity,
		Language: req.Language, Source: req.Source, SourceURL: req.SourceURL,
		Description: req.Description, Usage: req.Usage, Content: req.Content, Filename: req.Filename,
		Verified: req.Verified, VerifiedNote: req.VerifiedNote,
		EngagementID: req.EngagementID, EngagementName: req.EngagementName, AssetTarget: req.AssetTarget,
		FoundByAgent: req.FoundByAgent, Tags: req.Tags, Polarity: req.Polarity,
		CreatedBy: "manual", Manual: true,
	})
	if err != nil {
		if me, ok := err.(*kb.MissingError); ok {
			writeJSON(w, 400, map[string]any{"error": me.Error(), "missing": me.Missing})
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": res.ID, "code": res.Code, "created": res.Created, "path": res.Path,
	})
}

// kbTaskCandidates serves GET /api/tasks/{id}/kb-candidates — 任务收尾时的
// 「建议入库清单」：列出该任务下非误报/非忽略的发现，带建议归类与报告摘要，
// 由用户确认后逐条走 POST /api/kb/entry（manual）落库。不自动写入。
func (s *Server) kbTaskCandidates(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeErr(w, 400, "任务 id 无效")
		return
	}
	rows, _, err := pg.ListFindingsPage(db.FindingFilter{
		TaskID: taskID, Sort: "time", Scope: s.findingScopeForRequest(r),
	}, 0, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type cand struct {
		ID            int64  `json:"id"`
		Title         string `json:"title"`
		VulnClass     string `json:"vuln_class"`
		Severity      string `json:"severity"`
		Status        string `json:"status"`
		Summary       string `json:"summary"`
		SuggestedCat  string `json:"suggested_category"`
		HasReport     bool   `json:"has_report"`
		ReportExcerpt string `json:"report_excerpt,omitempty"`
	}
	out := make([]cand, 0, len(rows))
	for _, f := range rows {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored {
			continue
		}
		title := strings.TrimSpace(f.Name)
		if title == "" {
			title = strings.TrimSpace(f.Summary)
		}
		if title == "" {
			title = f.VulnClass
		}
		if title == "" {
			title = "未命名发现"
		}
		c := cand{
			ID: f.ID, Title: title,
			VulnClass: f.VulnClass, Severity: f.Severity, Status: f.Status,
			Summary: f.Summary, SuggestedCat: kbCategoryForVulnClass(f.VulnClass),
		}
		if full, err := pg.GetFinding(f.ID); err == nil && full != nil && strings.TrimSpace(full.Report) != "" {
			c.HasReport = true
			c.ReportExcerpt = truncateRunes(strings.TrimSpace(full.Report), 400)
		}
		out = append(out, c)
		if len(out) >= 100 {
			break
		}
	}
	writeJSON(w, 200, map[string]any{"items": out, "total": len(out)})
}

// kbCategoryForVulnClass 把发现类型粗映射到知识库归类；映射不到时给 info-leak
// （发现类知识通常以"某处泄露/暴露"形态沉淀），用户可在界面改。
func kbCategoryForVulnClass(v string) string {
	x := strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.Contains(x, "sql"):
		return "sqli"
	case strings.Contains(x, "rce"), strings.Contains(x, "command"), strings.Contains(x, "code-exec"):
		return "rce"
	case strings.Contains(x, "ssrf"):
		return "ssrf"
	case strings.Contains(x, "xxe"):
		return "xxe"
	case strings.Contains(x, "upload"):
		return "file-upload"
	case strings.Contains(x, "deserial"):
		return "deserialization"
	case strings.Contains(x, "traversal"), strings.Contains(x, "lfi"), strings.Contains(x, "path"):
		return "path-traversal"
	case strings.Contains(x, "idor"), strings.Contains(x, "unauth"), strings.Contains(x, "broken-object"):
		return "unauthorized"
	case strings.Contains(x, "auth"), strings.Contains(x, "login"), strings.Contains(x, "bypass"), strings.Contains(x, "privilege"):
		return "auth-bypass"
	case strings.Contains(x, "weak"), strings.Contains(x, "password"), strings.Contains(x, "credential"):
		return "weak-password"
	case strings.Contains(x, "leak"), strings.Contains(x, "expos"), strings.Contains(x, "disclosure"), strings.Contains(x, "info"):
		return "info-leak"
	case strings.Contains(x, "tunnel"), strings.Contains(x, "proxy"):
		return "tunnel"
	}
	return "info-leak"
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
