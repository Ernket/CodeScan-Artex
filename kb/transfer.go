package kb

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// 知识库外部交换（导出/导入）。
//
// 为什么单独做一套 JSON 而不是直接拷 knowledge.db：
//   1. 直接拷库会把 id / path / engagement_id / asset_target / hit_count /
//      used_on 全带出去 —— 这些是本机自增主键、本机绝对路径和使用统计，
//      对收方毫无意义，engagement_* 还可能是客户信息。
//   2. SQLite 文件跨版本/跨平台搬运要连 -wal/-shm 一起，容易搬出损坏的库。
//   3. JSON 可以被人读、被人改、进版本库、走 git diff。
//
// 合并的锚点是 poc.code（稳定 slug），不是 id —— Add() 本身按 code 做 upsert
// 且保留复用计数，所以导入直接复用 Add 就行，不用另写 SQL。

const (
	// ExportSchema 是导出文件的标识，导入时用来拒绝不认识的格式。
	ExportSchema = "artex-kb-export"
	// ExportVersion 是格式版本。加字段不用升版本（收方忽略未知字段），
	// 改语义或删字段才升，并在 Import 里做兼容。
	ExportVersion = 1
)

// ExportEntry 是一条可移植的知识条目。
// 故意不含：ID、Path、EngagementID、EngagementName、AssetTarget、
// FoundByAgent、HitCount、UsedOn、Polarity —— 前几个是本机/客户信息，
// 后两个是使用统计，都不该跟着条目走。
type ExportEntry struct {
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
	SourceURL    string `json:"source_url,omitempty"`
	Description  string `json:"description,omitempty"`
	Usage        string `json:"usage,omitempty"`
	Content      string `json:"content,omitempty"`
	Filename     string `json:"filename,omitempty"`
	Tags         string `json:"tags,omitempty"`
	Verified     bool   `json:"verified,omitempty"`
	VerifiedNote string `json:"verified_note,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

// ExportBundle 是导出文件的外层结构。
type ExportBundle struct {
	Schema     string        `json:"schema"`
	Version    int           `json:"version"`
	ExportedAt string        `json:"exported_at"`
	Source     string        `json:"source,omitempty"`
	Count      int           `json:"count"`
	Entries    []ExportEntry `json:"entries"`
}

// ExportOptions 控制导出范围。
type ExportOptions struct {
	// IncludeContent=false 时只导元数据，文件正文留空。
	// 用来导出一份"目录清单"给不方便传大文件的人。
	IncludeContent bool
	// Tags 非空时只导 tags 命中的条目（逗号分隔，任一命中即可）。
	Tags string
	// VerifiedOnly 只导已验证的条目。
	VerifiedOnly bool
}

// Export 读出全部条目，组装成可移植的 bundle。
func (c *Client) Export(opts ExportOptions) (*ExportBundle, error) {
	if c == nil || c.db == nil {
		return nil, fmt.Errorf("知识库未启用")
	}

	q := `SELECT code, title,
	             COALESCE(kind,''), COALESCE(category,''), COALESCE(cve,''),
	             COALESCE(component,''), COALESCE(versions,''), COALESCE(severity,''),
	             COALESCE(language,''), COALESCE(source,''), COALESCE(source_url,''),
	             COALESCE(description,''), COALESCE(usage,''), COALESCE(content,''),
	             COALESCE(path,''), COALESCE(tags,''),
	             COALESCE(verified,0), COALESCE(verified_note,''),
	             COALESCE(created_at,''), COALESCE(updated_at,'')
	      FROM poc ORDER BY code`

	rows, err := c.db.Query(q)
	if err != nil {
		return nil, fmt.Errorf("读取知识库失败: %w", err)
	}
	defer rows.Close()

	wantTags := splitTags(opts.Tags)
	bundle := &ExportBundle{
		Schema:     ExportSchema,
		Version:    ExportVersion,
		ExportedAt: time.Now().Format(time.RFC3339),
		Source:     "ARTEX",
		Entries:    []ExportEntry{},
	}

	for rows.Next() {
		var e ExportEntry
		var verified int
		var path, content string
		if err := rows.Scan(
			&e.Code, &e.Title, &e.Kind, &e.Category, &e.CVE,
			&e.Component, &e.Versions, &e.Severity,
			&e.Language, &e.Source, &e.SourceURL,
			&e.Description, &e.Usage, &content,
			&path, &e.Tags,
			&verified, &e.VerifiedNote,
			&e.CreatedAt, &e.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("解析条目失败: %w", err)
		}
		e.Verified = verified != 0

		if opts.VerifiedOnly && !e.Verified {
			continue
		}
		if len(wantTags) > 0 && !tagsIntersect(e.Tags, wantTags) {
			continue
		}

		if opts.IncludeContent {
			// 正文优先取库里的 content；为空再去读 pocs/<code>/ 下的文件。
			// 两者都可能为空（纯笔记型条目），不算错误。
			e.Content = strings.TrimSpace(content)
			if e.Content == "" && path != "" {
				if body, ferr := c.readPocFile(path); ferr == nil {
					e.Content = body
				}
			}
			if path != "" {
				e.Filename = filepathBase(path)
			}
		} else {
			e.Content = ""
			e.Filename = ""
		}

		bundle.Entries = append(bundle.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历知识库失败: %w", err)
	}

	bundle.Count = len(bundle.Entries)
	return bundle, nil
}

// ImportOptions 控制导入行为。
type ImportOptions struct {
	// DryRun=true 只统计不落库，让用户先看清楚会发生什么。
	DryRun bool
	// Overwrite=false 时，已存在的 code 一律跳过（只补新条目）。
	// 注意：Add() 本身是 upsert，所以"不覆盖"必须在调用前自己判掉。
	Overwrite bool
}

// ImportResult 汇报一次导入的结果，逐条失败原因也带上。
type ImportResult struct {
	Total   int      `json:"total"`
	Created int      `json:"created"`
	Updated int      `json:"updated"`
	Skipped int      `json:"skipped"`
	Failed  int      `json:"failed"`
	DryRun  bool     `json:"dry_run"`
	Errors  []string `json:"errors,omitempty"`
}

// Import 把 bundle 里的条目合并进本机知识库。
//
// 锚点是 code：库里已有同 code 时走 Add 的 upsert 路径（复用计数保留）；
// Overwrite=false 时直接跳过，不碰库里那条。
func (c *Client) Import(b *ExportBundle, opts ImportOptions) (*ImportResult, error) {
	if c == nil || c.db == nil {
		return nil, fmt.Errorf("知识库未启用")
	}
	if b == nil {
		return nil, fmt.Errorf("导入内容为空")
	}
	if b.Schema != ExportSchema {
		return nil, fmt.Errorf("不是 ARTEX 知识库导出文件（schema=%q）", b.Schema)
	}
	if b.Version > ExportVersion {
		return nil, fmt.Errorf("导入文件版本 %d 高于本机支持的 %d，请先升级 ARTEX", b.Version, ExportVersion)
	}

	res := &ImportResult{Total: len(b.Entries), DryRun: opts.DryRun}

	for i, e := range b.Entries {
		title := strings.TrimSpace(e.Title)
		code := strings.TrimSpace(e.Code)
		if title == "" {
			res.Failed++
			res.Errors = append(res.Errors, fmt.Sprintf("第 %d 条：title 为空", i+1))
			continue
		}

		exists := false
		if code != "" {
			var n int
			err := c.db.QueryRow(`SELECT COUNT(1) FROM poc WHERE code = ?`, code).Scan(&n)
			if err != nil && err != sql.ErrNoRows {
				res.Failed++
				res.Errors = append(res.Errors, fmt.Sprintf("%s：查询失败 %v", code, err))
				continue
			}
			exists = n > 0
		}

		if exists && !opts.Overwrite {
			res.Skipped++
			continue
		}

		if opts.DryRun {
			if exists {
				res.Updated++
			} else {
				res.Created++
			}
			continue
		}

		filename := strings.TrimSpace(e.Filename)
		if filename == "" && strings.TrimSpace(e.Content) != "" {
			filename = defaultFilename(e.Language)
		}

		// A legacy row may be marked verified without carrying any evidence note;
		// the manual gate would reject it outright and abort that entry's import.
		// Import it as unverified instead of claiming evidence that was never
		// provided — verified entries WITH a note keep both flag and evidence.
		verified := e.Verified
		verifiedNote := strings.TrimSpace(e.VerifiedNote)
		if verified && verifiedNote == "" {
			verified = false
		}

		in := AddInput{
			Title:        title,
			Code:         code,
			Kind:         e.Kind,
			Category:     e.Category,
			CVE:          e.CVE,
			Component:    e.Component,
			Versions:     e.Versions,
			Severity:     e.Severity,
			Language:     e.Language,
			Source:       e.Source,
			SourceURL:    e.SourceURL,
			Description:  e.Description,
			Usage:        e.Usage,
			Content:      e.Content,
			Filename:     filename,
			Verified:     verified,
			VerifiedNote: verifiedNote,
			Tags:         e.Tags,
			CreatedBy:    "import",
			// 导出文件故意不携带 engagement / asset_target（客户信息与本机上下文
			// 不应随条目跨机器传播），因此导入必须按人工/外部合入处理；否则
			// validateAdd 的三件套校验会把正常导出条目全部拒绝。verified 与
			// verified_note 仍按文件原值校验（勾了 verified 就必须有证据）。
			Manual: true,
		}

		r, err := c.Add(in)
		if err != nil {
			res.Failed++
			res.Errors = append(res.Errors, fmt.Sprintf("%s：%v", shortCode(code, title), err))
			continue
		}
		if r.Created {
			res.Created++
		} else {
			res.Updated++
		}
	}

	return res, nil
}

// ── 小工具 ──────────────────────────────────────────────────────────

func splitTags(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '，' || r == ' '
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

func tagsIntersect(entryTags string, want []string) bool {
	have := splitTags(entryTags)
	for _, w := range want {
		for _, h := range have {
			if h == w {
				return true
			}
		}
	}
	return false
}

func shortCode(code, title string) string {
	if code != "" {
		return code
	}
	if len(title) > 24 {
		return title[:24] + "…"
	}
	return title
}

// filepathBase 避开再引一次 path/filepath（transfer 只需要这一处）。
func filepathBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}
