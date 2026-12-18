package server

import (
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/kb"
)

// SetKnowledge installs the cross-target knowledge base client (nil = feature
// disabled). Called by main after config resolution; agents pick it up through
// the agent.KB package var, and the finding backfill hooks use s.kb directly.
func (s *Server) SetKnowledge(c *kb.Client) {
	s.kb = c
	if c != nil && s.m != nil && s.m.pg != nil {
		// Polarity/category overrides live in ARTEX's PostgreSQL — never in the
		// DSH knowledge.db schema.
		c.SetMetaStore(s.m.pg)
	}
	agent.KB = c
	if c != nil {
		if st, err := c.Stats(); err == nil {
			log.Printf("[kb] 知识库已加载: %s（%d 条 / 已验证 %d / 负面 %d）", c.Dir(), st.Total, st.Verified, st.Negative)
		}
	}
}

// scheduleKBBackfill fires the finding→knowledge-base backfill asynchronously:
// the write hangs off the "finding became verified" moment and must never block
// or fail the caller's main flow, so failures are logged only.
func (s *Server) scheduleKBBackfill(findingID int64) {
	if s == nil || s.kb == nil {
		return
	}
	go func() {
		if err := s.kbBackfillFinding(findingID); err != nil {
			log.Printf("[kb] 回填 finding#%d 跳过: %v", findingID, err)
		}
	}()
}

// kbBackfillFinding builds and writes one KB entry from a finding that reached
// the verified moment (status→confirmed / review verdict→confirmed). The
// three-piece set (category ≠ other, engagement+asset_target,
// verified+verified_note) is enforced by kb.Add; anything it rejects is logged
// and dropped, never retried blindly.
func (s *Server) kbBackfillFinding(findingID int64) error {
	if s.kb == nil || s.m == nil || s.m.pg == nil {
		return fmt.Errorf("知识库未配置")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("finding 不存在")
	}
	category := deriveKBCategory(f)
	if category == "" {
		return fmt.Errorf("category 无法归类（vulnclass=%q），按三件套约束跳过", f.VulnClass)
	}
	// asset_target: first linked asset's URL/domain/IP (required by the three-piece set).
	assetTarget := ""
	if len(f.AssetIDs) > 0 && s.m.Assets() != nil {
		if assets, err := s.m.Assets().GetByIDs(f.AssetIDs); err == nil {
			for _, a := range assets {
				if assetTarget = kbFirstNonEmpty(a.URL, a.Domain, a.IP); assetTarget != "" {
					break
				}
			}
		}
	}
	if assetTarget == "" {
		return fmt.Errorf("finding 未关联资产，asset_target 缺失，按三件套约束跳过")
	}
	content := strings.TrimSpace(f.Report)
	if content == "" {
		content = strings.TrimSpace(f.Evidence)
	}
	title := strings.TrimSpace(f.Name)
	if title == "" {
		title = strings.TrimSpace(f.VulnClass)
	}
	if title == "" {
		title = "未命名漏洞"
	}
	title += " @ " + assetTarget

	taskID := int64(0)
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	engagementName := strings.TrimSpace(f.TaskDescription)
	if engagementName == "" {
		engagementName = fmt.Sprintf("ARTEX 任务#%d", taskID)
	}
	res, err := s.kb.Add(kb.AddInput{
		Title:          title,
		Kind:           "poc",
		Category:       category,
		Severity:       f.Severity,
		Description:    f.Summary,
		Content:        content,
		Language:       "markdown",
		Filename:       "poc.md",
		Source:         "self",
		Verified:       true,
		VerifiedNote:   fmt.Sprintf("ARTEX 已确认（finding#%d / 任务#%d）：%s", f.ID, taskID, kbTruncate(f.Summary, 160)),
		EngagementID:   fmt.Sprintf("artex-task-%d", taskID),
		EngagementName: engagementName,
		AssetTarget:    assetTarget,
		FoundByAgent:   f.Worker,
		Tags:           strings.Join(kbNonEmptyList(f.Severity, f.VulnClass), ","),
		CreatedBy:      "artex",
	})
	if err != nil {
		return err
	}
	log.Printf("[kb] 已回填 finding#%d → %s（created=%v）", f.ID, res.Code, res.Created)
	return nil
}

// deriveKBCategory maps a finding onto the KB category enum; "" = unclassifiable
// (a strict three-piece-set rejection).
func deriveKBCategory(f *db.DBFinding) string {
	vc := strings.ToLower(strings.TrimSpace(f.VulnClass))
	if vc != "" && vc != "other" && kb.ValidCategory(vc) {
		return vc
	}
	cat := kb.GuessCategory(f.VulnClass + " " + f.Name + " " + f.Summary)
	if cat == "other" {
		return ""
	}
	return cat
}

func kbFirstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func kbNonEmptyList(ss ...string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func kbTruncate(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
