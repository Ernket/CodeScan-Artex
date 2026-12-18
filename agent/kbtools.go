package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/kb"
	actool "github.com/Autumn-27/norma/tool"
)

// KB is the process-wide knowledge base client, wired by the server at startup
// (server.SetKnowledge). nil = not configured/disabled: every kb tool and hook
// degrades gracefully instead of failing a run.
var KB *kb.Client

// kbUsedOn renders the reuse attribution recorded on kb_get.
func kbUsedOn(ctx context.Context) string {
	ri := RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return ""
	}
	s := fmt.Sprintf("ARTEX task#%d", ri.TaskID)
	if ri.IntentID > 0 {
		s += fmt.Sprintf("/i%d", ri.IntentID)
	}
	return s
}

const kbUnavailableMsg = "知识库未配置：请在 config.json 设置 knowledge_dir（或环境变量 ARTEX_KB_DIR）后重启 ARTEX。当前本次调用不可用。"

// KBPreflightBlock renders the forced opening lookup ("开局强制查") as one
// compact tiered block for prompt injection. Empty string when the KB is
// disabled; any failure is logged and skipped — a knowledge-base hiccup must
// never break a run.
func KBPreflightBlock(queries ...string) string {
	if KB == nil {
		return ""
	}
	q := strings.TrimSpace(strings.Join(queries, " "))
	if q == "" {
		return ""
	}
	res, err := KB.Search(kb.SearchOptions{Query: q, Limit: 12})
	if err != nil {
		log.Printf("[kb] 预查失败: %v", err)
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【知识库预查（跨靶标武器库 · 自动检索，命中即用）】")
	if res.Total() == 0 {
		b.WriteString("已检索（关键词：" + truncateForPrompt(q, 50) + "），无相关命中。")
		return b.String()
	}
	fmt.Fprintf(&b, "命中 %d 条（弹药 %d / 打法 %d / 负面情报 %d）：", res.Total(), len(res.Ammo), len(res.Playbook), len(res.Negative))
	writeTier := func(label string, es []*kb.Entry, max int) {
		if len(es) == 0 {
			return
		}
		b.WriteString("\n▸ " + label + "：")
		for i, e := range es {
			if i >= max {
				break
			}
			b.WriteString("\n  - " + kbPromptLine(e))
		}
	}
	writeTier("弹药（已验证，可直接取用）", res.Ammo, 3)
	writeTier("打法/判据（未验证，参考思路）", res.Playbook, 2)
	writeTier("负面情报（已证否，别再走）", res.Negative, 2)
	b.WriteString("\n命中弹药时先用 kb_get(\"<code>\") 取全文（自动记一次复用），基于它改用，不要重新手搓；需要别的关键词再查用 kb_search。")
	return b.String()
}

// kbPromptLine formats one entry for the injected pre-flight block.
func kbPromptLine(e *kb.Entry) string {
	desc := e.Usage
	if desc == "" {
		desc = e.Description
	}
	if desc == "" {
		desc = e.VerifiedNote
	}
	parts := []string{"[" + e.Code + "] " + truncateForPrompt(e.Title, 90)}
	if meta := firstNonEmptyStr(e.Component, e.CVE); meta != "" {
		parts = append(parts, meta)
	}
	if desc != "" {
		parts = append(parts, "用法:"+truncateForPrompt(desc, 70))
	}
	if e.HitCount > 0 {
		parts = append(parts, fmt.Sprintf("复用%d次", e.HitCount))
	}
	return strings.Join(parts, " ｜ ")
}

func truncateForPrompt(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// intentPayloadSummary reads an intent node's one-line summary for the KB preflight.
func intentPayloadSummary(intent *db.Node) string {
	if intent == nil {
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return ""
	}
	return strings.TrimSpace(p.Summary)
}

func firstNonEmptyStr(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func csvList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// --- tools ---

// kbSearch reports tiered results (ammo / playbook / negative) from the
// cross-target knowledge base.
func (t *ToolSet) kbSearch() actool.CoreTool {
	return readTool("kb_search",
		"检索跨靶标知识库（历史沉淀的 POC/EXP/打法/负面情报）。分档返回：弹药(已验证，可直接取用)/打法(判据与参考)/负面情报(已证否，别再走)。动手前先查；命中后用 kb_get 取全文（自动记一次复用）；库里没有再自行探索。q 用产品名/CVE/组件/关键词（中英混合均可，如「1panel 验证码绕过」）。",
		obj(map[string]any{
			"q":         str("检索词：产品名 / CVE / 组件 / 关键词，如 \"1panel 验证码绕过\"（留空则按过滤条件浏览）"),
			"category":  str("可选：按归类过滤，逗号分隔（rce/deserialization/file-upload/sqli/unauthorized/auth-bypass/weak-password/ssrf/xxe/path-traversal/info-leak/privesc/tunnel/methodology/recon/frontend-reverse/app-audit/env/waf/protocol/other）"),
			"kind":      str("可选：poc|exp|script|template|payload"),
			"verified":  map[string]any{"type": "boolean", "description": "可选：只看已验证条目"},
			"tag":       str("可选：按 tags 子串过滤"),
			"component": str("可选：按组件名过滤"),
			"cve":       str("可选：按 CVE 编号过滤"),
			"limit":     intp("可选：最多返回条数，默认 20，最大 200"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if KB == nil {
				return actool.Errorf(kbUnavailableMsg), nil
			}
			var a struct {
				Q         string `json:"q"`
				Category  string `json:"category"`
				Kind      string `json:"kind"`
				Verified  *bool  `json:"verified"`
				Tag       string `json:"tag"`
				Component string `json:"component"`
				CVE       string `json:"cve"`
				Limit     int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := KB.Search(kb.SearchOptions{
				Query: a.Q, Categories: csvList(a.Category), Kind: a.Kind,
				Verified: a.Verified, Tag: a.Tag, Component: a.Component, CVE: a.CVE,
				Limit: a.Limit, SearchContent: true,
			})
			if err != nil {
				return actool.Errorf("知识库检索失败: " + err.Error()), nil
			}
			return jsonResult(kb.ResultJSON(res))
		})
}

// kbGet fetches one entry's full content and records one reuse ("取用即记复用").
func (t *ToolSet) kbGet() actool.CoreTool {
	return readTool("kb_get",
		"从知识库取一条目的全文（脚本/请求/文档）。key 传 code 或 id。会自动记录一次复用（hit_count+1）。命中弹药时优先取全文改用，不要重新手搓。",
		obj(map[string]any{
			"key": str("条目 code 或数字 id（来自 kb_search / 知识库预查块）"),
		}, "key"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if KB == nil {
				return actool.Errorf(kbUnavailableMsg), nil
			}
			var a struct {
				Key string `json:"key"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e, err := KB.Get(a.Key, kb.GetOptions{CountReuse: true, UsedOn: kbUsedOn(ctx)})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": e.ID, "code": e.Code,
				"title": e.Title,
				"kind":  e.Kind, "category": e.Category, "polarity": e.Polarity,
				"cve": e.CVE, "component": e.Component, "severity": e.Severity, "language": e.Language,
				"description":   e.Description,
				"usage":         e.Usage,
				"verified":      e.Verified,
				"verified_note": e.VerifiedNote,
				"hit_count":     e.HitCount, "engagement": firstNonEmptyStr(e.EngagementName, e.EngagementID),
				"asset_target": e.AssetTarget, "tags": e.Tags,
				"path": e.Path, "content": e.Content,
				"reuse_recorded": true,
				"note":           "已记一次复用；本条目若对本次任务有效，基于它改用（改参数/换目标）而不是重新手搓。",
			})
		})
}

// kbAdd backfills newly verified knowledge. The mandatory three-piece set
// (category, engagement+asset_target, verified+verified_note) is enforced by
// kb.Add; a rejected call returns the missing fields so the agent can retry.
func (t *ToolSet) kbAdd() actool.CoreTool {
	return writeTool("kb_add",
		"把已被实测验证的知识回填进跨靶标知识库。强约束三件套：category（必填，不能为 other）、engagement_id/engagement_name + asset_target、verified=true + verified_note（实测证据）。资料/背景类条目（第三方框架、公开复现笔记，没有本环境实测）改传 polarity=context 且 verified=false，可免 verified。缺项会被拒绝并返回缺失清单。仅在确实验证有效后调用（拿不准就先别写）。",
		obj(map[string]any{
			"title":           str("条目标题（必填）：如「XX 平台 XX 接口未授权读取」"),
			"category":        str("归类（必填，不能为 other）：rce/deserialization/file-upload/sqli/unauthorized/auth-bypass/weak-password/ssrf/xxe/path-traversal/info-leak/privesc/tunnel/methodology/recon/frontend-reverse/app-audit/env/waf/protocol"),
			"code":            str("可选：稳定标识（省略则按标题生成）；同一 code 会合并刷新"),
			"kind":            str("可选：poc|exp|script|template|payload，默认 poc"),
			"cve":             str("可选：CVE/CNVD 编号"),
			"component":       str("可选：组件/产品名"),
			"versions":        str("可选：影响版本"),
			"severity":        str("可选：critical/high/medium/low"),
			"language":        str("可选：python/go/java/bash/http/js/php/markdown（决定落盘文件名）"),
			"source":          str("可选：web/self/manual/nuclei-template，默认 self"),
			"source_url":      str("可选：来源链接"),
			"description":     str("可选：用途/原理/前提"),
			"usage":           str("可选：用法与命令行示例（复用者最需要的一段）"),
			"content":         str("可选：正文（脚本源码 / 原始请求 / 文档 Markdown）"),
			"filename":        str("可选：落盘文件名（默认按 language 生成 poc.py/poc.sh/...）"),
			"verified":        map[string]any{"type": "boolean", "description": "是否实测验证过：实测类必填 true 并给证据；polarity=context 的资料类传 false"},
			"verified_note":   str("实测验证证据（必填）：哪台目标、什么回显/结果"),
			"engagement_id":   str("来源靶标 id（engagement_id/engagement_name 至少一个）"),
			"engagement_name": str("来源靶标名称"),
			"asset_target":    str("发现资产（必填）：IP/域名/URL"),
			"found_by_agent":  str("可选：发现角色（recon/vuln-scan/exploit/internal）"),
			"tags":            str("可选：逗号分隔标签"),
			"polarity":        str("可选：positive/negative/context（negative=已证否路线）"),
			"manual":          map[string]any{"type": "boolean", "description": "可选：人工/整理型入库（默认 false）。true 时放宽三件套：靶标与资产可空、verified 可为 false；勾了 verified 仍需 verified_note。仅「入库员」整理用户投喂材料时使用。"},
		}, "title"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if KB == nil {
				return actool.Errorf(kbUnavailableMsg), nil
			}
			var a struct {
				Title          string `json:"title"`
				Category       string `json:"category"`
				Code           string `json:"code"`
				Kind           string `json:"kind"`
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
				Manual         bool   `json:"manual"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := KB.Add(kb.AddInput{
				Title: a.Title, Category: a.Category, Code: a.Code, Kind: a.Kind, CVE: a.CVE,
				Component: a.Component, Versions: a.Versions, Severity: a.Severity,
				Language: a.Language, Source: a.Source, SourceURL: a.SourceURL,
				Description: a.Description, Usage: a.Usage, Content: a.Content, Filename: a.Filename,
				Verified: a.Verified, VerifiedNote: a.VerifiedNote,
				EngagementID: a.EngagementID, EngagementName: a.EngagementName, AssetTarget: a.AssetTarget,
				FoundByAgent: a.FoundByAgent, Tags: a.Tags, Polarity: a.Polarity,
				Manual: a.Manual, CreatedBy: map[bool]string{true: "manual", false: ""}[a.Manual],
			})
			if err != nil {
				var missing *kb.MissingError
				if errors.As(err, &missing) {
					return jsonResult(map[string]any{
						"ok": false, "rejected": true, "missing": missing.Missing,
						"hint": "补齐以上必填项后重新调用 kb_add；不要编造证据。",
					})
				}
				return actool.Errorf("回填失败: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"ok": true, "code": res.Code, "id": res.ID, "created": res.Created, "path": res.Path,
				"note": "已回填；跨靶标后续任务可通过 kb_search/kb_get 复用。",
			})
		})
}
