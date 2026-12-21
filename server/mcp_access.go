package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	mcpMaxTokensPerUser = 20
	mcpDefaultTokenDays = 90
	mcpMaxTokenDays     = 365
)

// mcpTokenView is the metadata returned to the browser. It never contains the
// plaintext token or its hash.
func mcpTokenView(t *db.MCPToken, now time.Time) map[string]any {
	status := "active"
	if t.RevokedAt != nil {
		status = "revoked"
	} else if !t.ExpiresAt.After(now) {
		status = "expired"
	}
	out := map[string]any{
		"id": t.ID, "name": t.Name, "prefix": t.Prefix, "project_ids": t.ProjectIDs,
		"status": status, "expires_at": utcStamp(t.ExpiresAt), "created_at": utcStamp(t.CreatedAt),
	}
	if t.LastUsedAt != nil {
		out["last_used_at"] = utcStamp(*t.LastUsedAt)
	}
	if t.RevokedAt != nil {
		out["revoked_at"] = utcStamp(*t.RevokedAt)
	}
	if t.Owner != "" {
		out["owner"] = t.Owner
		out["owner_name"] = t.OwnerName
	}
	return out
}

func mcpTokenViews(tokens []*db.MCPToken, now time.Time) []map[string]any {
	out := make([]map[string]any, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, mcpTokenView(t, now))
	}
	return out
}

func mcpAuditViews(logs []*db.MCPAuditLog, includeUser bool) []map[string]any {
	out := make([]map[string]any, 0, len(logs))
	for _, l := range logs {
		item := map[string]any{
			"id": l.ID, "tool": l.Tool, "success": l.Success, "duration_ms": l.DurationMS,
			"result_count": l.ResultCount, "created_at": utcStamp(l.CreatedAt),
		}
		if l.ProjectID != nil {
			item["project_id"] = *l.ProjectID
		}
		if l.ErrorCode != "" {
			item["error_code"] = l.ErrorCode
		}
		if includeUser {
			item["username"] = l.Username
		}
		out = append(out, item)
	}
	return out
}

// GET /api/mcp-access — current user's self-service state, or the administrator
// all-accounts metadata view with ?all=1. Plaintext tokens are never listed.
func (s *Server) getMCPAccess(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	pg := s.mcpStore()
	if u == nil {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	enabled, err := s.mcpEnabled()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "读取 MCP 配置失败")
		return
	}
	viewAll := r.URL.Query().Get("all") == "1"
	if viewAll && !u.IsAdmin {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	ownerFilter := u.ID
	if viewAll {
		ownerFilter = 0
	}
	tokens, err := pg.ListMCPTokens(ownerFilter)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 MCP 令牌失败")
		return
	}
	audits, err := pg.ListMCPAuditLogs(ownerFilter, 30)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 MCP 调用记录失败")
		return
	}
	projects := []map[string]any{}
	if !viewAll {
		// Available project restrictions are based on current account visibility,
		// not on any token's existing allowlist.
		ps, _, err := pg.MCPListProjects(u, nil, "", 100, 0)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "读取可见项目失败")
			return
		}
		for _, p := range ps {
			projects = append(projects, map[string]any{
				"id": p.ID, "display_name": mcpDisplayName(p.Name, p.Description), "status": p.Status, "archived": p.Archived,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": enabled, "endpoint_path": "/mcp", "transport": "Streamable HTTP",
		"token_limit": mcpMaxTokensPerUser, "default_expiry_days": mcpDefaultTokenDays, "max_expiry_days": mcpMaxTokenDays,
		"tokens": mcpTokenViews(tokens, time.Now()), "audit": mcpAuditViews(audits, viewAll),
		"projects": projects, "projects_truncated": len(projects) == 100,
		"issue_type_catalog": db.IssueTypeCatalog, "access_value_catalog": db.AccessValueCatalog,
		"tools": []map[string]any{
			{"name": "list_projects", "title": "查找可见项目"},
			{"name": "get_project", "title": "项目概览"},
			{"name": "search_findings", "title": "按问题类型和关键词搜索漏洞"},
			{"name": "get_finding", "title": "漏洞详情、关联接口与 AI 推演报文"},
			{"name": "list_endpoints", "title": "列出项目接口与权限画像"},
			{"name": "get_endpoint", "title": "接口权限画像详情"},
		},
		"is_admin": u.IsAdmin, "view_all": viewAll,
	})
}

// POST /api/mcp-access/tokens — issue a personal access token. Plaintext is
// returned in this response only; storage keeps its SHA-256 digest.
func (s *Server) createMCPAccessToken(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	pg := s.mcpStore()
	if u == nil {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var body struct {
		Name          string  `json:"name"`
		ExpiresInDays int     `json:"expires_in_days"`
		ProjectIDs    []int64 `json:"project_ids"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" || utf8.RuneCountInString(name) > 80 {
		writeErr(w, http.StatusBadRequest, "名称不能为空且不能超过 80 个字符")
		return
	}
	days := body.ExpiresInDays
	if days == 0 {
		days = mcpDefaultTokenDays
	}
	if days < 1 || days > mcpMaxTokenDays {
		writeErr(w, http.StatusBadRequest, "有效期必须在 1–365 天之间")
		return
	}
	seen := map[int64]bool{}
	projectIDs := make([]int64, 0, len(body.ProjectIDs))
	for _, pid := range body.ProjectIDs {
		if pid <= 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		p, err := pg.MCPGetProjectVisible(u, nil, pid)
		if err != nil || p.Archived {
			writeErr(w, http.StatusBadRequest, "所选项目不存在、已归档或当前账号无权访问")
			return
		}
		projectIDs = append(projectIDs, pid)
	}
	existing, err := pg.ListMCPTokens(u.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取 MCP 令牌失败")
		return
	}
	now := time.Now()
	active := 0
	for _, t := range existing {
		if t.RevokedAt == nil && t.ExpiresAt.After(now) {
			active++
		}
	}
	if active >= mcpMaxTokensPerUser {
		writeErr(w, http.StatusConflict, "有效令牌数量已达上限，请先撤销不再使用的令牌")
		return
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		writeErr(w, http.StatusInternalServerError, "生成令牌失败")
		return
	}
	raw := "artex_mcp_" + base64.RawURLEncoding.EncodeToString(secret)
	prefix := raw[:len("artex_mcp_")+6] + "…"
	expires := now.Add(time.Duration(days) * 24 * time.Hour)
	token, err := pg.CreateMCPToken(u.ID, name, prefix, hashMCPToken(raw), expires, projectIDs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "保存令牌失败")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": raw, "item": mcpTokenView(token, now),
		"notice": "令牌仅在本次响应中显示一次，请立即复制保存；平台只保存不可逆哈希。",
	})
}

// POST /api/mcp-access/tokens/{id}/revoke — owner revokes own token; administrators
// may revoke any account's token. Revocation takes effect on the next request.
func (s *Server) revokeMCPAccessToken(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	pg := s.mcpStore()
	if u == nil {
		writeErr(w, http.StatusUnauthorized, "未授权")
		return
	}
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的令牌 ID")
		return
	}
	if err := pg.RevokeMCPToken(id, u.ID, !u.IsAdmin); err != nil {
		if errors.Is(err, db.ErrMCPTokenNotFound) {
			writeErr(w, http.StatusNotFound, "令牌不存在或已撤销")
			return
		}
		writeErr(w, http.StatusInternalServerError, "撤销令牌失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// PUT /api/mcp-access/settings — administrator-only global gate. Disabled by
// default; turning it on exposes only the six read-only tools at /mcp.
func (s *Server) setMCPAccessEnabled(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	pg := s.mcpStore()
	if u == nil || !u.IsAdmin {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := pg.SetSetting(mcpSettingEnabled, strconv.FormatBool(*body.Enabled)); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存 MCP 配置失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": *body.Enabled})
}
