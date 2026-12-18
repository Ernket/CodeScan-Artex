package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/kb"
)

// 知识库外部交换：导出为可移植 JSON / 从别人给的 JSON 合并进来。
//
// 设计取舍写在 kb/transfer.go 顶部，这里只负责 HTTP 这一层：
//   - 导出直接写 attachment，让浏览器下载成文件
//   - 导入限制体积，避免有人传个 2GB 把内存打爆
//   - dry_run 默认开，用户先看清"会新增多少/覆盖多少"再真导

const (
	// kbImportMaxBytes 是导入文件的大小上限。纯 JSON 条目库通常几百 KB，
	// 带正文导出也就几十 MB，给 64MB 足够，再大基本是传错文件。
	kbImportMaxBytes = 64 << 20
)

// kbExport serves GET /api/kb/export
//
// 查询参数：
//
//	content=0/1   是否带文件正文（默认 1）。0 只导元数据清单。
//	tags=a,b      只导 tags 命中的条目
//	verified=1    只导已验证的条目
//	download=0    不在浏览器下载，直接回 JSON（方便脚本调）
func (s *Server) kbExport(w http.ResponseWriter, r *http.Request) {
	if s.kb == nil {
		writeErr(w, 503, "知识库未启用")
		return
	}

	q := r.URL.Query()
	opts := kb.ExportOptions{
		IncludeContent: q.Get("content") != "0",
		Tags:           strings.TrimSpace(q.Get("tags")),
		VerifiedOnly:   q.Get("verified") == "1" || q.Get("verified") == "true",
	}

	bundle, err := s.kb.Export(opts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	body, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		writeErr(w, 500, "序列化失败: "+err.Error())
		return
	}

	if q.Get("download") == "0" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write(body)
		return
	}

	name := fmt.Sprintf("artex-kb-%s.json", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

// kbImport serves POST /api/kb/import
//
// Body 是导出文件原文（application/json），或者 {"bundle": {...}} 包一层。
// 查询参数：
//
//	dry_run=0/1   只统计不落库（默认 1 —— 安全默认）
//	overwrite=0/1 同 code 已存在时是否覆盖（默认 0，只补新的）
func (s *Server) kbImport(w http.ResponseWriter, r *http.Request) {
	if s.kb == nil {
		writeErr(w, 503, "知识库未启用")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, kbImportMaxBytes+1))
	if err != nil {
		writeErr(w, 400, "读取上传内容失败: "+err.Error())
		return
	}
	if len(raw) > kbImportMaxBytes {
		writeErr(w, 413, fmt.Sprintf("文件超过上限 %d MB", kbImportMaxBytes>>20))
		return
	}
	if len(raw) == 0 {
		writeErr(w, 400, "上传内容为空")
		return
	}

	// 兼容两种写法：裸 bundle，或者 {"bundle": {...}}
	trimmed := strings.TrimSpace(string(raw))
	var bundle kb.ExportBundle
	if strings.HasPrefix(trimmed, "{\"bundle\"") || strings.Contains(trimmed[:min(64, len(trimmed))], `"bundle"`) {
		var wrap struct {
			Bundle kb.ExportBundle `json:"bundle"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			writeErr(w, 400, "解析失败: "+err.Error())
			return
		}
		bundle = wrap.Bundle
	} else {
		if err := json.Unmarshal(raw, &bundle); err != nil {
			writeErr(w, 400, "解析失败: "+err.Error())
			return
		}
	}

	q := r.URL.Query()
	// dry_run 默认开：用户没显式传 0 就只预演。
	dryRun := q.Get("dry_run") != "0" && q.Get("dry_run") != "false"
	overwrite := q.Get("overwrite") == "1" || q.Get("overwrite") == "true"

	opts := kb.ImportOptions{DryRun: dryRun, Overwrite: overwrite}
	res, err := s.kb.Import(&bundle, opts)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	writeJSON(w, 200, map[string]any{
		"ok":          true,
		"dry_run":     res.DryRun,
		"overwrite":   overwrite,
		"total":       res.Total,
		"created":     res.Created,
		"updated":     res.Updated,
		"skipped":     res.Skipped,
		"failed":      res.Failed,
		"errors":      res.Errors,
		"schema":      bundle.Schema,
		"version":     bundle.Version,
		"exported_at": bundle.ExportedAt,
	})
}
