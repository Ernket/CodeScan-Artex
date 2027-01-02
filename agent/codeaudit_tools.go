package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Autumn-27/artex/internal/greptool"
	actool "github.com/Autumn-27/norma/tool"
)

// =====================================================================
// 代码审计工具策略
//
// 这是 CodeScan Artex 对「agent 能调用什么」的唯一真源：agent 只能读写本地代码、
// 记录资产/漏洞、与平台交互。任何能对外发起网络请求、测试、攻击的工具都被移除：
//
//   - Bash / Sleep：Bash 可执行 curl/wget/nc/nmap/python -c 等，等价于给出网能力；
//   - WebFetch / WebSearch：直接出网抓取与搜索；
//   - traffic_search / traffic_get / traffic_blob：渗透期的流量录制与回放工具；
//   - MCP（mcp__*）：用户可配置任意外部进程（如浏览器/扫描器）；
//   - 自定义工具（command/script/http）：用户可写入任意命令或 HTTP 调用；
//   - Task/Monitor 等子代理与后台执行工具：会把上述能力递归带进子代理。
//
// 保留的是纯本地能力：Read/Write/Edit/MultiEdit/LS/Glob/Grep + artex 自己的资产/
// 漏洞/图谱读写工具（它们只操作数据库与本地文件）。
//
// 三层防线（缺一不可）：
//  1. CodeAuditTools()：各 agent 的通用工具集只从这七个本地文件工具构造；
//  2. 装配层不再注入危险来源：server/hostTools() 不返回流量工具、自定义工具与 MCP
//     （见 server/orchestration.go），server/assembly.go 也不再展开 MCP；
//  3. 本文件的兜底黑名单：即使 DB tools 表、可见性配置或宿主工具把它们塞进来，
//     也会在 AugmentTools 的最后一步按名字剔除。
// =====================================================================

// codeAuditDeniedTools 是兜底黑名单（小写名，前缀用 * 结尾匹配）。
// 即使 DB 的 tools 表、可见性配置或宿主工具想把它们塞给 agent，也会在
// AugmentTools 的最后一步被剔除，保证「不存在出网工具」这条性质不被配置绕过。
//
// 注意：黑名单只能按名字匹配，所以它必须和上面第 2 层（装配层不注入）一起用——
// 自定义工具的 key 由用户自由命名，单靠黑名单无法穷举（"run_scan" 这类名字不在表里）。
var codeAuditDeniedTools = []string{
	"bash", "shell", "shell_session", "sleep", "monitor",
	"webfetch", "websearch", "web_search", "fetch", "curl", "wget", "http", "http_request",
	// 自定义工具三种 kind 的默认 key：command(命令) / script(Python) / http(API)。
	"command", "script",
	"task", "taskoutput", "taskstop", "tasklist",
	"mcp__*",
	"traffic_*",
	"intercept_execute", "intercept_approve",
	"browser*", "playwright*", "selenium*",
	"nmap*", "nuclei*", "sqlmap*", "ffuf*", "dirsearch*", "hydra*", "metasploit*",
	"create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "test_custom_tool",
}

// CodeAuditTools returns the通用工具集 for every code-audit agent: file-oriented,
// local-only tools. It deliberately mirrors a subset of the SDK DefaultTools().
//
// Grep is the project's confined implementation (internal/greptool), not
// norma's built-in one: allowedRoots is the workspace this run may search.
// Callers that omit roots fall back to the ToolContext working directory.
//
// Write/Edit/MultiEdit are wrapped with a path guard: norma's implementations
// accept absolute paths and have no root restriction, so a prompt-injected
// source file could otherwise rewrite source/, sourceref/ (platform-generated
// leads), deps/ or files outside the task. Writes are confined to the working
// directory (and allowedRoots when supplied), never to the read-only audit
// trees. Tool names/schemas are delegated unchanged.
func CodeAuditTools(allowedRoots ...string) []actool.CoreTool {
	return codeAuditTools(allowedRoots, allowedRoots)
}

// codeAuditTools builds the common file toolset with independent Grep search
// roots and write roots. Planner/worker need this split: a worker's Grep root
// is the task root (so ../source, ../deps and ../sourceref are searchable), but
// its write root is its own per-intent run directory (tasks/<id>/i<n>).
func codeAuditTools(grepRoots, writeRoots []string) []actool.CoreTool {
	return []actool.CoreTool{
		actool.NewRead(),
		guardWritePath(actool.NewWrite(), writeRoots),
		guardWritePath(actool.NewEdit(), writeRoots),
		guardWritePath(actool.NewMultiEdit(), writeRoots),
		actool.NewLS(),
		actool.NewGlob(),
		greptool.New(grepRoots...),
	}
}

// protectedWriteDirs are directories that agents must never modify: the
// audited source tree, platform-generated sourceref clues (including leads.txt)
// and third-party dependencies. They are data to verify, not editable input.
var protectedWriteDirs = []string{"source", "sourceref", "deps"}

// guardWritePath wraps a norma write/edit tool so Call() validates file_path
// before delegating. Name, description, schema, permission and scheduler flags
// are inherited unchanged through the embedded CoreTool.
func guardWritePath(tool actool.CoreTool, roots []string) actool.CoreTool {
	if tool == nil {
		return nil
	}
	return &writeGuardedTool{CoreTool: tool, roots: append([]string(nil), roots...)}
}

type writeGuardedTool struct {
	actool.CoreTool
	roots []string
}

// AcceptsRawInput forwards the SDK's optional schema opt-out through this
// decorator (see toolflags.go).
func (g *writeGuardedTool) AcceptsRawInput() bool { return AcceptsRawInput(g.CoreTool) }

func (g *writeGuardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var arg struct {
		FilePath string `json:"file_path"`
	}
	if err := json.Unmarshal(in, &arg); err != nil {
		// Malformed input: let the underlying tool produce its normal error.
		return g.CoreTool.Call(ctx, in, tc)
	}
	if msg := checkWritePath(arg.FilePath, tc, g.roots); msg != "" {
		return actool.Errorf(msg), nil
	}
	return g.CoreTool.Call(ctx, in, tc)
}

type writeRoot struct {
	abs  string
	real string
}

// checkWritePath enforces the write policy and returns a non-empty error
// message when the request must be rejected. Rules:
//   - file_path must be a relative path (no absolute/drive/UNC paths);
//   - the target must stay inside the tool's working directory AND inside at
//     least one configured write root (falling back to the working directory);
//   - symlinks are resolved so a link cannot escape the root;
//   - no path component under the root may be source/, sourceref/ or deps/.
func checkWritePath(requested string, tc *actool.ToolContext, configuredRoots []string) string {
	raw := strings.TrimSpace(requested)
	if raw == "" {
		return "Error: file_path 不能为空"
	}
	if isAbsoluteOrVolumePath(raw) {
		return fmt.Sprintf("Error: 拒绝写入 %q：不允许使用绝对路径/盘符路径，只能写工作目录内的相对路径", requested)
	}
	clean := filepath.Clean(raw)
	if clean == "." || clean == ".." ||
		strings.HasPrefix(clean, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(clean) || isAbsoluteOrVolumePath(clean) {
		return fmt.Sprintf("Error: 拒绝写入 %q：路径越界（outside the allowed write roots），只能写工作目录及其子目录", requested)
	}

	base := ""
	if tc != nil {
		base = strings.TrimSpace(tc.WorkingDir)
	}
	roots := configuredRoots
	if len(roots) == 0 && base != "" {
		roots = []string{base}
	}
	if base == "" && len(roots) > 0 {
		base = roots[0]
	}
	if base == "" {
		return fmt.Sprintf("Error: 拒绝写入 %q：缺少工作目录", requested)
	}

	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return fmt.Sprintf("Error: 无效的工作目录 %q: %v", base, err)
	}
	baseAbs = filepath.Clean(baseAbs)
	candidate, err := filepath.Abs(filepath.Join(baseAbs, clean))
	if err != nil {
		return fmt.Sprintf("Error: 无效的写入路径 %q: %v", requested, err)
	}
	candidate = filepath.Clean(candidate)

	allowed := make([]writeRoot, 0, len(roots))
	for _, r := range roots {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		abs, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		abs = filepath.Clean(abs)
		real := abs
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			real = filepath.Clean(resolved)
		}
		allowed = append(allowed, writeRoot{abs: abs, real: real})
	}
	if len(allowed) == 0 {
		return fmt.Sprintf("Error: 拒绝写入 %q：没有可用的允许写入目录", requested)
	}
	baseReal := baseAbs
	if resolved, err := filepath.EvalSymlinks(baseAbs); err == nil {
		baseReal = filepath.Clean(resolved)
	}
	if !pathWithin(baseAbs, candidate) && !pathWithin(baseReal, candidate) {
		return fmt.Sprintf("Error: 拒绝写入 %q：路径越界（outside the allowed write roots），只能写工作目录及其子目录", requested)
	}
	if !insideWriteRoots(allowed, candidate) {
		return fmt.Sprintf("Error: 拒绝写入 %q：路径越界（outside the allowed write roots）", requested)
	}

	realCandidate, err := resolveExistingAncestor(candidate)
	if err != nil {
		return fmt.Sprintf("Error: 拒绝写入 %q：无法解析路径（%v）", requested, err)
	}
	if !pathWithin(baseReal, realCandidate) && !pathWithin(baseAbs, realCandidate) {
		return fmt.Sprintf("Error: 拒绝写入 %q：路径越界（outside the allowed write roots），只能写工作目录及其子目录", requested)
	}
	if !insideWriteRootsReal(allowed, realCandidate) {
		return fmt.Sprintf("Error: 拒绝写入 %q：路径越界（outside the allowed write roots）", requested)
	}

	for _, root := range allowed {
		if pathWithin(root.abs, candidate) && hasProtectedSegment(root.abs, candidate) {
			return protectedWriteMessage(requested)
		}
		if pathWithin(root.real, realCandidate) && hasProtectedSegment(root.real, realCandidate) {
			return protectedWriteMessage(requested)
		}
	}
	if hasProtectedSegment(baseAbs, candidate) || hasProtectedSegment(baseReal, realCandidate) {
		return protectedWriteMessage(requested)
	}
	return ""
}

func protectedWriteMessage(requested string) string {
	return fmt.Sprintf("Error: 拒绝写入 %q：source/、sourceref/、deps/ 是只读审计数据，不能修改", requested)
}

func isAbsoluteOrVolumePath(p string) bool {
	if filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
		return true
	}
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\")
}

func insideWriteRoots(roots []writeRoot, target string) bool {
	for _, r := range roots {
		if pathWithin(r.abs, target) || pathWithin(r.real, target) {
			return true
		}
	}
	return false
}

func insideWriteRootsReal(roots []writeRoot, target string) bool {
	for _, r := range roots {
		if pathWithin(r.real, target) {
			return true
		}
	}
	return false
}

// resolveExistingAncestor resolves symlinks for the longest existing ancestor
// of abs and re-appends the remaining (not-yet-created) path components. This
// keeps a symlinked parent directory from escaping the write root even when the
// target file itself does not exist yet.
func resolveExistingAncestor(abs string) (string, error) {
	probe := abs
	for {
		if _, err := os.Lstat(probe); err == nil {
			real, err := filepath.EvalSymlinks(probe)
			if err != nil {
				return "", err
			}
			rel, err := filepath.Rel(probe, abs)
			if err != nil {
				return "", err
			}
			if rel == "." {
				return filepath.Clean(real), nil
			}
			return filepath.Clean(filepath.Join(real, rel)), nil
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return filepath.Clean(abs), nil
		}
		probe = parent
	}
}

func pathWithin(root, target string) bool {
	if runtime.GOOS == "windows" {
		root = strings.ToLower(root)
		target = strings.ToLower(target)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

func hasProtectedSegment(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		for _, protected := range protectedWriteDirs {
			if strings.EqualFold(part, protected) {
				return true
			}
		}
	}
	return false
}

// isCodeAuditDenied reports whether a tool name is removed from the code-audit
// surface for any agent.
func isCodeAuditDenied(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	for _, pattern := range codeAuditDeniedTools {
		if strings.HasSuffix(pattern, "*") {
			if strings.HasPrefix(n, strings.TrimSuffix(pattern, "*")) {
				return true
			}
			continue
		}
		if n == pattern {
			return true
		}
	}
	return false
}

// stripCodeAuditDeniedTools removes every denied tool, preserving order. Applied
// last in AugmentTools, so it also covers tools injected by the DB tools table,
// MCP, skills and host-tool providers.
func stripCodeAuditDeniedTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if t == nil || isCodeAuditDenied(t.Name()) {
			continue
		}
		out = append(out, t)
	}
	return out
}
