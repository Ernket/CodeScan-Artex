// Package noir adapts the optional OWASP Noir scanner to srcindex's routes.txt format.
//
// Noir is not bundled: it is a large standalone executable the user installs and points at
// in config.json or 系统设置. Everything here is best-effort — a missing binary, a crash or
// a timeout returns an error and the caller falls back to the built-in index.
package noir

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Result is the subset of Noir's JSON output we consume.
type Result struct {
	Endpoints []Endpoint        `json:"endpoints"`
	Errors    []json.RawMessage `json:"errors"`
}

// Endpoint mirrors one entry of Noir's `endpoints` array.
type Endpoint struct {
	URL     string  `json:"url"`
	Method  string  `json:"method"`
	Details Details `json:"details"`
}

// Details carries the source positions and the analyzer that produced the endpoint.
type Details struct {
	CodePaths  []CodePath `json:"code_paths"`
	Technology string     `json:"technology"`
}

// CodePath is where an endpoint was declared.
type CodePath struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

var (
	// Django converters: <int:pk>, <slug:name>, <path:rest>.
	reDjangoParam = regexp.MustCompile(`<(?:(?:[A-Za-z_]\w*):)?([A-Za-z_]\w*)>`)
	// Rails/Express segment params: /users/:id. The leading `/` (or start) keeps a custom
	// verb like /v1:batchGet from being rewritten.
	reColonParam = regexp.MustCompile(`(^|/):([A-Za-z_][A-Za-z0-9_]*)`) // Spring regex params: {id:[0-9]+} -> {id}.
	reRegexParam = regexp.MustCompile(`\{([A-Za-z_]\w*):[^}]*\}`)
	reMultiSlash = regexp.MustCompile(`/{2,}`)
)

// Scan runs `noir scan <srcRoot> -f json --no-log` and converts the result to routes.txt
// rows. Logs go to stderr in Noir, so stdout stays pure JSON.
//
// The child process gets a throwaway NOIR_HOME and an empty NOIR_AI_KEY. Noir otherwise
// reads the user's global %APPDATA%\noir\config.yaml, which can contain an ai_provider,
// passive scan or probe settings. Endpoint extraction here is a STATIC pass by contract:
// a machine-level config must not be able to ship the audited source to an LLM or fire
// requests at it.
func Scan(ctx context.Context, bin, srcRoot string) ([]string, error) {
	if strings.TrimSpace(bin) == "" {
		return nil, errors.New("noir: 未配置可执行文件")
	}
	home, err := os.MkdirTemp("", "artex-noir-home-")
	if err != nil {
		return nil, fmt.Errorf("noir: 创建隔离配置目录失败: %w", err)
	}
	defer os.RemoveAll(home)

	cmd := exec.CommandContext(ctx, bin, "scan", srcRoot, "-f", "json", "--no-log")
	cmd.Env = isolatedEnv(home)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("noir: 扫描超时或取消（%v）", ctxErr)
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 400 {
			msg = msg[:400] + "…"
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("noir: %s", msg)
	}
	raw := bytes.TrimPrefix(stdout.Bytes(), []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("noir: 没有输出 JSON")
	}
	var res Result
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, fmt.Errorf("noir: 解析 JSON 失败: %w", err)
	}
	return Records(res, srcRoot), nil
}

// isolatedEnv removes any inherited Noir config/home/AI key and points the child at a
// throwaway home. Windows environment names are case-insensitive, so matching uses
// EqualFold. The empty NOIR_AI_KEY is defence in depth: even if a future Noir version
// enables AI without a provider flag, there is no key to send with.
func isolatedEnv(home string) []string {
	src := os.Environ()
	env := make([]string, 0, len(src)+2)
	for _, kv := range src {
		k := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k = kv[:i]
		}
		if strings.EqualFold(k, "NOIR_HOME") || strings.EqualFold(k, "NOIR_AI_KEY") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "NOIR_HOME="+home, "NOIR_AI_KEY=")
}

// Records converts endpoints into `方法\t路径\t文件:行号\tnoir` rows, deduplicated by
// (verb, path) and sorted for a stable index. An endpoint with no resolvable path is
// dropped: a placeholder from the external tool would be indistinguishable from our own.
func Records(res Result, srcRoot string) []string {
	seen := make(map[string]bool, len(res.Endpoints))
	out := make([]string, 0, len(res.Endpoints))
	for _, e := range res.Endpoints {
		path := NormalizePath(e.URL)
		if path == "" {
			continue
		}
		verb := strings.ToUpper(strings.TrimSpace(e.Method))
		if verb == "" {
			verb = "ANY"
		}
		key := verb + "\t" + path
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, fmt.Sprintf("%s\t%s\t%s\tnoir", verb, path, location(e, srcRoot)))
	}
	sort.Strings(out)
	return out
}

// NormalizePath makes the three common parameter spellings comparable so the union with
// the built-in index does not double-count the same interface.
func NormalizePath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	// Noir may keep an absolute URL when the framework declares one; routes.txt is
	// path-based, and the host is not part of the audited surface.
	if u, err := url.Parse(p); err == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
		p = u.Path
	}
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = reDjangoParam.ReplaceAllString(p, "{$1}")
	p = reRegexParam.ReplaceAllString(p, "{$1}")
	p = reColonParam.ReplaceAllString(p, "$1{$2}")
	p = reMultiSlash.ReplaceAllString(p, "/")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// location prefers the first source position Noir reports. Missing code paths still yield
// a usable row: the interface exists even when the tool cannot point at it.
func location(e Endpoint, srcRoot string) string {
	for _, cp := range e.Details.CodePaths {
		p := strings.TrimSpace(cp.Path)
		if p == "" {
			continue
		}
		p = filepath.FromSlash(p)
		if filepath.IsAbs(p) {
			if rel, err := filepath.Rel(srcRoot, p); err == nil {
				p = rel
			}
		}
		p = filepath.ToSlash(p)
		if cp.Line > 0 {
			return fmt.Sprintf("%s:%d", p, cp.Line)
		}
		return p
	}
	return "noir"
}
