// Package greptool implements the code-audit Grep tool with three hard limits
// that the upstream norma implementation does not enforce:
//
//  1. every search path must resolve inside an explicit allow-list of roots;
//  2. result output is streamed and bounded, so a broad pattern cannot make
//     ripgrep (or the pure-Go fallback) emit an unbounded stdout buffer;
//  3. a per-call timeout and the caller's context both terminate the search
//     process, instead of leaving an orphan rg/npm process behind.
//
// The tool name, input schema and normal output format intentionally match
// norma's built-in Grep tool so existing agents and DB tool overrides keep
// working unchanged.
package greptool

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// DefaultTimeout bounds one Grep call even when the enclosing agent run has
	// no wall-clock budget. Normal code searches finish in well under a second;
	// a search that reaches this limit is almost certainly too broad.
	DefaultTimeout = 30 * time.Second

	// DefaultHeadLimit is the same default as norma's Grep schema.
	DefaultHeadLimit = 250

	// MaxCollectedLines and MaxOutputBytes bound what one call may return,
	// including explicit head_limit=0 ("all") requests. They are deliberately
	// far above normal usage (250 lines is the default) while keeping memory
	// and the spilled cmd-output file small.
	MaxCollectedLines = 2000
	MaxLineBytes      = 256 << 10
	MaxOutputBytes    = 2 << 20
	// MaxGoFileBytes caps one file read by the pure-Go fallback. ripgrep is
	// streamed and does not need this, but os.ReadFile otherwise buffers the
	// whole file in the artex process.
	MaxGoFileBytes = 64 << 20
)

// Options configures a Grep tool instance. Zero values use production defaults.
type Options struct {
	AllowedRoots   []string
	Timeout        time.Duration
	ResolveRipgrep func(context.Context) string
}

type grepTool struct {
	roots     []string
	timeout   time.Duration
	resolveRG func(context.Context) string
}

// New builds the confined Grep tool. allowedRoots is the set of directories
// this tool instance may search; relative requests are resolved against the
// ToolContext working directory and must still land inside one of these roots.
// With no roots supplied, the ToolContext working directory itself is the only
// allowed root (safe default for standalone/tests).
func New(allowedRoots ...string) actool.CoreTool {
	return newTool(Options{AllowedRoots: allowedRoots})
}

func newTool(opts Options) actool.CoreTool {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	resolve := opts.ResolveRipgrep
	if resolve == nil {
		resolve = RipgrepPath
	}
	return actool.Build(actool.Spec{
		Name:        "Grep",
		Description: grepDescription,
		Schema:      grepSchema(),
		ReadOnly:    always,
		Concurrent:  always,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: (&grepTool{
			roots:     append([]string(nil), opts.AllowedRoots...),
			timeout:   timeout,
			resolveRG: resolve,
		}).run,
	})
}

func always(json.RawMessage) bool { return true }

const grepDescription = "A powerful search tool built on ripgrep\n" +
	"\n" +
	"Usage:\n" +
	"- ALWAYS use Grep for search tasks. NEVER invoke `grep` or `rg` as a Bash command. The Grep tool has been optimized for correct permissions and access.\n" +
	"- Supports full regex syntax (e.g., \"log.*Error\", \"function\\s+\\w+\")\n" +
	"- Filter files with glob parameter (e.g., \"*.js\", \"**/*.tsx\") or type parameter (e.g., \"js\", \"py\", \"rust\")\n" +
	"- Output modes: \"content\" shows matching lines, \"files_with_matches\" shows only file paths (default), \"count\" shows match counts\n" +
	"- Pattern syntax: Uses ripgrep (not grep) - literal braces need escaping (use `interface\\{\\}` to find `interface{}` in Go code)\n" +
	"- Prefer `head_limit` to avoid large result sets.\n" +
	"- Multiline matching: By default patterns match within single lines only. For cross-line patterns like `struct \\{[\\s\\S]*?field`, use `multiline: true`\n" +
	"- Searches are confined to this agent's allowed workspace roots; paths outside them are rejected. Prefer a narrow path plus glob/type filters. Each call is time-limited and its output is bounded."

func grepSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"pattern":     map[string]any{"type": "string", "description": "RE2 regular expression to search for."},
			"path":        map[string]any{"type": "string", "description": "File or directory to search. Defaults to the working directory. Must resolve inside the agent's allowed search roots."},
			"glob":        map[string]any{"type": "string", "description": "Only search files matching this glob, e.g. *.go or *.{ts,tsx}"},
			"type":        map[string]any{"type": "string", "description": "Only search a file type, e.g. go, py, js, ts, rust, java. Unknown types are treated as an extension (type:foo → *.foo)."},
			"output_mode": map[string]any{"type": "string", "description": "files_with_matches (default) | content | count"},
			"-i":          map[string]any{"type": "boolean", "description": "Case-insensitive."},
			"-n":          map[string]any{"type": "boolean", "description": "Show line numbers (content mode). Default true."},
			"-A":          map[string]any{"type": "integer", "description": "Lines of context to show after each match (content mode)."},
			"-B":          map[string]any{"type": "integer", "description": "Lines of context to show before each match (content mode)."},
			"-C":          map[string]any{"type": "integer", "description": "Lines of context before and after each match (content mode)."},
			"multiline":   map[string]any{"type": "boolean", "description": "Multiline mode: . matches newlines and patterns may span lines. Default false."},
			"head_limit":  map[string]any{"type": "integer", "description": "Limit output to the first N results (lines/files/counts). Default 250; 0 asks for all results but is still capped at the tool safety limit."},
			"offset":      map[string]any{"type": "integer", "description": "Skip the first N results before applying head_limit (paging). Default 0."},
		},
		"required": []any{"pattern"},
	}
}

type grepInput struct {
	Pattern    string `json:"pattern"`
	Path       string `json:"path"`
	Glob       string `json:"glob"`
	Type       string `json:"type"`
	OutputMode string `json:"output_mode"`
	IgnoreCase bool   `json:"-i"`
	LineNums   *bool  `json:"-n"`
	After      int    `json:"-A"`
	Before     int    `json:"-B"`
	Context    int    `json:"-C"`
	Multiline  bool   `json:"multiline"`
	HeadLimit  *int   `json:"head_limit"`
	Offset     int    `json:"offset"`
}

type grepRequest struct {
	pattern  string
	glob     string
	typ      string
	mode     string
	ignore   bool
	multi    bool
	showLine bool
	before   int
	after    int
	offset   int
	limit    int
	root     string
}

type grepOutcome struct {
	lines     []string
	more      bool
	truncated bool
	errText   string
}

type lineCollector struct {
	offset    int
	limit     int
	seen      int
	lines     []string
	bytes     int
	more      bool
	truncated bool
}

// add accepts one output line and reports whether scanning should continue.
func (c *lineCollector) add(line string) bool {
	if len(line) > MaxLineBytes {
		c.truncated = true
		return false
	}
	if c.seen < c.offset {
		c.seen++
		return true
	}
	if len(c.lines) >= c.limit {
		c.more = true
		return false
	}
	if c.bytes+len(line)+1 > MaxOutputBytes {
		c.truncated = true
		return false
	}
	c.lines = append(c.lines, line)
	c.bytes += len(line) + 1
	c.seen++
	return true
}

func (c *lineCollector) stopped() bool { return c.more || c.truncated }

func (c *lineCollector) outcome() grepOutcome {
	return grepOutcome{lines: c.lines, more: c.more, truncated: c.truncated}
}

func (t *grepTool) run(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in grepInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Result{}, err
	}
	before, after := in.Before, in.After
	if in.Context > 0 {
		before, after = in.Context, in.Context
	}
	// Match norma's behaviour: content mode shows line numbers unless -n is
	// explicitly false. Context flags only matter in content mode.
	showLines := true
	if in.LineNums != nil {
		showLines = *in.LineNums
	}
	mode := in.OutputMode
	if mode == "" {
		mode = "files_with_matches"
	}
	if mode != "files_with_matches" && mode != "content" && mode != "count" {
		return actool.Errorf(fmt.Sprintf("Error: invalid output_mode %q (want files_with_matches, content, or count)", in.OutputMode)), nil
	}

	flags := ""
	if in.IgnoreCase {
		flags += "i"
	}
	if in.Multiline {
		flags += "s"
	}
	pat := in.Pattern
	if flags != "" {
		pat = "(?" + flags + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid regex: %v", err)), nil
	}

	limit := DefaultHeadLimit
	if in.HeadLimit != nil {
		limit = *in.HeadLimit
	}
	// <=0 means "all" in norma's schema; keep accepting it but enforce the hard
	// safety cap below. Explicit limits above the cap are clamped as well.
	if limit <= 0 || limit > MaxCollectedLines {
		limit = MaxCollectedLines
	}
	offset := in.Offset
	if offset < 0 {
		offset = 0
	}

	root, roots, errText := resolveSearchTarget(tc, in.Path, t.roots)
	if errText != "" {
		return actool.Errorf(errText), nil
	}
	_ = roots

	req := grepRequest{
		pattern: in.Pattern, glob: in.Glob, typ: in.Type, mode: mode,
		ignore: in.IgnoreCase, multi: in.Multiline, showLine: showLines,
		before: before, after: after, offset: offset, limit: limit, root: root,
	}

	if ctx.Err() != nil {
		return actool.Errorf(ctxErrorText(ctx, t.timeout)), nil
	}
	if rg := t.resolveRG(ctx); rg != "" {
		if out, ok := t.runRipgrep(ctx, rg, req); ok {
			if out.errText != "" {
				return actool.Errorf(out.errText), nil
			}
			return t.format(tc, out, offset), nil
		}
		// rg failed for a real reason (exit code other than 0/1, or it could not
		// start). Fall back to the in-process scanner, exactly like norma.
		if ctx.Err() != nil {
			return actool.Errorf(ctxErrorText(ctx, t.timeout)), nil
		}
	}
	out := t.runGo(ctx, req, re)
	if out.errText != "" {
		return actool.Errorf(out.errText), nil
	}
	return t.format(tc, out, offset), nil
}

func (t *grepTool) format(tc *actool.ToolContext, out grepOutcome, offset int) actool.Result {
	var b strings.Builder
	for _, line := range out.lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if out.more {
		fmt.Fprintf(&b, "... [more result(s) may exist — page with offset=%d, narrow the pattern, or add glob/type filters] ...\n", offset+len(out.lines))
	} else if out.truncated {
		fmt.Fprintf(&b, "... [output truncated at the safety limit (%d lines / %d bytes); narrow the path, pattern, glob, or type filters] ...\n", MaxCollectedLines, MaxOutputBytes)
	}
	if b.Len() == 0 {
		return actool.Text("No matches found")
	}
	return actool.Text(actool.Capture(tc, b.String()))
}

func ctxErrorText(ctx context.Context, timeout time.Duration) string {
	if ctx.Err() == nil {
		return ""
	}
	if ctx.Err() == context.DeadlineExceeded {
		return fmt.Sprintf("Error: Grep timed out after %s; narrow the path/pattern or add glob/type filters", timeout)
	}
	return "Error: Grep cancelled"
}

type allowedRoot struct {
	abs  string
	real string
}

func resolveSearchTarget(tc *actool.ToolContext, requested string, configured []string) (string, []allowedRoot, string) {
	rawRoots := append([]string(nil), configured...)
	if len(rawRoots) == 0 && tc != nil && strings.TrimSpace(tc.WorkingDir) != "" {
		rawRoots = []string{tc.WorkingDir}
	}
	roots := make([]allowedRoot, 0, len(rawRoots))
	for _, raw := range rawRoots {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			continue
		}
		abs = filepath.Clean(abs)
		real := abs
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			real = filepath.Clean(resolved)
		}
		roots = append(roots, allowedRoot{abs: abs, real: real})
	}
	if len(roots) == 0 {
		return "", nil, "Error: no allowed search roots are available for Grep"
	}

	base := ""
	if tc != nil {
		base = strings.TrimSpace(tc.WorkingDir)
	}
	if base == "" {
		base = roots[0].abs
	}
	var target string
	if strings.TrimSpace(requested) == "" {
		target = base
	} else if filepath.IsAbs(requested) {
		target = requested
	} else {
		target = filepath.Join(base, requested)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", nil, fmt.Sprintf("Error: invalid search path: %v", err)
	}
	absTarget = filepath.Clean(absTarget)

	resolved, evalErr := filepath.EvalSymlinks(absTarget)
	if evalErr != nil {
		// A nonexistent path inside the workspace is an ordinary tool error; a
		// path outside is a policy denial. Check the lexical path first so an
		// escaped path never gets a "does not exist" hint about the host.
		if !insideAnyLexical(roots, absTarget) {
			return "", nil, outsideRootsMessage(requested, roots)
		}
		return "", nil, fmt.Sprintf("Error: path %q does not exist or cannot be accessed: %v", requested, evalErr)
	}
	resolved = filepath.Clean(resolved)
	if !insideAnyReal(roots, resolved) {
		return "", nil, outsideRootsMessage(requested, roots)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", nil, fmt.Sprintf("Error: cannot stat %q: %v", requested, err)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return "", nil, fmt.Sprintf("Error: path %q is not a regular file or directory", requested)
	}
	return resolved, roots, ""
}

func outsideRootsMessage(requested string, roots []allowedRoot) string {
	labels := make([]string, 0, len(roots))
	for _, r := range roots {
		labels = append(labels, r.real)
	}
	if strings.TrimSpace(requested) == "" {
		requested = "."
	}
	return fmt.Sprintf("Error: path %q is outside the allowed search roots for this agent (%s)", requested, strings.Join(labels, ", "))
}

func insideAnyReal(roots []allowedRoot, target string) bool {
	for _, r := range roots {
		if pathWithin(r.real, target) {
			return true
		}
	}
	return false
}

func insideAnyLexical(roots []allowedRoot, target string) bool {
	for _, r := range roots {
		if pathWithin(r.abs, target) || pathWithin(r.real, target) {
			return true
		}
	}
	return false
}

func pathWithin(root, target string) bool {
	if runtime.GOOS == "windows" {
		// Windows paths are case-insensitive; canonicalise for the prefix check
		// so a differently-cased drive/directory spelling is not falsely denied.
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
