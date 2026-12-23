package greptool

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// rgInstallTimeout bounds the one-time best-effort npm auto-install. It is
	// separate from the per-search timeout because downloading a binary is not
	// a search; the caller's context can still cancel it immediately.
	rgInstallTimeout = 2 * time.Minute
)

var (
	rgMu       sync.Mutex
	rgCached   bool
	rgResolved string
)

// RipgrepPath mirrors norma's resolver (PATH rg -> best-effort npm install of
// @vscode/ripgrep -> "" for the pure-Go fallback) but makes the install
// cancellable and bounded. NORMA_DISABLE_RIPGREP and NORMA_RIPGREP_NO_INSTALL
// keep their original meanings so existing deployments/tests behave the same.
func RipgrepPath(ctx context.Context) string {
	if os.Getenv("NORMA_DISABLE_RIPGREP") != "" {
		return ""
	}
	rgMu.Lock()
	defer rgMu.Unlock()
	if rgCached {
		return rgResolved
	}
	if p, err := exec.LookPath("rg"); err == nil {
		rgCached, rgResolved = true, p
		return p
	}
	if os.Getenv("NORMA_RIPGREP_NO_INSTALL") != "" {
		rgCached, rgResolved = true, ""
		return ""
	}
	if ctx.Err() != nil {
		return ""
	}
	p := installRipgrep(ctx)
	if p == "" && ctx.Err() != nil {
		// The caller cancelled/timed out while npm was running; do not poison
		// the cache with a failure that was caused by this one call.
		return ""
	}
	rgCached, rgResolved = true, p
	return p
}

func installRipgrep(ctx context.Context) string {
	if _, err := exec.LookPath("npm"); err != nil {
		return ""
	}
	installCtx, cancel := context.WithTimeout(ctx, rgInstallTimeout)
	defer cancel()
	cmd := exec.CommandContext(installCtx, "npm", "install", "-g", "@vscode/ripgrep")
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return ""
	}
	if p, err := exec.LookPath("rg"); err == nil {
		return p
	}
	return npmGlobalRipgrep(installCtx)
}

func npmGlobalRipgrep(ctx context.Context) string {
	rootCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(rootCtx, "npm", "root", "-g")
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	name := "rg"
	if runtime.GOOS == "windows" {
		name = "rg.exe"
	}
	p := filepath.Join(strings.TrimSpace(string(out)), "@vscode", "ripgrep", "bin", name)
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

func rgArgs(req grepRequest) []string {
	args := []string{"--color", "never"}
	if req.ignore {
		args = append(args, "-i")
	}
	if req.multi {
		args = append(args, "-U", "--multiline-dotall")
	}
	switch req.mode {
	case "files_with_matches":
		args = append(args, "-l")
	case "count":
		args = append(args, "-c")
	default: // content
		args = append(args, "--no-heading")
		if req.showLine {
			args = append(args, "-n")
		}
		if req.before > 0 {
			args = append(args, "-B", strconv.Itoa(req.before))
		}
		if req.after > 0 {
			args = append(args, "-A", strconv.Itoa(req.after))
		}
	}
	if req.glob != "" {
		args = append(args, "--glob", req.glob)
	}
	if req.typ != "" {
		if _, known := rgFileTypes[strings.ToLower(req.typ)]; known {
			args = append(args, "--type", req.typ)
		} else {
			args = append(args, "--glob", "*."+req.typ)
		}
	}
	return args
}

// runRipgrep streams stdout line by line and stops the child as soon as the
// requested page (or a hard safety cap) is full. The bool result is false only
// when the caller should fall back to the in-process scanner.
func (t *grepTool) runRipgrep(ctx context.Context, rg string, req grepRequest) (grepOutcome, bool) {
	searchCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	dir, target := req.root, "."
	if st, err := os.Stat(req.root); err == nil && !st.IsDir() {
		dir, target = filepath.Dir(req.root), filepath.Base(req.root)
	}
	args := append(rgArgs(req), "-e", req.pattern, "--", target)
	cmd := exec.CommandContext(searchCtx, rg, args...)
	cmd.Dir = dir
	// A user-level ripgrep config could re-enable --follow/--no-ignore/etc. and
	// widen the scan beyond the confined root; the agent tool uses defaults.
	cmd.Env = envWithout(os.Environ(), "RIPGREP_CONFIG_PATH")
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return grepOutcome{}, false
	}
	if err := cmd.Start(); err != nil {
		return grepOutcome{}, false
	}

	col := &lineCollector{offset: req.offset, limit: req.limit}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), MaxLineBytes)
	stoppedByUs := false
	for scanner.Scan() {
		if !col.add(scanner.Text()) {
			stoppedByUs = true
			cancel() // page/cap is full: terminate rg instead of draining stdout
			break
		}
	}
	if err := scanner.Err(); err != nil && !stoppedByUs && ctx.Err() == nil && searchCtx.Err() == nil {
		// Typically bufio.ErrTooLong: one output line exceeded MaxLineBytes.
		col.truncated = true
		stoppedByUs = true
		cancel()
	}
	waitErr := cmd.Wait()

	if stoppedByUs {
		return col.outcome(), true
	}
	if ctx.Err() != nil {
		return grepOutcome{errText: ctxErrorText(ctx, t.timeout)}, true
	}
	if searchCtx.Err() != nil {
		return grepOutcome{errText: fmt.Sprintf("Error: Grep timed out after %s; narrow the path/pattern or add glob/type filters", t.timeout)}, true
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) && ee.ExitCode() == 1 {
			return grepOutcome{}, true // rg exit 1 = no matches
		}
		return grepOutcome{}, false // real failure -> in-process fallback
	}
	return col.outcome(), true
}

func envWithout(env []string, name string) []string {
	prefix := strings.ToUpper(name) + "="
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(strings.ToUpper(entry), prefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// rgFileTypes maps ripgrep type names to globs for the pure-Go fallback and
// for deciding whether --type can be passed through verbatim.
var rgFileTypes = map[string][]string{
	"go":       {"*.go"},
	"py":       {"*.py", "*.pyi"},
	"python":   {"*.py", "*.pyi"},
	"js":       {"*.js", "*.jsx", "*.mjs", "*.cjs", "*.vue"},
	"ts":       {"*.ts", "*.tsx", "*.mts", "*.cts"},
	"rust":     {"*.rs"},
	"java":     {"*.java"},
	"kotlin":   {"*.kt", "*.kts"},
	"c":        {"*.c", "*.h"},
	"cpp":      {"*.cpp", "*.cc", "*.cxx", "*.hpp", "*.hh", "*.hxx", "*.h"},
	"cs":       {"*.cs"},
	"rb":       {"*.rb"},
	"ruby":     {"*.rb"},
	"php":      {"*.php"},
	"swift":    {"*.swift"},
	"sh":       {"*.sh", "*.bash", "*.zsh"},
	"html":     {"*.html", "*.htm"},
	"css":      {"*.css", "*.scss", "*.sass", "*.less"},
	"json":     {"*.json"},
	"yaml":     {"*.yaml", "*.yml"},
	"toml":     {"*.toml"},
	"xml":      {"*.xml"},
	"md":       {"*.md", "*.markdown"},
	"markdown": {"*.md", "*.markdown"},
	"sql":      {"*.sql"},
	"proto":    {"*.proto"},
}
