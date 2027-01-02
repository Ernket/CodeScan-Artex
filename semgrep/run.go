package semgrep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// severityRank orders findings so the cap keeps the ones worth reading. Unknown
// severities sort last rather than first: an unrecognised value must not displace a
// confirmed ERROR.
var severityRank = map[string]int{
	SeverityError:   0,
	SeverityWarning: 1,
	SeverityInfo:    2,
}

// confidenceRank breaks ties within one severity (README promises confidence is part
// of the ranking). HIGH > MEDIUM > LOW > unknown.
var confidenceRank = map[string]int{
	"HIGH":   0,
	"MEDIUM": 1,
	"LOW":    2,
}

// Scan failure sentinels. The server maps these to fixed user-facing phrases instead
// of echoing raw stderr, host paths or OS errors into task-visible fields.
var (
	ErrTimeout        = errors.New("semgrep: 扫描超时")
	ErrCanceled       = errors.New("semgrep: 扫描已取消")
	ErrParseOutput    = errors.New("semgrep: 解析扫描输出失败")
	ErrOutputRead     = errors.New("semgrep: 读取扫描输出失败")
	ErrEmptyOutput    = errors.New("semgrep: 扫描输出为空")
	ErrOutputTooLarge = errors.New("semgrep: 扫描输出过大")
)

// ExitCodeError carries a non-zero engine exit code. Error() includes a bounded
// stderr tail for server logs; the browser only receives "扫描器退出码 N".
type ExitCodeError struct {
	Code   int
	Stderr string
}

func (e *ExitCodeError) Error() string {
	if strings.TrimSpace(e.Stderr) == "" {
		return fmt.Sprintf("semgrep: 退出码 %d", e.Code)
	}
	return fmt.Sprintf("semgrep: 退出码 %d: %s", e.Code, e.Stderr)
}

// maxScanOutputBytes bounds the JSON report read back from semgrep. A report over this
// is treated as a failure rather than risking the server's memory.
const maxScanOutputBytes = 128 << 20

// stderrTail keeps at most the last max bytes of the CLI's stderr, so a runaway engine
// cannot grow the server's memory. Only a tail is useful for diagnostics anyway.
type stderrTail struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (b *stderrTail) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		b.max = 64 << 10
	}
	if len(p) >= b.max {
		b.buf = append(b.buf[:0], p[len(p)-b.max:]...)
		return len(p), nil
	}
	if over := len(b.buf) + len(p) - b.max; over > 0 {
		b.buf = append(b.buf[:0], b.buf[over:]...)
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *stderrTail) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Run scans srcRoot and returns the leads, sorted and capped.
//
// The CLI is invoked with the flags below on purpose; each one closes a specific way a
// "successful" scan can lie:
//
//	--metrics=off          no telemetry leaves the box (the platform's zero-egress rule)
//	--disable-version-check no outbound version probe on every run
//	--no-rewrite-rule-ids  keep our own rule ids, so leads can be traced to a rule file
//	--disable-nosem        a `// nosemgrep` line in the audited code must not silence itself
//	--timeout-threshold    a run where many files timed out is a failure, not a success
//	--exclude              generated dirs otherwise dominate both time and findings
func Run(ctx context.Context, srcRoot string, opt Options) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	opt = opt.withDefaults()
	runner, err := ResolveRunner(opt.Bin)
	if err != nil {
		return nil, err
	}
	// cmd.Dir is the audited source root, so a relative executable path would be
	// resolved against uploaded source rather than the server's working directory
	// (and could be hijacked by a same-named file in the upload). ResolveRunner
	// absolutises explicit paths; reject anything still relative as a backstop.
	if !filepath.IsAbs(runner.Bin) {
		return nil, fmt.Errorf("%w: 可执行文件必须是绝对路径: %s", ErrNotAvailable, runner.Bin)
	}
	if strings.TrimSpace(opt.Rules) == "" {
		return nil, errors.New("semgrep: 未指定规则目录")
	}
	// Rules may come from a user-configured directory (possibly relative to the
	// server's working directory). cmd.Dir is the audited source root, so a relative
	// --config path would otherwise be resolved against the wrong directory.
	rulesAbs, rerr := filepath.Abs(opt.Rules)
	if rerr != nil {
		return nil, fmt.Errorf("semgrep: 无法解析规则目录: %w", rerr)
	}
	opt.Rules = rulesAbs
	// srcRoot is used twice: as the path semgrep is told to scan, and as cmd.Dir. A
	// relative value is resolved against cmd.Dir itself, so "data/tasks/1/source"
	// becomes "data/tasks/1/source/data/tasks/1/source" and semgrep refuses the whole
	// run with `Invalid scanning root` (exit 2) — no leads, not even a partial set.
	// That is not a corner case: config.BaseDir() returns "." under `go run`, so every
	// dev.sh scan hit it while production (absolute exe dir) hid it. Absolutise once.
	abs, aerr := filepath.Abs(srcRoot)
	if aerr != nil {
		return nil, fmt.Errorf("semgrep: 无法解析源码目录: %w", aerr)
	}
	srcRoot = abs
	// Resolve a symlinked source root once so cmd.Dir, the scan target and the paths
	// semgrep reports all use the same spelling (Windows 8.3 short paths and symlinked
	// roots otherwise produce mismatches in relPath).
	if real, rerr := filepath.EvalSymlinks(srcRoot); rerr == nil {
		srcRoot = real
	}
	if fi, err := os.Stat(srcRoot); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("semgrep: 源码目录不可读: %s", srcRoot)
	}

	outF, err := os.CreateTemp("", "semgrep-*.json")
	if err != nil {
		return nil, err
	}
	outPath := outF.Name()
	_ = outF.Close()
	defer os.Remove(outPath)

	args := []string{
		"scan",
		"--config", opt.Rules,
		"--json", "--output", outPath,
		"--metrics=off",
		"--disable-version-check",
		"--no-rewrite-rule-ids",
		// A `// nosemgrep` comment is a self-issued exemption from the code being
		// audited. Semgrep honours it by default, which means the subject can delete
		// its own leads with one line — and a real repository often carries them from
		// someone else's CI, so the narrowing happens without malice too. Same class of
		// problem as .semgrepignore, which scanSurfaceWarnings only reports; here we can
		// actually turn it off, so we do. The finding comes back as a normal result.
		"--disable-nosem",
		"--timeout", fmt.Sprintf("%d", opt.PerFileTimeout),
		"--timeout-threshold", fmt.Sprintf("%d", opt.TimeoutThreshold),
		"--max-target-bytes", fmt.Sprintf("%d", opt.MaxTargetBytes),
		"--jobs", fmt.Sprintf("%d", opt.Jobs),
		"--quiet",
	}
	for _, ex := range opt.Exclude {
		args = append(args, "--exclude", ex)
	}
	runCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	// .env files are dotfiles and semgrep skips them outright (CI 验证的 1.157.0 与
	// 1.189+ 都没有 --hidden 开关). A repository whose only credential is in .env
	// therefore scans clean, and the agent is never told the secret was outside the
	// surface. Name them explicitly as extra targets; the generic rules' path filters
	// still decide what is eligible. The same walk also reports default-excluded dirs
	// and oversized files so a narrowed surface is never silent.
	envTargets, envWarnings := hiddenEnvTargetsWithExclude(runCtx, srcRoot, opt.MaxTargetBytes, opt.Exclude)
	// cmd.Dir is srcRoot, so pass targets relative to it: 200 absolute paths can push
	// the child command line past Windows' 32767-character limit. A total character
	// budget bounds the rest; anything dropped is reported as a coverage warning.
	envArgs, envDropped := envTargetArgs(srcRoot, envTargets)
	args = append(args, envArgs...)
	if envDropped > 0 {
		envWarnings = append(envWarnings, fmt.Sprintf(
			"为控制命令行长度，仅将 %d 个隐藏敏感文件纳入扫描面，另有 %d 个被省略，可能漏扫",
			len(envArgs), envDropped))
	}
	args = append(args, srcRoot)
	if runCtx.Err() != nil {
		return nil, scanCtxError(runCtx, opt.Timeout)
	}

	cmd := exec.CommandContext(runCtx, runner.Bin, args...)
	cmd.Env = childEnv(opt.SettingsFile)
	cmd.Dir = srcRoot
	// The CLI is pysemgrep, which forks semgrep-core (a ~220MB Rust binary that does
	// the actual work). exec.CommandContext kills only the process it started, so
	// without the two settings below a timeout leaves semgrep-core running: it keeps
	// burning CPU and, on Windows, keeps a handle on the source directory, which makes
	// the later RemoveAll (task delete / archive) fail with "being used by another
	// process". Cancel takes down the whole group; WaitDelay bounds Wait even if some
	// descendant still holds a pipe.
	configureProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessTree(cmd) }
	cmd.WaitDelay = 10 * time.Second
	var stderr stderrTail
	stderr.max = 64 << 10
	cmd.Stderr = &stderr

	started := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(started)

	// Cancellation and timeout are failures regardless of what exit code surfaced.
	if runCtx.Err() != nil {
		return nil, scanCtxError(runCtx, opt.Timeout)
	}
	// 0 = clean, 1 = findings (with --error) / non-fatal; both still leave a usable
	// JSON file. Anything else — including -1, which Go reports for a process killed
	// by a Unix signal — means no trustworthy output.
	exitCode := 0
	if runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			return nil, fmt.Errorf("semgrep: 启动扫描器失败: %w", runErr)
		}
		exitCode = ee.ExitCode()
		if !exitCodeUsable(exitCode) {
			return nil, &ExitCodeError{Code: exitCode, Stderr: tail(stderr.String(), 600)}
		}
	}

	f, oerr := openScanOutput(outPath, maxScanOutputBytes)
	if oerr != nil {
		if errors.Is(oerr, ErrEmptyOutput) || errors.Is(oerr, ErrOutputTooLarge) {
			if exitCode == 1 {
				return nil, fmt.Errorf("%w（退出码 1，stderr: %s）", oerr, tail(stderr.String(), 400))
			}
			return nil, oerr
		}
		wrapped := fmt.Errorf("%w: %v", ErrOutputRead, oerr)
		if exitCode == 1 {
			return nil, fmt.Errorf("%w（退出码 1，stderr: %s）", wrapped, tail(stderr.String(), 400))
		}
		return nil, fmt.Errorf("%w（stderr: %s）", wrapped, tail(stderr.String(), 400))
	}
	defer f.Close()
	res, perr := parseReader(srcRoot, f)
	if perr != nil {
		if exitCode == 1 {
			return nil, fmt.Errorf("%w（退出码 1，stderr: %s）", perr, tail(stderr.String(), 400))
		}
		return nil, fmt.Errorf("%w（stderr: %s）", perr, tail(stderr.String(), 400))
	}
	res.ElapsedMS = elapsed.Milliseconds()
	// Bound the --version probe by the remaining scan budget (with a small floor so a
	// scan that used nearly all of its budget still records a version, and a hard cap
	// so a hung executable cannot stall the task indefinitely).
	probeTimeout := opt.Timeout - elapsed
	if probeTimeout < versionProbeMinTimeout {
		probeTimeout = versionProbeMinTimeout
	}
	if probeTimeout > versionProbeTimeout {
		probeTimeout = versionProbeTimeout
	}
	res.Version = versionWithTimeout(ctx, runner, opt.SettingsFile, probeTimeout)
	res.RulesHash = opt.RulesHash
	if res.RulesHash == "" {
		res.RulesHash = hashDir(opt.Rules)
	}
	res.Truncated = capLeads(res, opt.MaxLeads)
	res.Warnings = append(res.Warnings, scanSurfaceWarnings(srcRoot)...)
	res.Warnings = append(res.Warnings, envWarnings...)
	res.ScannedAt = time.Now()
	return res, nil
}

// exitCodeUsable reports whether the CLI exit code still leaves a trustworthy JSON
// report: 0 = clean, 1 = findings / non-fatal. Negative codes (Unix signals) and >=2
// are failures.
func exitCodeUsable(code int) bool {
	return code == 0 || code == 1
}

func scanCtxError(ctx context.Context, timeout time.Duration) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w（%s）", ErrTimeout, timeout)
	}
	return fmt.Errorf("%w", ErrCanceled)
}

// openScanOutput opens semgrep's JSON report and rejects empty or oversized files
// before any of it is decoded into memory.
func openScanOutput(path string, limit int64) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, serr := f.Stat()
	if serr != nil {
		_ = f.Close()
		return nil, serr
	}
	if fi.Size() == 0 {
		_ = f.Close()
		return nil, ErrEmptyOutput
	}
	if limit > 0 && fi.Size() > limit {
		_ = f.Close()
		return nil, ErrOutputTooLarge
	}
	return f, nil
}

// maxHiddenEnvTargets bounds how many .env files are passed as explicit targets. A
// repository can carry thousands of them; the scan surface must stay bounded, and a
// truncation warning is written so the narrowing is visible.
const maxHiddenEnvTargets = 200

// sensitiveRootDotfiles are root-level credential dotfiles (the repository equivalents
// of ~/.npmrc, ~/.netrc, ...). Semgrep skips dotfiles, so they are named explicitly as
// targets when present; the generic rules' path filters still decide what matches.
var sensitiveRootDotfiles = []string{".npmrc", ".netrc", ".git-credentials", ".pypirc"}

// hiddenEnvTargets returns paths of `.env` / `.env.*` files under srcRoot plus existing
// root-level credential dotfiles, together with coverage warnings discovered during the
// same walk. It uses Defaults().Exclude for the directory skip list; Run passes the
// caller's effective Options.Exclude via hiddenEnvTargetsWithExclude.
//
// Semgrep does not scan dotfiles, so `.env` — where credentials most often live — is
// invisible to the rules unless passed as an explicit target. Templates (.env.example
// etc.) are skipped: they exist to hold placeholders, and the rules exclude them too.
// The walk skips the same generated directories as the scan so a 100k-file
// node_modules never turns this into a timeout of its own; seeing those directories
// (or files larger than maxTargetBytes) is recorded as a warning instead of silently
// narrowing the surface.
func hiddenEnvTargets(ctx context.Context, srcRoot string, maxTargetBytes int64) (targets []string, warnings []string) {
	return hiddenEnvTargetsWithExclude(ctx, srcRoot, maxTargetBytes, Defaults().Exclude)
}

func hiddenEnvTargetsWithExclude(ctx context.Context, srcRoot string, maxTargetBytes int64, exclude []string) (targets []string, warnings []string) {
	srcRoot = filepath.Clean(srcRoot)
	// filepath.WalkDir Lstats the root: a symlinked srcRoot is seen as a file and never
	// descended. Walk the resolved directory instead, but express returned paths under
	// the caller's srcRoot so relative conversion and callers' path arithmetic still
	// match the directory semgrep is given as cmd.Dir.
	walkRoot := srcRoot
	if real, err := filepath.EvalSymlinks(srcRoot); err == nil {
		walkRoot = real
	}
	toTargetPath := func(p string) string {
		if walkRoot == srcRoot {
			return p
		}
		rel, rerr := filepath.Rel(walkRoot, p)
		if rerr != nil {
			return p
		}
		return filepath.Join(srcRoot, rel)
	}
	// Derive the skip list from the same Options.Exclude entries the CLI receives, so
	// the walk and the scan cannot drift apart. Entries with globs or path separators
	// are left to semgrep's --exclude matching.
	skipDirs := map[string]bool{".git": true}
	for _, ex := range exclude {
		ex = strings.Trim(strings.TrimPrefix(strings.TrimSpace(filepath.ToSlash(ex)), "./"), "/")
		ex = strings.TrimPrefix(ex, "**/")
		ex = strings.TrimPrefix(ex, "*/")
		if ex == "" || strings.ContainsAny(ex, "*?[]") || strings.Contains(ex, "/") {
			continue
		}
		skipDirs[ex] = true
	}
	excluded := map[string]bool{}
	var out []string
	truncated := false
	largeFile := ""
	_ = filepath.WalkDir(walkRoot, func(p string, d fs.DirEntry, err error) error {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != walkRoot && skipDirs[d.Name()] {
				if d.Name() != ".git" { // .git has its own scanSurfaceWarnings entry
					excluded[d.Name()] = true
				}
				return filepath.SkipDir
			}
			return nil
		}
		if largeFile == "" && maxTargetBytes > 0 && d.Type().IsRegular() {
			if fi, ierr := d.Info(); ierr == nil && fi.Size() > maxTargetBytes {
				if rel, rerr := filepath.Rel(walkRoot, p); rerr == nil {
					largeFile = oneLinePath(filepath.ToSlash(rel), 400)
				} else {
					largeFile = oneLinePath(d.Name(), 400)
				}
			}
		}
		name := d.Name()
		lower := strings.ToLower(name)
		if lower != ".env" && !strings.HasPrefix(lower, ".env.") {
			return nil
		}
		if strings.HasSuffix(lower, ".example") || strings.HasSuffix(lower, ".sample") ||
			strings.HasSuffix(lower, ".template") || strings.HasSuffix(lower, ".dist") {
			return nil
		}
		if d.Type().IsRegular() {
			if len(out) >= maxHiddenEnvTargets {
				truncated = true
				return filepath.SkipAll
			}
			out = append(out, toTargetPath(p))
		}
		return nil
	})
	if ctx != nil && ctx.Err() != nil {
		return nil, nil
	}
	// Root-level credential dotfiles are hidden files too; add the ones that exist as
	// regular files. They share the same target cap so the scan surface stays bounded.
	if !truncated {
		if ents, rerr := os.ReadDir(walkRoot); rerr == nil {
			sensitive := make(map[string]bool, len(sensitiveRootDotfiles))
			for _, n := range sensitiveRootDotfiles {
				sensitive[n] = true
			}
			for _, e := range ents {
				if e.IsDir() || !e.Type().IsRegular() {
					continue
				}
				if !sensitive[strings.ToLower(e.Name())] {
					continue
				}
				if len(out) >= maxHiddenEnvTargets {
					truncated = true
					break
				}
				out = append(out, toTargetPath(filepath.Join(walkRoot, e.Name())))
			}
		}
	}
	sort.Strings(out)
	if truncated {
		warnings = append(warnings, fmt.Sprintf(
			"源码树中的隐藏敏感文件（.env 等）超过 %d 个，仅将前 %d 个纳入扫描面，其余可能漏扫",
			maxHiddenEnvTargets, maxHiddenEnvTargets))
	}
	if len(excluded) > 0 {
		names := make([]string, 0, len(excluded))
		for n := range excluded {
			names = append(names, oneLinePath(n, 200)+"/")
		}
		sort.Strings(names)
		warnings = append(warnings, fmt.Sprintf(
			"默认排除目录 %s 被跳过，若代码位于其中可能漏扫", strings.Join(names, "、")))
	}
	if largeFile != "" {
		warnings = append(warnings, fmt.Sprintf(
			"源码树中存在超过 %s 的文件（如 %s），--max-target-bytes 会跳过它们，可能漏扫",
			describeByteLimit(maxTargetBytes), largeFile))
	}
	return out, warnings
}

// envTargetArg converts an absolute hidden-file target into a path relative to srcRoot.
// cmd.Dir is srcRoot, so the relative path resolves to the same file while keeping the
// child command line short; 200 absolute paths can exceed Windows' 32767-character limit.
func envTargetArg(srcRoot, target string) (string, bool) {
	rel, err := filepath.Rel(srcRoot, target)
	if err != nil || rel == "." || escapes(rel) {
		return "", false
	}
	rel = filepath.ToSlash(rel)
	if rel == "" || rel == "." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	// A leading "-" would be parsed as a CLI flag by semgrep's argument parser.
	if strings.HasPrefix(rel, "-") {
		rel = "./" + rel
	}
	return rel, true
}

// maxEnvTargetArgBytes bounds the total characters spent on hidden-file target
// arguments. It leaves ample room under Windows' 32767-character command-line limit
// for the fixed flags and the source root.
const maxEnvTargetArgBytes = 16 << 10

// envTargetArgs converts targets to relative arguments and enforces a total character
// budget. The returned dropped count lets Run report any narrowing as a warning.
func envTargetArgs(srcRoot string, targets []string) (args []string, dropped int) {
	used := 0
	for _, t := range targets {
		rel, ok := envTargetArg(srcRoot, t)
		if !ok {
			dropped++
			continue
		}
		if used+len(rel)+1 > maxEnvTargetArgBytes {
			dropped++
			continue
		}
		used += len(rel) + 1
		args = append(args, rel)
	}
	return args, dropped
}

func describeByteLimit(n int64) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	if n >= 1<<10 && n%(1<<10) == 0 {
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d 字节", n)
}

// scanSurfaceWarnings reports ways a "completed" scan can cover less than the whole
// source tree, without touching a single file in it.
//
// Two mechanisms narrow the surface, and neither is visible in semgrep's JSON output
// (CI 验证的 1.157.0 实测不输出 ignore 类 paths.skipped), so the only way to know
// is to look on disk:
//
//   - `.semgrepignore` in the source root. Semgrep reads it automatically; a repository
//     that ships one containing `*` gets files=0 / findings=0 / exit 0 — reported here
//     as "扫描已完成，没有命中任何规则". --include cannot override it.
//   - a `.git` entry (directory or file, e.g. a worktree/submodule pointer): semgrep
//     then limits itself to files tracked by git ("Scan was limited to files tracked by
//     git"), so anything gitignored or untracked is silently outside the scan.
//
// These are warnings, not failures: the scan really did succeed, it just may have seen
// a smaller tree than the auditor assumes. The evidence tree is never modified.
func scanSurfaceWarnings(srcRoot string) []string {
	var out []string
	if fi, err := os.Stat(filepath.Join(srcRoot, ".semgrepignore")); err == nil && !fi.IsDir() {
		out = append(out, "源码根存在 .semgrepignore：其中的排除规则会被 semgrep 自动应用，"+
			"扫描面可能小于整棵源码树（被排除的文件不会被解析，也不会出现在 index/leads.txt）")
	}
	// .git can be a directory (normal checkout) or a file (worktree / submodule). Either
	// way semgrep switches to git-tracked-files mode, so untracked or gitignored content
	// silently falls outside the scan.
	if _, err := os.Stat(filepath.Join(srcRoot, ".git")); err == nil {
		out = append(out, "源码根存在 .git：semgrep 只扫描 git 跟踪的文件，"+
			"被 .gitignore 排除或未纳入版本控制的内容可能不会进入扫描面")
	}
	return out
}

// childEnv builds the environment for the CLI.
//
// Semgrep is a third-party Python program. It must not see the server's secrets —
// ARTEX_PG_DSN, LLM API keys, proxies or any other ARTEX_* variable — so instead of
// copying os.Environ() and deleting a few keys, only a minimal allowlist of variables
// the interpreter and OS runtime need is inherited. Everything else (including every
// PYTHON*, SEMGREP_* and ARTEX_* variable) is simply absent.
//
// SEMGREP_SETTINGS_FILE is set to a private file for two reasons: semgrep rewrites its
// default settings file with mkstemp+rename on every startup, which on Windows collides
// when several scans run back to back (PermissionError on ~/.semgrep/settings.yml), and
// pointing it into our cache keeps the audit host's home directory untouched.
//
// PYTHONSAFEPATH is FORCED to 1: it keeps the scan's working directory (the audited
// source root) out of sys.path, so an uploaded `json.py` cannot stand in for the stdlib
// when semgrep runs as a Python script. PYTHONUTF8 avoids GBK/CP932 decode failures on
// Windows, and PYTHONNOUSERSITE keeps host user site-packages out of the interpreter.
//
// Inherited values are REMOVED rather than shadowed. execve's envp is a plain array, so
// appending a second SEMGREP_SEND_METRICS does not override the first — glibc's getenv
// returns the earliest match, which would let a host-level `SEMGREP_SEND_METRICS=1` win
// over ours and quietly re-enable telemetry. Windows compares names case-insensitively,
// hence the fold.
func childEnv(settingsFile string) []string {
	override := map[string]string{
		"SEMGREP_SEND_METRICS":         "off",
		"NO_COLOR":                     "1",
		"SEMGREP_ENABLE_VERSION_CHECK": "0",
		"PYTHONSAFEPATH":               "1",
		// 强制 UTF-8 模式。semgrep 通常以 CPython 脚本运行，Windows 上默认按系统 ANSI
		// 代码页解码文本；中文/日文等 GBK、CP932 环境下，semgrep 读自带规则 YAML
		// （UTF-8 中文注释）会直接抛 UnicodeDecodeError，扫描一条都出不来。
		// 同时保证被审计源码里的中文路径/内容按 UTF-8 处理。
		"PYTHONUTF8":       "1",
		"PYTHONNOUSERSITE": "1",
		// 被审计源码树里的 .git/config 可以设置 core.fsmonitor（或其它 config 钩子），
		// 而 semgrep 在含 .git 的树上会调用 git ls-files；Git 随后会执行该配置指定的
		// 命令。用 GIT_CONFIG_COUNT 把 core.fsmonitor 压成 false，并屏蔽全局/系统配置，
		// 阻断源码包借 Git 配置在扫描宿主上执行命令的路径。
		"GIT_CONFIG_COUNT":    "1",
		"GIT_CONFIG_KEY_0":    "core.fsmonitor",
		"GIT_CONFIG_VALUE_0":  "false",
		"GIT_CONFIG_NOSYSTEM": "1",
		"GIT_CONFIG_GLOBAL":   os.DevNull,
		"GIT_CONFIG_SYSTEM":   os.DevNull,
		"GIT_TERMINAL_PROMPT": "0",
		// Windows 上禁止在 cwd 搜索可执行文件（搜索路径劫持）；其它平台设置无害。
		"NoDefaultCurrentDirectoryInExePath": "1",
	}
	if settingsFile != "" {
		override["SEMGREP_SETTINGS_FILE"] = settingsFile
	}
	// Minimal allowlist: only what the OS loader, PATH lookup and Python interpreter
	// need to start. HOME/USERPROFILE/TEMP/TMP are needed by Python/semgrep for caches
	// and temp files; the Windows entries are required by the loader and command shell
	// resolution. Everything else is deliberately not inherited.
	allowed := map[string]bool{
		"PATH": true, "HOME": true, "USERPROFILE": true, "HOMEDRIVE": true, "HOMEPATH": true,
		"TEMP": true, "TMP": true, "TMPDIR": true,
		"SYSTEMROOT": true, "SYSTEMDRIVE": true, "COMSPEC": true, "PATHEXT": true,
		"WINDIR": true, "LOCALAPPDATA": true, "APPDATA": true, "PROGRAMDATA": true,
		"USERNAME": true, "USER": true, "LOGNAME": true,
		"LANG": true, "LC_ALL": true, "LC_CTYPE": true, "TZ": true,
	}
	env := make([]string, 0, len(allowed)+len(override))
	seen := make(map[string]bool, len(allowed)+len(override))
	for _, kv := range os.Environ() {
		key, val, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(key)
		if !allowed[up] {
			continue
		}
		// Belt and suspenders: never let a prefix we promise to clear slip through.
		if strings.HasPrefix(up, "PYTHON") || strings.HasPrefix(up, "SEMGREP_") || strings.HasPrefix(up, "ARTEX_") {
			continue
		}
		if _, overridden := override[up]; overridden {
			continue
		}
		if seen[up] {
			continue
		}
		if up == "PATH" {
			// 空项与相对路径项会按进程 cwd（Windows 上尤其危险：cwd 就是被审计源码根）
			// 解析可执行文件，属于搜索路径劫持。只保留绝对路径项。
			val = cleanInheritedPath(val)
		}
		seen[up] = true
		env = append(env, key+"="+val)
	}
	names := make([]string, 0, len(override))
	for k := range override {
		names = append(names, k)
	}
	sort.Strings(names) // deterministic order keeps the command reproducible
	for _, k := range names {
		env = append(env, k+"="+override[k])
	}
	return env
}

// cleanInheritedPath drops empty and relative PATH entries. Relative entries would be
// resolved against cmd.Dir (the audited source root), letting an uploaded file stand in
// for a host command.
func cleanInheritedPath(p string) string {
	if p == "" {
		return ""
	}
	parts := strings.Split(p, string(os.PathListSeparator))
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		e := strings.TrimSpace(part)
		e = strings.Trim(e, `"`)
		if e == "" || !filepath.IsAbs(e) {
			continue
		}
		key := e
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	return strings.Join(out, string(os.PathListSeparator))
}

// tail returns at most the last n BYTES of s, starting at a rune boundary.
//
// The boundary matters: this string ends up in the scan's detail field, which is written
// to PostgreSQL. A cut mid-character produces invalid UTF-8, and PG rejects the UPDATE
// outright — the scan status would be lost over a truncated error message.
func tail(s string, n int) string {
	// Make the text PG-safe before it can reach a detail field: strip invalid UTF-8
	// and NUL bytes (PG rejects both outright, which would lose the scan status).
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	start := len(s) - n
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return "…" + s[start:]
}

// jsonOut mirrors the subset of semgrep's --json schema we consume.
type jsonOut struct {
	Results []jsonResult `json:"results"`
	Errors  []jsonErr    `json:"errors"`
	Paths   struct {
		// Scanned is a pointer so "paths.scanned missing" (Files unknown) is
		// distinguishable from "paths.scanned: []" (zero files parsed). Older/other
		// emitters may omit it; reporting 0 then would claim a clean scan of nothing.
		Scanned *[]string    `json:"scanned"`
		Skipped skippedPaths `json:"skipped"`
	} `json:"paths"`
}

// skippedPaths tolerates both shapes semgrep versions emit for paths.skipped:
// a list of path strings or a list of {path, reason} objects. An unexpected shape is
// ignored instead of failing the whole scan at JSON decode time.
type skippedPaths []string

func (s *skippedPaths) UnmarshalJSON(b []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		*s = nil
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		var str string
		if json.Unmarshal(item, &str) == nil {
			out = append(out, str)
			continue
		}
		var obj struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(item, &obj) == nil {
			out = append(out, obj.Path)
			continue
		}
		out = append(out, "")
	}
	*s = out
	return nil
}

type jsonErr struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Path    string `json:"path"`
}

type jsonResult struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line int `json:"line"`
	} `json:"start"`
	Extra struct {
		Message  string       `json:"message"`
		Severity string       `json:"severity"`
		Metadata leadMetadata `json:"metadata"`
	} `json:"extra"`
}

// tolerantMetadataString decodes a metadata field that is supposed to be a string but
// may arrive as a number or boolean from a hand-written or third-party rule pack.
// Strings are kept verbatim, numbers/booleans are rendered as text, and anything else
// (null, arrays, objects, malformed tokens) becomes empty. Decoding never returns an
// error, so one odd metadata value cannot fail the whole scan report.
type tolerantMetadataString string

func (t *tolerantMetadataString) UnmarshalJSON(b []byte) error {
	*t = ""
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil
	}
	switch b[0] {
	case '"':
		var s string
		if err := json.Unmarshal(b, &s); err == nil {
			*t = tolerantMetadataString(s)
		}
	case 't', 'f':
		var v bool
		if err := json.Unmarshal(b, &v); err == nil {
			*t = tolerantMetadataString(strconv.FormatBool(v))
		}
	default:
		var n json.Number
		if err := json.Unmarshal(b, &n); err == nil {
			*t = tolerantMetadataString(n.String())
		}
	}
	return nil
}

// leadMetadata is the subset of rule metadata leads.txt carries. Its UnmarshalJSON
// tolerates a non-object metadata value (null, string, array) by leaving every field
// empty instead of aborting the report decode.
type leadMetadata struct {
	Category    tolerantMetadataString `json:"category"`
	Subcategory tolerantMetadataString `json:"subcategory"`
	Confidence  tolerantMetadataString `json:"confidence"`
	Impact      tolerantMetadataString `json:"impact"`
	AuditHint   tolerantMetadataString `json:"audit-hint"`
}

func (m *leadMetadata) UnmarshalJSON(b []byte) error {
	*m = leadMetadata{}
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return nil
	}
	type plain leadMetadata
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return nil
	}
	*m = leadMetadata(p)
	return nil
}

// parse turns semgrep's JSON into leads. Split out from Run so the whole normalisation
// path is testable without the CLI.
func parse(srcRoot string, raw []byte) (*Result, error) {
	return parseReader(srcRoot, bytes.NewReader(raw))
}

// parseReader is parse over a stream, so Run can decode the report without first
// loading an arbitrarily large JSON file into memory.
func parseReader(srcRoot string, r io.Reader) (*Result, error) {
	var out jsonOut
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrParseOutput, err)
	}
	// Files = -1 means the report did not carry paths.scanned at all; renderBlock
	// prints "未提供" instead of claiming zero parsed files.
	res := &Result{BySeverity: map[string]int{}, Files: -1}
	if out.Paths.Scanned != nil {
		res.Files = len(*out.Paths.Scanned)
	}
	if len(out.Paths.Skipped) > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"semgrep 报告跳过了 %d 个路径（可能因 .semgrepignore / .gitignore 或解析限制），扫描面可能小于整棵源码树",
			len(out.Paths.Skipped)))
	}
	for _, e := range out.Errors {
		res.Errors++
		msg := strings.TrimSpace(e.Message)
		if msg == "" {
			msg = e.Type
		}
		if e.Path != "" {
			// Never put a host absolute path into INDEX.md / API: normalise to a
			// source-root-relative path, or fall back to the bare file name.
			p := relPath(srcRoot, e.Path)
			if p == "" {
				p = filepath.Base(filepath.Clean(e.Path))
				if p == "." || p == string(filepath.Separator) || p == "" {
					p = ""
				}
			}
			if p != "" {
				msg = oneLinePath(p, 400) + ": " + msg
			}
		}
		if msg != "" && len(res.ErrorDetail) < 5 {
			res.ErrorDetail = append(res.ErrorDetail, oneLine(msg, 200))
		}
	}

	seen := map[string]bool{}
	for _, r := range out.Results {
		rel := oneLinePath(relPath(srcRoot, r.Path), 400)
		if rel == "" || rel == "-" {
			continue
		}
		sev := strings.ToUpper(strings.TrimSpace(r.Extra.Severity))
		switch sev {
		case SeverityError, SeverityWarning, SeverityInfo:
		default:
			sev = SeverityWarning
		}
		ruleID := oneLine(r.CheckID, 200)
		// Same rule on the same line from two configurations is one lead, not two.
		key := ruleID + "\x00" + rel + "\x00" + fmt.Sprint(r.Start.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		res.BySeverity[sev]++
		res.Total++
		res.Leads = append(res.Leads, Lead{
			RuleID:     ruleID,
			Severity:   sev,
			RelPath:    rel,
			Line:       r.Start.Line,
			Sink:       oneLine(string(r.Extra.Metadata.Subcategory), 120),
			Confidence: oneLine(strings.ToUpper(strings.TrimSpace(string(r.Extra.Metadata.Confidence))), 40),
			Message:    oneLine(r.Extra.Message, 240),
			Hint:       oneLine(string(r.Extra.Metadata.AuditHint), 400),
		})
	}
	sortLeads(res.Leads)
	return res, nil
}

func sortLeads(leads []Lead) {
	sort.SliceStable(leads, func(i, j int) bool {
		a, b := leads[i], leads[j]
		ra, ok := severityRank[a.Severity]
		if !ok {
			ra = 99
		}
		rb, ok := severityRank[b.Severity]
		if !ok {
			rb = 99
		}
		if ra != rb {
			return ra < rb
		}
		ca, ok := confidenceRank[strings.ToUpper(strings.TrimSpace(a.Confidence))]
		if !ok {
			ca = 99
		}
		cb, ok := confidenceRank[strings.ToUpper(strings.TrimSpace(b.Confidence))]
		if !ok {
			cb = 99
		}
		if ca != cb {
			return ca < cb
		}
		if a.RelPath != b.RelPath {
			return a.RelPath < b.RelPath
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}

// capLeads keeps the top MaxLeads and reports whether anything was dropped.
func capLeads(res *Result, max int) bool {
	if max <= 0 || len(res.Leads) <= max {
		return false
	}
	res.Leads = res.Leads[:max]
	return true
}

// relPath converts a semgrep-reported path into a source-root-relative, forward-slash
// path, matching every other index list. Paths outside the root are dropped: a lead the
// agent cannot open is noise.
//
// Two shapes have to be handled, and the reason is platform-specific: on Windows
// `filepath.IsAbs("/etc/passwd")` is false (rooted, but no volume), so treating every
// non-absolute path as root-relative would let an out-of-tree finding through as if it
// were `./etc/passwd`. Hence the explicit "rooted but not absolute" rejection.
func relPath(srcRoot, p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	clean := filepath.Clean(p)
	if filepath.IsAbs(clean) {
		rel, err := filepath.Rel(filepath.Clean(srcRoot), clean)
		if err != nil || escapes(rel) {
			return ""
		}
		return filepath.ToSlash(rel)
	}
	if looksRooted(clean) {
		return ""
	}
	// A relative report path must never contain a `..` segment: the agent joins it
	// against the source root, and `../../etc/passwd` would escape the evidence tree.
	if hasDotDotSegment(p) || hasDotDotSegment(clean) || escapes(clean) {
		return ""
	}
	return filepath.ToSlash(clean)
}

func hasDotDotSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func escapes(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(rel)
}

// looksRooted reports whether a path is anchored at a filesystem root even though this
// OS does not consider it absolute (e.g. "/etc/passwd" on Windows).
func looksRooted(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || filepath.VolumeName(p) != ""
}

// oneLine collapses whitespace so a TSV record can never be torn by an embedded tab or
// newline coming from rule metadata, and bounds the length to max RUNES.
//
// max is a rune budget on purpose. It used to be a byte budget, which for these mostly
// Chinese strings means ~133 characters at 400 bytes — and it silently cut the tail of
// audit.php.request-to-sink's hint, i.e. exactly the "how to disprove it" sentence the
// column exists for. A budget expressed in the unit the reader perceives ("400
// characters") also cannot be gamed by the language a rule happens to be written in.
func oneLine(s string, max int) string {
	s = stripInvisibleRunes(strings.TrimSpace(s))
	// Map every C0 control character (including tab, CR, LF and NUL) to a space so a
	// TSV record can never be torn or carry PG-rejected bytes.
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if fields := strings.Fields(s); len(fields) > 1 {
		s = strings.Join(fields, " ")
	} else if len(fields) == 1 {
		s = fields[0]
	} else {
		s = ""
	}
	if max > 0 && utf8.RuneCountInString(s) > max {
		s = cutRunes(s, max) + "…"
	}
	return s
}

// oneLinePath is oneLine for filesystem paths: it strips invisible/bidi runes and
// replaces control characters with spaces, but preserves ordinary (including repeated)
// spaces so a real path like `a  b.go` is not silently rewritten into a different file.
func oneLinePath(s string, max int) string {
	s = stripInvisibleRunes(strings.TrimSpace(s))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if max > 0 && utf8.RuneCountInString(s) > max {
		s = cutRunes(s, max) + "…"
	}
	return s
}

// stripInvisibleRunes removes Unicode bidirectional controls, zero-width characters and
// the BOM. Rule metadata or a crafted path could otherwise visually reorder a TSV/INDEX
// line or smuggle invisible characters into the agent's view.
func stripInvisibleRunes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0x202A && r <= 0x202E, // LRE RLE PDF LRO RLO
			r >= 0x2066 && r <= 0x2069, // LRI RLI FSI PDI
			r >= 0x200B && r <= 0x200D, // ZWSP ZWNJ ZWJ
			r >= 0x200E && r <= 0x200F, // LRM RLM
			r == 0xFEFF:                // BOM / ZWNBSP
			return -1
		}
		return r
	}, s)
}

// cutRunes truncates to max runes, so the result is always valid UTF-8.
//
// Rule messages and hints are mostly Chinese (3 bytes per rune): a byte-based cut lands
// mid-character roughly 2 out of 3 times and the orphaned bytes then ride into the TSV
// file and the JSON API, where they render as U+FFFD in the UI.
func cutRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}
