package semgrep

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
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
	opt = opt.withDefaults()
	runner, err := ResolveRunner(opt.Bin)
	if err != nil {
		return nil, err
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
	// .env files are dotfiles and semgrep skips them outright (and 1.189 has no --hidden
	// flag). A repository whose only credential is in .env therefore scans clean, and
	// the agent is never told the secret was outside the surface. Name them explicitly
	// as extra targets; the generic rules' path filters still decide what is eligible.
	args = append(args, hiddenEnvTargets(srcRoot)...)
	args = append(args, srcRoot)

	runCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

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
	var stderr strings.Builder
	cmd.Stderr = &stderr

	started := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(started)

	if runCtx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("semgrep: 扫描超时（%s）", opt.Timeout)
	}
	// 0 = clean, 1 = findings (with --error) / non-fatal; both still leave a usable
	// JSON file. Anything else means no trustworthy output.
	if runErr != nil {
		var ee *exec.ExitError
		if !errors.As(runErr, &ee) {
			return nil, runErr
		}
		if code := ee.ExitCode(); code > 1 {
			return nil, fmt.Errorf("semgrep: 退出码 %d: %s", code, tail(stderr.String(), 600))
		}
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("semgrep: 读取结果失败: %w（stderr: %s）", err, tail(stderr.String(), 400))
	}
	res, err := parse(srcRoot, raw)
	if err != nil {
		return nil, err
	}
	res.ElapsedMS = elapsed.Milliseconds()
	res.Version = Version(ctx, runner)
	res.RulesHash = opt.RulesHash
	if res.RulesHash == "" {
		res.RulesHash = hashDir(opt.Rules)
	}
	res.Truncated = capLeads(res, opt.MaxLeads)
	res.Warnings = scanSurfaceWarnings(srcRoot)
	res.ScannedAt = time.Now()
	return res, nil
}

// scanSurfaceWarnings reports ways a "completed" scan can cover less than the whole
// source tree, without touching a single file in it.
//
// Two mechanisms narrow the surface, and neither is visible in semgrep's JSON output
// (1.189.0 does not emit paths.skipped for ignore-based skips), so the only way to know
// is to look on disk:
//
//   - `.semgrepignore` in the source root. Semgrep reads it automatically; a repository
//     that ships one containing `*` gets files=0 / findings=0 / exit 0 — reported here
//     as "扫描已完成，没有命中任何规则". --include cannot override it.
//   - a `.git` directory plus `.gitignore`: semgrep then limits itself to files tracked
//     by git ("Scan was limited to files tracked by git"), so anything gitignored is
//     silently outside the scan.
//
// These are warnings, not failures: the scan really did succeed, it just may have seen
// a smaller tree than the auditor assumes. The evidence tree is never modified.
// hiddenEnvTargets returns absolute paths of `.env` / `.env.*` files under srcRoot.
//
// Semgrep does not scan dotfiles, so `.env` — where credentials most often live — is
// invisible to the rules unless passed as an explicit target. Templates (.env.example
// etc.) are skipped: they exist to hold placeholders, and the rules exclude them too.
// The walk skips the same generated directories as the scan so a 100k-file
// node_modules never turns this into a timeout of its own.
func hiddenEnvTargets(srcRoot string) []string {
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true,
		"target": true, "out": true, ".next": true, "__pycache__": true,
		".venv": true, "venv": true,
	}
	var out []string
	_ = filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != srcRoot && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if name != ".env" && !strings.HasPrefix(name, ".env.") {
			return nil
		}
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".example") || strings.HasSuffix(lower, ".sample") ||
			strings.HasSuffix(lower, ".template") || strings.HasSuffix(lower, ".dist") {
			return nil
		}
		if d.Type().IsRegular() {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func scanSurfaceWarnings(srcRoot string) []string {
	var out []string
	if fi, err := os.Stat(filepath.Join(srcRoot, ".semgrepignore")); err == nil && !fi.IsDir() {
		out = append(out, "源码根存在 .semgrepignore：其中的排除规则会被 semgrep 自动应用，"+
			"扫描面可能小于整棵源码树（被排除的文件不会被解析，也不会出现在 index/leads.txt）")
	}
	gitDir := filepath.Join(srcRoot, ".git")
	if fi, err := os.Stat(gitDir); err == nil && fi.IsDir() {
		if gi, gerr := os.Stat(filepath.Join(srcRoot, ".gitignore")); gerr == nil && !gi.IsDir() {
			out = append(out, "源码根是 git 仓库且带 .gitignore：semgrep 只扫描 git 跟踪的文件，"+
				"被 .gitignore 排除的内容不会进入扫描面")
		}
	}
	return out
}

// childEnv builds the environment for the CLI.
//
// SEMGREP_SETTINGS_FILE is set to a private file for two reasons: semgrep rewrites its
// default settings file with mkstemp+rename on every startup, which on Windows collides
// when several scans run back to back (PermissionError on ~/.semgrep/settings.yml), and
// pointing it into our cache keeps the audit host's home directory untouched.
//
// PYTHON* variables are always dropped. Semgrep is installed and configured by the
// user (typically as a Python console script), and it inherits the host's environment:
// a stray PYTHONHOME points its interpreter at a different Python installation entirely
// (it fails to start), while PYTHONPATH would inject the host's packages into the scan.
// PYTHONSAFEPATH is the one PYTHON* variable we FORCE instead of drop: it keeps the
// scan's working directory (the audited source root) out of sys.path, so an uploaded
// `json.py` cannot stand in for the stdlib when semgrep runs as a Python script.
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
		"PYTHONUTF8": "1",
	}
	if settingsFile != "" {
		override["SEMGREP_SETTINGS_FILE"] = settingsFile
	}
	alwaysDrop := map[string]bool{
		"PYTHONHOME": true, "PYTHONPATH": true,
		"PYTHONEXECUTABLE": true, "PYTHONSTARTUP": true,
	}
	env := make([]string, 0, len(os.Environ())+len(override))
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(key)
		if alwaysDrop[up] {
			continue
		}
		if _, drop := override[up]; drop {
			continue
		}
		env = append(env, kv)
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

// tail returns at most the last n BYTES of s, starting at a rune boundary.
//
// The boundary matters: this string ends up in the scan's detail field, which is written
// to PostgreSQL. A cut mid-character produces invalid UTF-8, and PG rejects the UPDATE
// outright — the scan status would be lost over a truncated error message.
func tail(s string, n int) string {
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
		Scanned []string `json:"scanned"`
	} `json:"paths"`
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
		Message  string `json:"message"`
		Severity string `json:"severity"`
		Metadata struct {
			Category    string `json:"category"`
			Subcategory string `json:"subcategory"`
			Confidence  string `json:"confidence"`
			AuditHint   string `json:"audit-hint"`
		} `json:"metadata"`
	} `json:"extra"`
}

// parse turns semgrep's JSON into leads. Split out from Run so the whole normalisation
// path is testable without the CLI.
func parse(srcRoot string, raw []byte) (*Result, error) {
	var out jsonOut
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("semgrep: 解析 JSON 失败: %w", err)
	}
	res := &Result{BySeverity: map[string]int{}, Files: len(out.Paths.Scanned)}
	for _, e := range out.Errors {
		res.Errors++
		msg := strings.TrimSpace(e.Message)
		if msg == "" {
			msg = e.Type
		}
		if e.Path != "" {
			msg = e.Path + ": " + msg
		}
		if msg != "" && len(res.ErrorDetail) < 5 {
			res.ErrorDetail = append(res.ErrorDetail, oneLine(msg, 200))
		}
	}

	seen := map[string]bool{}
	for _, r := range out.Results {
		rel := relPath(srcRoot, r.Path)
		if rel == "" {
			continue
		}
		sev := strings.ToUpper(strings.TrimSpace(r.Extra.Severity))
		switch sev {
		case SeverityError, SeverityWarning, SeverityInfo:
		default:
			sev = SeverityWarning
		}
		// Same rule on the same line from two configurations is one lead, not two.
		key := r.CheckID + "\x00" + rel + "\x00" + fmt.Sprint(r.Start.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		res.BySeverity[sev]++
		res.Total++
		res.Leads = append(res.Leads, Lead{
			RuleID:     r.CheckID,
			Severity:   sev,
			RelPath:    rel,
			Line:       r.Start.Line,
			Sink:       r.Extra.Metadata.Subcategory,
			Confidence: strings.ToUpper(strings.TrimSpace(r.Extra.Metadata.Confidence)),
			Message:    oneLine(r.Extra.Message, 240),
			Hint:       oneLine(r.Extra.Metadata.AuditHint, 400),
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
	return filepath.ToSlash(clean)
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
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	if fields := strings.Fields(s); len(fields) > 1 {
		s = strings.Join(fields, " ")
	}
	if max > 0 && utf8.RuneCountInString(s) > max {
		s = cutRunes(s, max) + "…"
	}
	return s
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
