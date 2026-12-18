// Package semgrep runs the Semgrep CLI over an audited source tree and turns its
// JSON output into a ranked list of "leads".
//
// What this package is NOT: a scanner integration that produces conclusions. A lead
// is a candidate surface — the same contract srcindex already established for
// routes.txt / auth.txt / sinks.txt. It carries a file:line the agent can jump to and
// a rule-specific hint telling it what to look at in order to DISPROVE the finding.
//
// Why it exists next to srcindex: srcindex matches regexes line by line, so it cannot
// see a call spread over several lines, cannot tell a constant from a request
// parameter, and knows nothing about taint. Semgrep parses the source and tracks
// single-function dataflow, which is exactly the gap.
//
// The two DO coexist on disk, and that is deliberate: srcindex stays a pure function
// with no knowledge of this package, so a failed scan still leaves the regex sink list
// as a fallback. The de-duplication is declared instead of enforced — the INDEX.md block
// written by PatchIndexMD tells the agent that when the same file:line appears in both
// index/sinks.txt and index/leads.txt, leads.txt wins and the line is verified ONCE
// (sinks.txt is a subset: "a dangerous call" vs "a dangerous call + a tainted source").
//
// Everything here is offline by construction: the rules are compiled into the binary,
// the CLI is invoked with --metrics=off, and no rule is ever fetched from a registry.
package semgrep

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed rules/*.yml
var rulesFS embed.FS

// Output layout, mirroring srcindex so the agent reads one directory, not two.
const (
	// DirName is the machine part of the index, under sourceref/.
	DirName = "index"
	// LeadsFile is the TSV the agent greps. Kept tab-separated like every other
	// index list so one Grep pattern works across all of them.
	LeadsFile = "leads.txt"
	// IndexFile is the document the agent reads first (written by srcindex).
	IndexFile = "INDEX.md"
)

// Severity values, ordered from most to least urgent. Semgrep emits exactly these
// three strings.
const (
	SeverityError   = "ERROR"
	SeverityWarning = "WARNING"
	SeverityInfo    = "INFO"
)

// Lead is one candidate the scanner wants a human (or an agent) to look at.
//
// There is deliberately no EndLine: leads.txt records exactly one coordinate per lead
// (`path:line`), every reader parses that shape, and the prompts tell the agent to jump
// there with Grep. A field that parse() fills and WriteLeads drops would reach the API as
// "always absent" and cost a reader a debugging session (it did once — see the audit note
// of 2026-12-13). Adding it back means changing the TSV format AND the prompt contract.
type Lead struct {
	RuleID     string `json:"rule"`
	Severity   string `json:"severity"`
	RelPath    string `json:"path"`
	Line       int    `json:"line"`
	Sink       string `json:"sink,omitempty"`       // rule metadata subcategory
	Confidence string `json:"confidence,omitempty"` // rule metadata confidence
	Message    string `json:"message,omitempty"`
	Hint       string `json:"hint,omitempty"` // how to disprove it — the part that matters
}

// Result is one scan's outcome. It is deliberately honest about everything that was
// cut: a caller that reports "400 leads" without saying "of 1200" is lying to the
// agent about how much of the surface it has seen.
type Result struct {
	Leads       []Lead         `json:"leads"`
	Total       int            `json:"total"`       // findings before the cap
	BySeverity  map[string]int `json:"by_severity"` // counts before the cap
	Files       int            `json:"files"`       // targets semgrep actually parsed
	Errors      int            `json:"errors"`      // semgrep-level errors (parse failures etc.)
	Version     string         `json:"version"`
	RulesHash   string         `json:"rules_hash"`
	Truncated   bool           `json:"truncated"`
	ElapsedMS   int64          `json:"elapsed_ms"`
	ErrorDetail []string       `json:"error_detail,omitempty"`
	// Warnings records ways this scan's coverage may be narrower than "the whole
	// source tree" — a repository-supplied ignore file, a .git that limits semgrep to
	// tracked files. They are reported, never acted on: source/ is immutable evidence
	// and deleting the ignore file would be tampering.
	Warnings []string `json:"warnings,omitempty"`
	// ScannedAt is when the CLI finished, written into INDEX.md next to the counts so
	// the agent can tell "this lead set is from the run I just triggered" from "this is
	// yesterday's set and the rescan failed".
	ScannedAt time.Time `json:"scanned_at,omitempty"`
}

// Options bounds one scan. Every zero value falls back to Defaults(), so a caller can
// pass Options{} and still get the production behaviour.
type Options struct {
	// Bin is the configured engine selector (semgrep.bin / ARTEX_SEMGREP_BIN / the
	// settings-page override): an executable path, a directory containing semgrep(.exe),
	// or a bare command name such as "semgrep" resolved through PATH. Empty means no
	// engine is configured; Run fails with ErrNotAvailable instead of auto-detecting one.
	Bin   string
	Rules string // directory holding the .yml rule packs (see PrepareRules)
	// RulesHash is the digest reported with the scan. PrepareRules returns it next to
	// the directory; leave it empty and Run hashes the directory itself (correct for
	// an externally mounted rule pack too).
	RulesHash string
	// Timeout caps the whole run. Scanning a monorepo is minutes, not seconds, so
	// this is generous — but it must exist: the alternative is a task-create request
	// that never returns.
	Timeout time.Duration
	// PerFileTimeout is passed to semgrep's --timeout. A single pathological file
	// must not eat the whole budget.
	PerFileTimeout int
	// TimeoutThreshold is semgrep's --timeout-threshold: how many timed-out files are
	// tolerated before the whole run is declared failed. Without it a "successful"
	// scan can silently be a half-scan.
	TimeoutThreshold int
	Jobs             int
	MaxTargetBytes   int64
	MaxLeads         int    // hard cap on leads kept (sorted by severity first)
	SettingsFile     string // SEMGREP_SETTINGS_FILE; "" = let semgrep use its default
	Exclude          []string
}

// Defaults returns the production bounds.
//
// MaxLeads is the important number. Measured cost of verifying one lead is roughly one
// Read plus one judgement (~2–4k tokens), so 400 leads is already ~1.5M tokens of
// agent budget. Raising this does not make the audit better; it makes the agent spend
// its context on the scanner instead of on the system.
func Defaults() Options {
	return Options{
		Timeout:          10 * time.Minute,
		PerFileTimeout:   300,
		TimeoutThreshold: 3,
		Jobs:             4,
		MaxTargetBytes:   2 << 20, // 2 MiB per file
		MaxLeads:         400,
		Exclude: []string{
			"node_modules", "vendor", ".git", "dist", "build", "target",
			"out", ".next", "__pycache__", ".venv", "venv",
		},
	}
}

func (o Options) withDefaults() Options {
	d := Defaults()
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	if o.PerFileTimeout <= 0 {
		o.PerFileTimeout = d.PerFileTimeout
	}
	if o.TimeoutThreshold <= 0 {
		o.TimeoutThreshold = d.TimeoutThreshold
	}
	if o.Jobs <= 0 {
		o.Jobs = d.Jobs
	}
	if o.MaxTargetBytes <= 0 {
		o.MaxTargetBytes = d.MaxTargetBytes
	}
	if o.MaxLeads <= 0 {
		o.MaxLeads = d.MaxLeads
	}
	if len(o.Exclude) == 0 {
		o.Exclude = d.Exclude
	}
	// 单个文件的超时不能吃掉整场预算：--timeout-threshold 允许 3 个文件超时，3×300s 已经
	// 超过默认的 600s 总预算——「允许少量超时」的扫描反而会被外层 context 掐死，拿不到任何
	// 结果。按 threshold+1 均分总预算，留一份给正常文件。
	if maxPerFile := int((o.Timeout / time.Duration(o.TimeoutThreshold+1)) / time.Second); maxPerFile > 0 && o.PerFileTimeout > maxPerFile {
		o.PerFileTimeout = maxPerFile
	}
	return o
}

// ErrNotAvailable means no semgrep engine is configured, or the configured executable
// cannot be found. Callers treat it as a configuration state, never as a task failure.
var ErrNotAvailable = errors.New("semgrep: 未配置或找不到可执行文件")

// Runner is one resolved way to invoke the engine.
//
// Semgrep is an external tool the user installs and configures explicitly (like OWASP
// Noir): nothing is bundled, so there is no interpreter/bootstrap to carry around. The
// struct keeps Run and Version on one code path and leaves room for future launcher
// shapes, but today it only names the executable.
type Runner struct {
	Bin string // executable to start
}

// executableInDir looks for the semgrep launcher inside a user-configured directory.
// Besides the directory itself, the common Python environment layouts are accepted:
// a venv root ("<venv>/Scripts/semgrep.exe" on Windows, "<venv>/bin/semgrep" on Unix)
// and the pip console-script directory itself.
func executableInDir(dir string) (string, bool) {
	dirs := []string{dir}
	if filepath.Base(dir) != "Scripts" && filepath.Base(dir) != "bin" {
		dirs = append(dirs, filepath.Join(dir, "Scripts"), filepath.Join(dir, "bin"))
	}
	for _, d := range dirs {
		for _, name := range []string{"semgrep.exe", "semgrep"} {
			p := filepath.Join(d, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, true
			}
		}
	}
	return "", false
}

// ResolveBinary turns a configured selector into an executable path:
//
//   - an existing file is used as-is;
//   - a directory is searched for semgrep.exe / semgrep (and the venv Scripts/ or bin/
//     layouts), mirroring how Noir accepts either the binary or its directory;
//   - a bare command name ("semgrep") is looked up on PATH — only because the user
//     configured it explicitly.
//
// Empty stays empty (disabled). A value that resolves to nothing is returned unchanged,
// so callers can report the exact path/name that failed instead of "not found".
func ResolveBinary(bin string) string {
	b := strings.TrimSpace(bin)
	if b == "" {
		return ""
	}
	// A bare command name ("semgrep") is checked against PATH first. This matters when
	// the working directory happens to contain a directory with the same name (the
	// source checkout has semgrep/ at its root): Stat would otherwise mistake that
	// directory for the configured selector and never consult PATH.
	bare := filepath.VolumeName(b) == "" && filepath.Base(b) == b &&
		!strings.ContainsAny(b, `/\`)
	if bare {
		if p, err := exec.LookPath(b); err == nil {
			return p
		}
	}
	if fi, err := os.Stat(b); err == nil {
		if !fi.IsDir() {
			return b
		}
		if p, ok := executableInDir(b); ok {
			return p
		}
		return b
	}
	if !bare {
		if p, err := exec.LookPath(b); err == nil {
			return p
		}
	}
	return b
}

// ResolveRunner picks the engine to use.
//
// There is deliberately NO fallback: semgrep is not bundled and is never auto-detected
// on PATH. Only an explicitly configured Bin (config.json / ARTEX_SEMGREP_BIN / the
// system-settings override) enables the feature. Empty Bin or a configured value that
// cannot be resolved is an error — callers skip the scan and report the configuration
// state instead of silently running an engine the user never asked for.
func ResolveRunner(bin string) (Runner, error) {
	b := strings.TrimSpace(bin)
	if b == "" {
		return Runner{}, fmt.Errorf("%w：未配置（请安装 Semgrep 后在系统设置或 semgrep.bin / ARTEX_SEMGREP_BIN 中指定）", ErrNotAvailable)
	}
	resolved := ResolveBinary(b)
	fi, err := os.Stat(resolved)
	if err != nil || fi.IsDir() {
		return Runner{}, fmt.Errorf("%w: %s", ErrNotAvailable, b)
	}
	return Runner{Bin: resolved}, nil
}

// Available reports whether the configured engine resolves to an executable, and hands
// back nothing else. The server only calls it with a non-empty configured value: an
// empty value means the feature is not enabled, not that the host forgot to install it.
func Available(bin string) error {
	_, err := ResolveRunner(bin)
	return err
}

// Version asks the engine for its version. Best effort: an unparseable version is
// not a reason to abandon a scan, but it IS a reason to stop trusting
// reproducibility, so the string is recorded with the run.
func Version(ctx context.Context, r Runner) string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.Bin, "--version")
	cmd.Env = childEnv("")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// PrepareRules writes the embedded rule packs into cacheRoot/<hash>/ and returns that
// directory plus the content hash.
//
// Rules are extracted rather than referenced in place because the binary must stay
// self-contained (the platform ships as a single executable) and because semgrep's
// --config needs a real path. The hash is the reproducibility anchor: it goes into the
// scan record, so "which rules produced this lead set" is answerable months later.
//
// The directory is built in a temp dir and renamed into place. That is not style: two
// scans starting together would otherwise both write cacheRoot/<hash>/*.yml, and semgrep
// reading a half-written pack reports a rule error rather than failing — the rule would
// just silently stop matching. A rename that loses the race means the winner's copy is
// already complete, which is exactly what we want.
func PrepareRules(cacheRoot string) (dir, hash string, err error) {
	files, names, err := embeddedRules()
	if err != nil {
		return "", "", err
	}
	hash = hashFiles(files, names)

	dir = filepath.Join(cacheRoot, hash)
	if ok, _ := hasRuleFiles(dir); ok {
		return dir, hash, nil
	}
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return "", "", err
	}
	tmp, err := os.MkdirTemp(cacheRoot, ".rules-*")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(tmp) // no-op once the rename succeeded
	for _, n := range names {
		if werr := os.WriteFile(filepath.Join(tmp, n), files[n], 0o644); werr != nil {
			return "", "", werr
		}
	}
	if rerr := os.Rename(tmp, dir); rerr != nil {
		// Lost the race (or a stale dir is in the way). Use whatever is there only if
		// it actually holds a rule pack; otherwise surface the original error.
		if ok, _ := hasRuleFiles(dir); ok {
			return dir, hash, nil
		}
		return "", "", rerr
	}
	return dir, hash, nil
}

func hasRuleFiles(dir string) (bool, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	n := 0
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yml") {
			n++
		}
	}
	return n > 0, nil
}

// InspectRulesDir validates a user-maintained rule directory and returns its absolute
// path plus a digest of every rule file under it.
//
// A user rules directory replaces the embedded rule packs when semgrep.rules_dir /
// ARTEX_SEMGREP_RULES_DIR / the system-settings override is configured. The directory
// is read in place on every scan (never copied into the binary), so editing, adding or
// removing .yml / .yaml files takes effect on the next scan without a rebuild. Nested
// subdirectories are included; other files are ignored.
//
// Validation is strict: a missing path, a non-directory, or a directory without any
// .yml/.yaml file is an error. The server records that as a failed scan instead of
// silently falling back to the built-in rules the user asked to replace.
func InspectRulesDir(dir string) (absDir, hash string, err error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return "", "", errors.New("semgrep: 未指定规则目录")
	}
	abs, aerr := filepath.Abs(dir)
	if aerr != nil {
		return "", "", fmt.Errorf("semgrep: 无法解析规则目录 %q: %w", dir, aerr)
	}
	// Resolve a symlinked root so filepath.WalkDir (which does not follow symlinks)
	// still descends into it; nested symlink directories are left alone.
	if real, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		abs = real
	}
	fi, serr := os.Stat(abs)
	if serr != nil {
		if os.IsNotExist(serr) {
			return "", "", fmt.Errorf("semgrep: 规则目录不存在：%s", abs)
		}
		return "", "", fmt.Errorf("semgrep: 无法读取规则目录 %s: %w", abs, serr)
	}
	if !fi.IsDir() {
		return "", "", fmt.Errorf("semgrep: 配置的规则路径不是目录：%s", abs)
	}

	files := map[string][]byte{}
	var names []string
	walkErr := filepath.WalkDir(abs, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			if p != abs && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		rel, rerr := filepath.Rel(abs, p)
		if rerr != nil {
			return rerr
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		name := filepath.ToSlash(rel)
		files[name] = b
		names = append(names, name)
		return nil
	})
	if walkErr != nil {
		return "", "", fmt.Errorf("semgrep: 读取规则目录 %s 失败: %w", abs, walkErr)
	}
	if len(names) == 0 {
		return "", "", fmt.Errorf("semgrep: 规则目录中没有 .yml / .yaml 规则文件：%s", abs)
	}
	sort.Strings(names)
	return abs, hashFiles(files, names), nil
}

// hashDir digests the rule files of an arbitrary rules directory. Used when a caller
// supplies its own rule pack instead of using the embedded one, so the scan still
// records which rule contents produced the lead set.
func hashDir(dir string) string {
	_, hash, err := InspectRulesDir(dir)
	if err != nil {
		return ""
	}
	return hash
}

// RulesHash returns the digest of the embedded rule packs without touching disk.
func RulesHash() string {
	files, names, err := embeddedRules()
	if err != nil {
		return ""
	}
	return hashFiles(files, names)
}

// embeddedRules loads the .yml packs compiled into the binary.
func embeddedRules() (map[string][]byte, []string, error) {
	entries, err := rulesFS.ReadDir("rules")
	if err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, rerr := rulesFS.ReadFile("rules/" + e.Name())
		if rerr != nil {
			return nil, nil, rerr
		}
		files[e.Name()] = b
		names = append(names, e.Name())
	}
	if len(files) == 0 {
		return nil, nil, errors.New("semgrep: 规则包为空")
	}
	sort.Strings(names)
	return files, names, nil
}

// hashFiles digests rule contents over a sorted name list, so the value does not
// depend on ReadDir order.
func hashFiles(files map[string][]byte, names []string) string {
	h := sha256.New()
	for _, n := range names {
		h.Write([]byte(n))
		h.Write([]byte{0})
		h.Write(files[n])
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
