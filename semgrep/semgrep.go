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
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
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
			if isExecutableFile(p) {
				return p, true
			}
		}
	}
	return "", false
}

// isExecutableFile reports whether p is a usable engine executable: a regular file,
// and on Unix it must carry at least one execute bit. Directories, FIFOs, sockets and
// devices are rejected so a typo cannot turn into a hang or a confusing exec error.
func isExecutableFile(p string) bool {
	fi, err := os.Stat(p)
	if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode()&0o111 == 0 {
		return false
	}
	return true
}

func isBareCommandName(b string) bool {
	return filepath.VolumeName(b) == "" && filepath.Base(b) == b && !strings.ContainsAny(b, `/\`)
}

// resolveBinary resolves a selector and reports whether it actually resolved to a
// candidate path. Bare command names are resolved ONLY through PATH; a miss never
// falls back to the process working directory (a checkout with a `semgrep/` dir or
// file must not silently become the configured engine). Explicit paths (containing a
// separator or drive letter) are stat'ed directly.
func resolveBinary(bin string) (resolved string, ok bool) {
	b := strings.TrimSpace(bin)
	if b == "" {
		return "", false
	}
	if isBareCommandName(b) {
		if p, err := exec.LookPath(b); err == nil {
			if abs, aerr := filepath.Abs(p); aerr == nil {
				p = abs
			}
			return p, true
		}
		return b, false
	}
	// An explicit path (or directory) must be absolute: cmd.Dir during a scan is the
	// audited source root, so a relative value would resolve against uploaded source
	// and could be hijacked by a same-named file in the archive.
	abs, aerr := filepath.Abs(b)
	if aerr != nil {
		return b, false
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return abs, false
	}
	if !fi.IsDir() {
		return abs, true
	}
	if p, found := executableInDir(abs); found {
		if a, e := filepath.Abs(p); e == nil {
			p = a
		}
		return p, true
	}
	return abs, false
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
	p, _ := resolveBinary(bin)
	return p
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
	resolved, ok := resolveBinary(b)
	if !ok || !isExecutableFile(resolved) {
		return Runner{}, fmt.Errorf("%w: %s", ErrNotAvailable, b)
	}
	if !filepath.IsAbs(resolved) {
		return Runner{}, fmt.Errorf("%w: 可执行文件必须是绝对路径: %s", ErrNotAvailable, resolved)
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

// versionCache remembers --version output keyed by executable path + mtime + size, so
// a long-lived server does not start an extra Python process for every scan. A changed
// binary (upgrade) misses the cache automatically. Recent failures are cached too (with
// a short TTL) so a broken or hanging executable does not cost a timeout on every scan;
// a changed binary or an expired TTL lets a transient error recover.
const (
	versionProbeTimeout    = 10 * time.Second
	versionProbeMinTimeout = 2 * time.Second
	versionFailureTTL      = 5 * time.Minute
)

type versionCacheEntry struct {
	modTime  int64
	size     int64
	version  string
	failedAt int64 // unix nano; non-zero marks a recent failed probe
}

var versionCache struct {
	mu      sync.Mutex
	entries map[string]versionCacheEntry
}

func lookupVersionCache(bin string) (versionCacheEntry, bool) {
	fi, err := os.Stat(bin)
	if err != nil {
		return versionCacheEntry{}, false
	}
	versionCache.mu.Lock()
	defer versionCache.mu.Unlock()
	e, ok := versionCache.entries[bin]
	if !ok || e.modTime != fi.ModTime().UnixNano() || e.size != fi.Size() {
		return versionCacheEntry{}, false
	}
	return e, true
}

func cachedVersion(bin string) (string, bool) {
	e, ok := lookupVersionCache(bin)
	if !ok || e.version == "" {
		return "", false
	}
	return e.version, true
}

func versionProbeSuppressed(bin string) bool {
	e, ok := lookupVersionCache(bin)
	if !ok || e.failedAt == 0 {
		return false
	}
	return time.Since(time.Unix(0, e.failedAt)) < versionFailureTTL
}

func storeVersionEntry(bin, version string, failedAt int64) {
	fi, err := os.Stat(bin)
	if err != nil {
		return
	}
	versionCache.mu.Lock()
	if versionCache.entries == nil {
		versionCache.entries = map[string]versionCacheEntry{}
	}
	if len(versionCache.entries) >= 64 {
		versionCache.entries = map[string]versionCacheEntry{}
	}
	versionCache.entries[bin] = versionCacheEntry{
		modTime:  fi.ModTime().UnixNano(),
		size:     fi.Size(),
		version:  version,
		failedAt: failedAt,
	}
	versionCache.mu.Unlock()
}

func storeVersion(bin, version string) {
	version = strings.TrimSpace(version)
	if version == "" {
		return
	}
	storeVersionEntry(bin, version, 0)
}

func storeVersionFailure(bin string) {
	storeVersionEntry(bin, "", time.Now().UnixNano())
}

// Version asks the engine for its version. Best effort: an unparseable version is
// not a reason to abandon a scan, but it IS a reason to stop trusting
// reproducibility, so the string is recorded with the run.
//
// The probe uses its own short timeout detached from the scan context: Run calls this
// after the scan, and a scan that consumed almost all of its budget would otherwise
// leave the child with a near-zero deadline and record an empty version for a good run.
// settingsFile is passed through to childEnv for the same private-settings guarantee as
// the scan itself.
// maxVersionOutputBytes caps how much of `semgrep --version` stdout is read. A broken
// or hostile executable must not be able to make the server buffer unbounded output.
const maxVersionOutputBytes = 4 << 10

// limitedOutput keeps at most max bytes of stdout and discards the rest without
// failing the child's writes.
type limitedOutput struct {
	buf strings.Builder
	max int
}

func (l *limitedOutput) Write(p []byte) (int, error) {
	if l.max <= 0 {
		l.max = maxVersionOutputBytes
	}
	if rem := l.max - l.buf.Len(); rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedOutput) String() string { return l.buf.String() }

func Version(ctx context.Context, r Runner, settingsFile string) string {
	return versionWithTimeout(ctx, r, settingsFile, versionProbeTimeout)
}

// versionWithTimeout is Version with an explicit probe budget, so Run can bound the
// probe by the scan's remaining time.
func versionWithTimeout(ctx context.Context, r Runner, settingsFile string, timeout time.Duration) string {
	if v, ok := cachedVersion(r.Bin); ok {
		return v
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// A canceled (shutdown/delete) scan should not delay teardown waiting on --version;
	// a DeadlineExceeded scan that still succeeded should detach and record the version.
	if errors.Is(ctx.Err(), context.Canceled) {
		return ""
	}
	if versionProbeSuppressed(r.Bin) {
		return ""
	}
	if timeout <= 0 || timeout > versionProbeTimeout {
		timeout = versionProbeTimeout
	}
	base := context.WithoutCancel(ctx)
	vctx, cancel := context.WithTimeout(base, timeout)
	defer cancel()
	cmd := exec.CommandContext(vctx, r.Bin, "--version")
	cmd.Env = childEnv(settingsFile)
	configureProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessTree(cmd) }
	cmd.WaitDelay = 2 * time.Second
	var out limitedOutput
	out.max = maxVersionOutputBytes
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		storeVersionFailure(r.Bin)
		return ""
	}
	v := strings.TrimSpace(out.String())
	if v == "" {
		storeVersionFailure(r.Bin)
		return ""
	}
	storeVersion(r.Bin, v)
	return v
}

// CachedVersion returns the previously probed version for bin when the executable file
// is unchanged (same path, mtime and size). Unlike Version it never starts a process, so
// cheap reuse decisions can compare engine versions without paying for a probe.
func CachedVersion(bin string) (string, bool) {
	r, err := ResolveRunner(bin)
	if err != nil {
		return "", false
	}
	return cachedVersion(r.Bin)
}

// maxRuleFileBytes caps one user-supplied rule file. A multi-megabyte YAML file is
// either a mistake or an attempt to make every scan re-read a huge blob; 4 MiB is far
// above any real Semgrep rule pack.
const maxRuleFileBytes = 4 << 20

// maxRuleFiles and maxRuleTotalBytes bound the whole user rule directory, so a huge
// tree of tiny rules or a handful of near-limit files cannot make every scan spend
// unbounded time parsing YAML.
const (
	maxRuleFiles      = 500
	maxRuleTotalBytes = 32 << 20
)

// prepareRulesMu serializes cache validation/extraction inside this process. Cross-
// process races are still handled by the re-check after rename, but in-process
// serialization avoids one scan deleting a cache directory another just populated.
var prepareRulesMu sync.Mutex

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
//
// A cache directory is reused only when its .yml names and contents still match the
// embedded packs exactly. Checking "at least one .yml exists" let a truncated, corrupted
// or partially-deleted cache survive forever and silently scan with fewer rules; a
// mismatch now triggers a clean re-extraction.
func PrepareRules(cacheRoot string) (dir, hash string, err error) {
	files, names, err := embeddedRules()
	if err != nil {
		return "", "", err
	}
	hash = hashFiles(files, names)

	dir = filepath.Join(cacheRoot, hash)
	prepareRulesMu.Lock()
	defer prepareRulesMu.Unlock()
	if validRuleCache(dir, names, hash) {
		return dir, hash, nil
	}
	if err := os.MkdirAll(cacheRoot, 0o755); err != nil {
		return "", "", err
	}
	// A stale/corrupt cache directory is in the way of the rename (and may be what
	// semgrep would read if we gave up). Move it aside under a unique name before
	// removing it, so a concurrent process that is already reading the old cache never
	// observes files disappearing one by one; if a concurrent process populated a valid
	// one meanwhile, the re-check below still accepts it.
	if _, statErr := os.Lstat(dir); statErr == nil {
		if rerr := removeStaleRuleCache(dir); rerr != nil {
			if validRuleCache(dir, names, hash) {
				return dir, hash, nil
			}
			return "", "", rerr
		}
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
		// Lost the race (or another process put a cache dir in the way). Use it only if
		// it actually holds the complete expected pack; otherwise surface the error.
		if validRuleCache(dir, names, hash) {
			return dir, hash, nil
		}
		return "", "", rerr
	}
	return dir, hash, nil
}

// removeStaleRuleCache moves dir to a unique sibling name and then deletes it. Moving
// first means a concurrent scanner reading the old cache keeps seeing a complete (if
// stale) directory instead of a half-deleted one; the leftover temp name is removed in
// the background of this call. If the rename itself fails (e.g. a reader holds a file
// open on Windows), fall back to RemoveAll.
func removeStaleRuleCache(dir string) error {
	parent := filepath.Dir(dir)
	placeholder, err := os.MkdirTemp(parent, ".rules-stale-*")
	if err != nil {
		return os.RemoveAll(dir)
	}
	// os.Rename needs the destination not to exist; the placeholder only reserved a
	// unique name.
	if rerr := os.Remove(placeholder); rerr != nil {
		return os.RemoveAll(dir)
	}
	if rerr := os.Rename(dir, placeholder); rerr != nil {
		return os.RemoveAll(dir)
	}
	// The stale tree is out of the way; deleting it is best-effort (a concurrent
	// scanner may still hold a file open on Windows, and that must not block the new
	// extraction).
	_ = os.RemoveAll(placeholder)
	return nil
}

// validRuleCache verifies that dir contains exactly the expected .yml rule files and
// that their combined content hash matches hash. Any missing, extra, non-regular or
// modified rule file makes the cache unusable so PrepareRules re-extracts it.
func validRuleCache(dir string, names []string, hash string) bool {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	cached := make(map[string][]byte, len(names))
	gotNames := make([]string, 0, len(names))
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, lerr := os.Lstat(p)
		if lerr != nil || !fi.Mode().IsRegular() || fi.Size() > maxRuleFileBytes {
			return false
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return false
		}
		cached[e.Name()] = b
		gotNames = append(gotNames, e.Name())
	}
	if len(gotNames) != len(names) {
		return false
	}
	sort.Strings(gotNames)
	for i := range names {
		if gotNames[i] != names[i] {
			return false
		}
	}
	return hashFiles(cached, gotNames) == hash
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
	var totalBytes int64
	walkErr := filepath.WalkDir(abs, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(abs, p)
		if rerr != nil {
			return rerr
		}
		name := filepath.ToSlash(rel)
		// Symlinks are rejected consistently for directories and rule files: a symlink
		// directory would otherwise be silently skipped (WalkDir does not follow it)
		// while a symlink .yml was rejected, giving two different outcomes for the same
		// trick. Rejecting both keeps the rule surface exactly what is in this tree.
		if d.Type()&os.ModeSymlink != 0 {
			if fi, serr := os.Stat(p); serr == nil && fi.IsDir() {
				return fmt.Errorf("semgrep: 规则目录包含符号链接目录，已拒绝：%s", name)
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if ext == ".yml" || ext == ".yaml" {
				return fmt.Errorf("semgrep: 规则文件不是普通文件（符号链接）：%s", name)
			}
			return fmt.Errorf("semgrep: 规则目录包含符号链接文件，已拒绝：%s", name)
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
		if len(names) >= maxRuleFiles {
			return fmt.Errorf("semgrep: 规则文件数量超过上限 %d（遇到 %s）", maxRuleFiles, name)
		}
		// Lstat (not Stat) lets us reject FIFOs, sockets, devices and symlinks: reading
		// a FIFO blocks forever and a symlink could point outside the rules directory.
		// Only regular files are accepted.
		fi, lerr := os.Lstat(p)
		if lerr != nil {
			return lerr
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("semgrep: 规则文件不是普通文件：%s", name)
		}
		if fi.Size() > maxRuleFileBytes {
			return fmt.Errorf("semgrep: 规则文件过大：%s（%d 字节，上限 %d MiB）", name, fi.Size(), maxRuleFileBytes>>20)
		}
		if totalBytes+fi.Size() > maxRuleTotalBytes {
			return fmt.Errorf("semgrep: 规则文件总大小超过上限 %d MiB（%s，当前累计 %d 字节）",
				maxRuleTotalBytes>>20, name, totalBytes)
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		totalBytes += int64(len(b))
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
	// Basic structural validation: every file must be a valid Semgrep rule document with
	// at least one rule, each carrying an id and the metadata columns leads.txt depends
	// on. A typo or truncated YAML otherwise becomes a semgrep "rule error" that is easy
	// to miss while the scan silently matches nothing.
	for _, n := range names {
		if verr := validateRuleFile(n, files[n]); verr != nil {
			return "", "", verr
		}
	}
	return abs, hashFiles(files, names), nil
}

// ruleMetadataFields are the metadata keys validated as string scalars. subcategory,
// confidence and audit-hint are required; category and impact are optional but must
// still be strings when present (a number/boolean there is a rule-authoring mistake
// that would otherwise silently decode as text in leads.txt).
var ruleMetadataFields = []string{"category", "subcategory", "confidence", "impact", "audit-hint"}

func yamlDeref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func yamlMapValue(m *yaml.Node, key string) *yaml.Node {
	m = yamlDeref(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := yamlDeref(m.Content[i])
		if k != nil && k.Value == key {
			return yamlDeref(m.Content[i+1])
		}
	}
	return nil
}

func validateRuleFile(name string, b []byte) error {
	if strings.TrimSpace(string(b)) == "" {
		return fmt.Errorf("semgrep: 规则文件为空：%s", name)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("semgrep: 规则文件 %s 不是合法 YAML: %v", name, err)
	}
	root := &doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) == 0 {
			return fmt.Errorf("semgrep: 规则文件 %s 未定义任何规则（缺少 rules 列表）", name)
		}
		root = yamlDeref(root.Content[0])
	}
	rulesNode := yamlMapValue(root, "rules")
	if rulesNode == nil || rulesNode.Kind != yaml.SequenceNode || len(rulesNode.Content) == 0 {
		return fmt.Errorf("semgrep: 规则文件 %s 未定义任何规则（缺少 rules 列表）", name)
	}
	for i, rn := range rulesNode.Content {
		rn = yamlDeref(rn)
		if rn == nil || rn.Kind != yaml.MappingNode {
			return fmt.Errorf("semgrep: 规则文件 %s 第 %d 条规则格式错误（应为映射）", name, i+1)
		}
		idNode := yamlMapValue(rn, "id")
		id := ""
		if idNode != nil && !(idNode.Kind == yaml.ScalarNode && idNode.Tag == "!!null") {
			if idNode.Kind != yaml.ScalarNode || idNode.Tag != "!!str" {
				return fmt.Errorf("semgrep: 规则文件 %s 第 %d 条规则的 id 必须是字符串标量（当前类型 %s）", name, i+1, idNode.Tag)
			}
			id = strings.TrimSpace(idNode.Value)
		}
		if id == "" {
			return fmt.Errorf("semgrep: 规则文件 %s 第 %d 条规则缺少 id", name, i+1)
		}
		metaNode := yamlMapValue(rn, "metadata")
		if metaNode != nil && metaNode.Kind == yaml.ScalarNode && metaNode.Tag == "!!null" {
			metaNode = nil
		}
		if metaNode != nil && metaNode.Kind != yaml.MappingNode {
			return fmt.Errorf("semgrep: 规则文件 %s 规则 %s 的 metadata 必须是映射", name, id)
		}
		values := map[string]string{}
		for _, field := range ruleMetadataFields {
			n := yamlMapValue(metaNode, field)
			if n == nil {
				continue
			}
			if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
				continue
			}
			if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
				got := n.Tag
				if n.Kind != yaml.ScalarNode {
					got = "非标量"
				}
				return fmt.Errorf("semgrep: 规则文件 %s 规则 %s 的 metadata.%s 必须是字符串标量（当前类型 %s）",
					name, id, field, got)
			}
			values[field] = n.Value
		}
		var missing []string
		for _, field := range []string{"subcategory", "confidence", "audit-hint"} {
			if strings.TrimSpace(values[field]) == "" {
				missing = append(missing, field)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("semgrep: 规则 %s 缺少必填 metadata：%s", id, strings.Join(missing, "/"))
		}
	}
	return nil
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
