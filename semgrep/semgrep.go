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
	// Bin is the CONFIGURED engine selector (semgrep.bin / ARTEX_SEMGREP_BIN), passed
	// through verbatim: "" means "pretend the caller set nothing", so ResolveRunner
	// still gets to try the bundled runtime and then PATH.
	//
	// Never pass a path that ResolveRunner already produced — that skips the bundled
	// runtime's Args/Env (see Available).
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

// ErrNotAvailable means no semgrep engine was found. Callers treat it as
// "feature off", never as a task failure.
var ErrNotAvailable = errors.New("semgrep: 未找到可执行文件")

// Runner is one fully-resolved way to invoke the engine: the executable, plus the
// fixed arguments and environment it needs.
//
// It exists because a release package can ship its own CPython + semgrep runtime
// (see semgrep/bundle/), and that interpreter cannot be started the way a normal
// `semgrep` binary is: `python -m semgrep` prints a deprecation notice and exits 2,
// so the entry point has to be reached through `-c`. Keeping the distinction in a
// struct means Run/Version stay one code path for all three shapes.
type Runner struct {
	Bin  string   // executable to start
	Args []string // arguments that must precede the scan flags
	Env  []string // extra environment for this runner (KEY=VALUE)
}

// bundledRoot is the directory a release package puts the runtime in, next to the
// executable. build.sh --release fills it; a plain `go build` never has it.
const bundledRoot = "semgrep"

// pyBootstrap starts pysemgrep from the bundled runtime.
//
// sys.path.insert covers the case where the wheels were extracted outside the
// interpreter's own site-packages, and the win32 branches cover pywin32: its
// layout (win32/, win32/lib, pywin32_system32/) is normally wired up by a .pth
// file, which is only processed for real site directories. Adding the DLL
// directory is what makes `import win32api` resolve pywintypes3xx.dll — without
// it semgrep fails to import its own cli module on Windows.
//
// The `-P` flag that precedes `-c` in Runner.Args is a security boundary, not a
// style choice: CPython puts the CURRENT WORKING DIRECTORY at sys.path[0] for `-c`,
// and Run sets that working directory to the audited source root. Without -P, a
// `json.py` / `subprocess.py` / `tempfile.py` shipped in the uploaded archive wins
// over the stdlib and executes inside the scan process (which inherits the
// platform's environment, DB DSN included). -P (3.11+) omits the unsafe path;
// PYTHONSAFEPATH=1 in childEnv is the same declaration for the PATH-installed CLI.
const pyBootstrap = `import os, sys
root = os.environ.get("ARTEX_SEMGREP_SITE", "")
if root:
    sys.path.insert(0, root)
    if os.name == "nt":
        for sub in ("win32", os.path.join("win32", "lib")):
            p = os.path.join(root, sub)
            if os.path.isdir(p):
                sys.path.insert(0, p)
        dll = os.path.join(root, "pywin32_system32")
        if os.path.isdir(dll):
            try:
                os.add_dll_directory(dll)
            except (AttributeError, OSError):
                pass
from semgrep.console_scripts.pysemgrep import main
sys.exit(main())`

// executablePath is a seam for tests: they point it at a staged package tree
// instead of the real test binary, which lives in a temp dir.
var executablePath = os.Executable

// ResolveRunner picks the engine to use.
//
// Precedence: explicit Bin (config / ARTEX_SEMGREP_BIN) > the runtime shipped in
// the package next to the executable > "semgrep" on PATH. An explicit Bin that
// does not exist is an error rather than a silent fallback: someone who configured
// a path wants to know it is wrong.
func ResolveRunner(bin string) (Runner, error) {
	if b := strings.TrimSpace(bin); b != "" {
		if p, err := exec.LookPath(b); err == nil {
			return Runner{Bin: p}, nil
		}
		if fi, err := os.Stat(b); err == nil && !fi.IsDir() {
			return Runner{Bin: b}, nil
		}
		return Runner{}, fmt.Errorf("%w: %s", ErrNotAvailable, b)
	}
	if exe, err := executablePath(); err == nil {
		if r, ok := bundledRunnerAt(filepath.Dir(exe)); ok {
			return r, nil
		}
	}
	p, err := exec.LookPath("semgrep")
	if err != nil {
		return Runner{}, ErrNotAvailable
	}
	return Runner{Bin: p}, nil
}

// Available reports whether an engine can be resolved, and hands back nothing else.
//
// It deliberately returns no path. This used to be Resolve() and returned the
// executable; the scan path then passed that value straight back into Run's
// Options.Bin, which re-resolved it with ResolveRunner and therefore dropped the
// bundled runtime's `-P -c <bootstrap>` and ARTEX_SEMGREP_SITE. The bundled CPython
// was left to start as `python.exe scan ...`, exited 2 on every task, and the release
// package (the shape build.sh ships by default) produced zero leads forever. Nothing
// failed loudly because the integration tests pass no Bin at all and land on the PATH
// install. Returning only an error removes the value a caller could feed back.
func Available(bin string) error {
	_, err := ResolveRunner(bin)
	return err
}

// bundledRunnerAt reports whether exeDir holds a complete bundled runtime.
//
// Layout written by build.sh (per target platform):
//
//	<exeDir>/semgrep/python/            CPython (python-build-standalone)
//	<exeDir>/semgrep/python/bin|Lib/    interpreter + site-packages
//
// The site-packages directory is globbed instead of hardcoded so bumping the
// bundled Python minor version does not require a code change.
func bundledRunnerAt(exeDir string) (Runner, bool) {
	root := filepath.Join(exeDir, bundledRoot)
	interp := filepath.Join(root, "python", "bin", "python3")

	var sites []string
	if runtime.GOOS == "windows" {
		interp = filepath.Join(root, "python", "python.exe")
		sites = []string{filepath.Join(root, "python", "Lib", "site-packages")}
	} else {
		matches, _ := filepath.Glob(filepath.Join(root, "python", "lib", "python3.*", "site-packages"))
		sites = matches
	}

	if fi, err := os.Stat(interp); err != nil || fi.IsDir() {
		return Runner{}, false
	}
	site := ""
	for _, s := range sites {
		if fi, err := os.Stat(s); err == nil && fi.IsDir() {
			site = s
			break
		}
	}
	if site == "" {
		return Runner{}, false
	}
	return Runner{
		Bin:  interp,
		Args: []string{"-P", "-c", pyBootstrap},
		Env:  []string{"ARTEX_SEMGREP_SITE=" + site},
	}, true
}

// Version asks the engine for its version. Best effort: an unparseable version is
// not a reason to abandon a scan, but it IS a reason to stop trusting
// reproducibility, so the string is recorded with the run.
func Version(ctx context.Context, r Runner) string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := append(append([]string{}, r.Args...), "--version")
	cmd := exec.CommandContext(ctx, r.Bin, args...)
	cmd.Env = childEnv("", r.Env)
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

// hashDir digests the .yml files of an arbitrary rules directory. Used when a caller
// mounts its own rule pack instead of using the embedded one, so the scan still records
// which rule contents produced the lead set.
func hashDir(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	files := map[string][]byte{}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		files[e.Name()] = b
		names = append(names, e.Name())
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return hashFiles(files, names)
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
