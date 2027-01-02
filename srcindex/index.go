// Package srcindex builds a cheap, deterministic map of an audited source tree.
//
// Why it exists: the platform's whole audit loop is "LLM + Read/Glob/Grep", so
// nothing in the process knows how many interfaces the code actually has. That has
// two consequences the prompt cannot fix:
//
//  1. Coverage is self-reported. The coverage denominator is accumulated from what
//     the agent itself registered (insert_assets -> task_scope), so a missed
//     controller shrinks the numerator AND the denominator: the percentage keeps
//     looking healthy while interfaces are silently never looked at.
//  2. Every worker starts from `LS ../source` and re-discovers the tree by hand.
//
// This package produces a CANDIDATE SURFACE, not ground truth: regex heuristics
// over annotated entrypoints, authorization markers and dangerous sinks, each with
// a file:line the agent can jump to and verify. False positives are acceptable
// (they cost one Grep); missing the map entirely is what costs coverage.
//
// Output mirrors the deps/ protocol the agents already read:
//
//	source/INDEX.md            human/agent-facing summary
//	source/index/files.txt     <relpath>\t<loc>\t<lang>
//	source/index/modules.txt   <module>\t<files>\t<loc>
//	source/index/routes.txt    <method>\t<path>\t<relpath>:<line>\t<framework>
//	source/index/auth.txt      <kind>\t<marker>\t<relpath>:<line>
//	source/index/sinks.txt     <sink>\t<relpath>:<line>\t<code>
//
// All paths are relative to the source root and use forward slashes.
package srcindex

import (
	"bufio"
	"errors"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Options bounds the work so indexing a huge monorepo cannot stall task creation.
type Options struct {
	MaxFiles          int           // hard cap on files read (0 = default)
	MaxFileBytes      int64         // per-file read cap; larger files are skipped (0 = default)
	MaxEntriesPerList int           // cap per output list (0 = default)
	MaxLineLen        int           // scanner buffer for a single line (0 = default)
	Deadline          time.Duration // wall-clock budget for the whole pass (0 = default)
	MaxLines          int           // total scanned lines across all files (0 = default)

	// ExternalRoutes are optional rows produced by a second recognizer (OWASP Noir), already
	// in routes.txt column form. They are merged before Stats/INDEX.md are written so the
	// denominator describes ONE map. Deduplication is by (verb, path): the two engines
	// describe the same interface with different parameter syntax, so a raw append would
	// inflate routes_expected and make 100% unreachable.
	ExternalRoutes []string
	// ExternalNote is shown in INDEX.md (e.g. "Noir：识别 42 条" or a failure reason).
	// Empty means the external pass was not configured.
	ExternalNote string
	// ExternalFingerprint identifies the external tool/binary. Stored in INDEX.md so a
	// tool upgrade or a path change invalidates the cached index instead of silently
	// keeping rows from the old binary.
	ExternalFingerprint string
}

// Defaults returns the production caps.
//
// These are hard bounds, not wishes: the pass runs SYNCHRONOUSLY inside the task
// create/launch request path (server.EnsureSourceIndex), and measurement put a single
// regex-heavy line at ~190µs, so 200k lines ≈ 33s. A deadline plus a line budget is what
// keeps "create a task" from turning into "wait for a monorepo scan".
func Defaults() Options {
	return Options{
		MaxFiles:          20000,
		MaxFileBytes:      2 << 20, // 2 MiB
		MaxEntriesPerList: 5000,
		MaxLineLen:        1 << 20, // 1 MiB single line: minified JS is one long line
		Deadline:          30 * time.Second,
		MaxLines:          2_000_000,
	}
}

// Stats reports what the pass actually did, so the caller can log it and so
// INDEX.md can be honest about truncation.
type Stats struct {
	Files   int // files indexed
	Skipped int // skipped: binary / not source / oversize
	LOC     int
	Routes  int // rows written to routes.txt (evidence, one per declaration)
	// RoutesExpected is the reconciliation denominator: distinct (verb, path) interfaces,
	// excluding mount points and rows whose path could not be resolved.
	RoutesExpected int
	// RoutesComplete says RoutesExpected is the WHOLE route surface this pass could see,
	// not merely a lower bound. Cleared by any truncation that can hide a route: the
	// per-list cap, the file/line/deadline budgets, an oversize file, or an overlong line
	// that stopped a file early. Excluded dependency directories (vendor/node_modules/
	// build output) do NOT clear it — dropping them is the point, they are not audited
	// source.
	//
	// Why it matters: routes_expected is the coverage gate's denominator. A truncated pass
	// yields a SMALLER denominator, so registered/expected reaches 100% while whole
	// controllers were never indexed — the exact false pass this package exists to
	// prevent. Callers must present an incomplete denominator as "≥", never as truth.
	RoutesComplete bool
	Auths          int
	Sinks          int
	TooLong        int      // files whose scan stopped at an overlong line (tail unscanned)
	Truncated      []string // human-readable truncation notes, empty when nothing was cut
	// SourceFingerprint identifies the tree this index was built from, so a later call can
	// tell "same source, reuse it" from "source was replaced, rebuild". Empty when it could
	// not be computed — callers must then fall back to the old reuse-always behaviour.
	SourceFingerprint string
	// ExcludedDirs lists directories that were skipped wholesale, so a reader knows
	// exactly where the map has holes instead of reading "not listed" as "not there".
	ExcludedDirs []string
	// ExternalRoutes is how many rows the optional second recognizer actually added after
	// deduplication. ExternalNote/ExternalFingerprint are carried through to INDEX.md.
	ExternalRoutes      int
	ExternalNote        string
	ExternalFingerprint string
}

// DirName is the subdirectory (under the source root) that holds the machine part
// of the index. IndexFile is the document agents read first.
const (
	DirName   = "index"
	IndexFile = "INDEX.md"
)

// Index walks srcRoot and writes the index under outDir (passed explicitly so the
// caller decides whether it lands inside the source tree or beside it).
func Index(srcRoot, outDir string, opt Options) (*Stats, error) {
	if srcRoot == "" {
		return nil, errors.New("srcindex: empty source root")
	}
	info, err := os.Stat(srcRoot)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("srcindex: %s is not a directory", srcRoot)
	}
	def := Defaults()
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = def.MaxFiles
	}
	if opt.MaxFileBytes <= 0 {
		opt.MaxFileBytes = def.MaxFileBytes
	}
	if opt.MaxEntriesPerList <= 0 {
		opt.MaxEntriesPerList = def.MaxEntriesPerList
	}
	if opt.MaxLineLen <= 0 {
		opt.MaxLineLen = def.MaxLineLen
	}
	if opt.Deadline <= 0 {
		opt.Deadline = def.Deadline
	}
	if opt.MaxLines <= 0 {
		opt.MaxLines = def.MaxLines
	}

	w := newCollector(opt.MaxEntriesPerList)
	st := &Stats{}
	// The fingerprint is computed in its own stat-only pass, NOT during the walk below: the
	// walk stops at the file/line budget, so a fingerprint taken from it would be a partial
	// count that never matches a later full walk — and the index would be rebuilt on every
	// single launch.
	if fp, ferr := Fingerprint(srcRoot); ferr == nil {
		st.SourceFingerprint = fp
	}
	budget := &scanBudget{deadline: time.Now().Add(opt.Deadline), maxLines: opt.MaxLines}

	walkErr := filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// Unreadable entry: skip it rather than aborting the whole pass.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if budget.exhausted() {
			w.note(budget.stopReason())
			return fs.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			if p == srcRoot {
				return nil
			}
			rel, rerr := filepath.Rel(srcRoot, p)
			if rerr != nil {
				return fs.SkipDir
			}
			rel = filepath.ToSlash(rel)
			if excludedDir(rel, name) {
				// "地图有洞"必须是可见的：被整棵跳过的目录记进清单，否则 agent 会把
				// "清单里没有" 读成 "代码里没有"。
				w.noteDir(rel)
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			// Symlinks/junctions/devices: never followed (WalkDir does not follow, and
			// this keeps the count honest instead of silently ignoring them).
			st.Skipped++
			return nil
		}
		if st.Files >= opt.MaxFiles {
			w.note(truncFiles)
			st.Skipped++
			return nil
		}
		rel, rerr := filepath.Rel(srcRoot, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		lang := languageOf(name)
		if lang == "" {
			st.Skipped++
			return nil
		}
		if fi, ferr := d.Info(); ferr == nil && fi.Size() > opt.MaxFileBytes {
			st.Skipped++
			w.note(truncBig)
			return nil
		}
		if err := indexFile(p, rel, lang, opt, st, w, budget); err != nil {
			st.Skipped++
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	// Merge the optional second recognizer before the stats and INDEX.md are computed: the
	// artifact must contain one route map, not a baseline map plus an unmerged side file
	// nobody reads. Dedup is by (verb, path) because the engines spell parameters
	// differently (`:id` vs `{id}` vs `<int:pk>`); appending raw rows would inflate
	// routes_expected and make 100% unreachable.
	st.ExternalRoutes = mergeExternal(w, opt.ExternalRoutes)
	st.ExternalNote = opt.ExternalNote
	st.ExternalFingerprint = opt.ExternalFingerprint

	st.Routes = len(w.routes)
	st.RoutesExpected = ExpectedRoutes(w.routes)
	st.RoutesComplete = w.routesComplete()
	st.Auths = len(w.auths)
	st.Sinks = len(w.sinks)
	st.Truncated = w.truncatedNotes()
	st.ExcludedDirs = w.dirs

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	idxDir := filepath.Join(outDir, DirName)
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		return nil, err
	}
	if err := writeLines(filepath.Join(idxDir, "files.txt"), w.files); err != nil {
		return nil, err
	}
	if err := writeLines(filepath.Join(idxDir, "modules.txt"), w.modules()); err != nil {
		return nil, err
	}
	if err := writeLines(filepath.Join(idxDir, "routes.txt"), w.routes); err != nil {
		return nil, err
	}
	if err := writeLines(filepath.Join(idxDir, "auth.txt"), w.auths); err != nil {
		return nil, err
	}
	if err := writeLines(filepath.Join(idxDir, "sinks.txt"), w.sinks); err != nil {
		return nil, err
	}
	indexPath := filepath.Join(outDir, IndexFile)
	md := renderIndexMD(st)
	// INDEX.md is shared: srcindex owns the map, semgrep appends a delimited leads
	// block. A rebuild must carry that block forward, otherwise the block vanishes
	// while leads.txt stays on disk — the agent then never learns the leads exist.
	if old, rerr := os.ReadFile(indexPath); rerr == nil {
		md = preserveSemgrepBlock(md, string(old))
	}
	if err := writeFileAtomic(indexPath, []byte(md), 0o644); err != nil {
		return nil, err
	}
	return st, nil
}

// Markers of the block owned by package semgrep (kept in sync with
// semgrep.IndexMarkStart / IndexMarkEnd; duplicated so srcindex stays independent).
const (
	semgrepBlockStart = "<!-- semgrep-leads:start -->"
	semgrepBlockEnd   = "<!-- semgrep-leads:end -->"
)

// preserveSemgrepBlock appends the existing semgrep block (if any) to a freshly
// rendered INDEX.md. Missing/malformed markers are ignored rather than copied.
func preserveSemgrepBlock(doc, oldDoc string) string {
	i := strings.Index(oldDoc, semgrepBlockStart)
	if i < 0 {
		return doc
	}
	j := strings.Index(oldDoc[i+len(semgrepBlockStart):], semgrepBlockEnd)
	if j < 0 {
		return doc
	}
	block := oldDoc[i : i+len(semgrepBlockStart)+j+len(semgrepBlockEnd)]
	if !strings.HasSuffix(block, "\n") {
		block += "\n"
	}
	base := strings.TrimRight(doc, "\n")
	if base != "" {
		base += "\n\n"
	}
	return base + block
}

// renameRetryAttempts / renameRetryDelay bound the retry loop around os.Rename.
//
// On Windows, replacing INDEX.md while a concurrent reader (agent or API) holds it
// open fails with "Access is denied" / a sharing violation. A short retry usually
// succeeds once the read closes, instead of failing the whole index rebuild. Mirrors
// semgrep/write.go's renameWithRetry (kept local so srcindex stays independent).
const (
	renameRetryAttempts = 5
	renameRetryDelay    = 20 * time.Millisecond
)

func renameWithRetry(oldpath, newpath string) error {
	return renameWithRetryUsing(os.Rename, oldpath, newpath, renameRetryAttempts, renameRetryDelay)
}

func renameWithRetryUsing(rename func(string, string) error, oldpath, newpath string, attempts int, delay time.Duration) error {
	if attempts <= 0 {
		attempts = 1
	}
	var err error
	for i := 0; i < attempts; i++ {
		if err = rename(oldpath, newpath); err == nil {
			return nil
		}
		if i < attempts-1 && delay > 0 {
			time.Sleep(delay)
		}
	}
	return err
}

// writeFileAtomic writes p via a same-directory temp file plus rename, so a concurrent
// reader (agent or API) never sees a truncated INDEX.md.
func writeFileAtomic(p string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), ".index-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := renameWithRetry(name, p); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// mergeExternal appends rows the built-in scanner did not already see, deduplicated by
// (verb, path), and returns how many were added. A full list is a truncation like any
// other — it can hide an interface — so it clears RoutesComplete instead of silently
// dropping the overflow.
func mergeExternal(w *collector, recs []string) int {
	if len(recs) == 0 {
		return 0
	}
	key := func(row string) string {
		f := strings.Split(row, "\t")
		if len(f) < 2 {
			return ""
		}
		return f[0] + "\t" + f[1]
	}
	seen := make(map[string]bool, len(w.routes)+len(recs))
	for _, row := range w.routes {
		if k := key(row); k != "" {
			seen[k] = true
		}
	}
	added := 0
	for _, row := range recs {
		k := key(row)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		if !w.add(&w.routes, "routes", row) {
			w.note(truncExternal)
			break
		}
		added++
	}
	return added
}

// fingerprintPrefix is the marker that carries the source fingerprint in INDEX.md. Writing and
// reading share the constant so the parse cannot drift from the format.
const fingerprintPrefix = "源码指纹："

// externalPrefix carries the identity of the optional second recognizer (binary path,
// size, mtime). Without it, upgrading noir or pointing at a different build would keep
// reusing an index whose external rows came from the old binary.
const externalPrefix = "外部识别指纹："

// completenessPrefix is the marker that carries the route denominator's completeness in
// INDEX.md, right next to the fingerprint. Only two values are written: "完整" and "下界".
const completenessPrefix = "- 对账基数完整性："

// Fingerprint identifies a source tree without reading its contents: how many source-eligible
// files it holds, how many bytes they occupy, and the newest modification time among them.
//
// Why it exists: the caller reuses an existing index instead of rebuilding it, so without a
// fingerprint a replaced or re-extracted source tree keeps serving the OLD routes.txt. The map
// then disagrees with the code while still looking authoritative — and worse, `routes_expected`
// (the reconciliation denominator) keeps describing interfaces that no longer exist. The pass
// is stat-only and costs a directory walk, which is negligible next to the regex scan it guards.
func Fingerprint(srcRoot string) (string, error) {
	if srcRoot == "" {
		return "", errors.New("srcindex: empty source root")
	}
	info, err := os.Stat(srcRoot)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("srcindex: %s is not a directory", srcRoot)
	}
	var files, bytes, newest int64
	// Folding every (relpath, size, mtime) triple into the hash is what catches a RENAME.
	// The aggregate counts alone do not: `a.js -> b.js` keeps the file count, the byte
	// total and the newest mtime identical, so the fingerprint matched, the index was
	// reused, and routes.txt kept pointing at `a.js:42` — a file that no longer exists.
	// The agent then jumps to a line that is not there.
	h := fnv.New64a()
	walkErr := filepath.WalkDir(srcRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p == srcRoot {
				return nil
			}
			rel, rerr := filepath.Rel(srcRoot, p)
			if rerr != nil {
				return fs.SkipDir
			}
			if excludedDir(filepath.ToSlash(rel), name) {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || languageOf(name) == "" {
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		files++
		bytes += fi.Size()
		if m := fi.ModTime().UnixNano(); m > newest {
			newest = m
		}
		rel, rerr := filepath.Rel(srcRoot, p)
		if rerr != nil {
			rel = p
		}
		fmt.Fprintf(h, "%s\x00%d\x00%d\n", filepath.ToSlash(rel), fi.Size(), fi.ModTime().UnixNano())
		return nil
	})
	if walkErr != nil {
		return "", walkErr
	}
	return fmt.Sprintf("v2:%d:%d:%d:%x", files, bytes, newest, h.Sum64()), nil
}

// ReadFingerprint reads the fingerprint stored in a previously written INDEX.md. ok=false
// means "no fingerprint": either the index predates this field or it was written by a build
// that could not compute one, and the caller must keep the old reuse-always behaviour.
func ReadFingerprint(indexPath string) (string, bool) {
	f, err := os.Open(indexPath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 8<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, fingerprintPrefix)
		if i < 0 {
			continue
		}
		if fp := strings.TrimSpace(line[i+len(fingerprintPrefix):]); fp != "" {
			return fp, true
		}
	}
	return "", false
}

// ReadExternalFingerprint reads the second-recognizer marker. ok=false means the index was
// built before the external pass existed; callers treat that as "off" when noir is
// currently disabled, and rebuild when it is enabled.
func ReadExternalFingerprint(indexPath string) (string, bool) {
	return readMarker(indexPath, externalPrefix)
}

// readMarker returns the value after a one-line marker prefix.
func readMarker(indexPath, prefix string) (string, bool) {
	f, err := os.Open(indexPath)
	if err != nil {
		return "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 8<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, prefix)
		if i < 0 {
			continue
		}
		if v := strings.TrimSpace(line[i+len(prefix):]); v != "" {
			return v, true
		}
	}
	return "", false
}

// ReadRoutesComplete reads the completeness marker written by Index. ok=false means the
// index predates the marker, so the caller must NOT claim either way — it should keep the
// old behaviour instead of silently downgrading every pre-existing task to "lower bound".
func ReadRoutesComplete(indexPath string) (complete bool, ok bool) {
	f, err := os.Open(indexPath)
	if err != nil {
		return false, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 8<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, completenessPrefix)
		if i < 0 {
			continue
		}
		switch v := strings.TrimSpace(line[i+len(completenessPrefix):]); {
		case strings.HasPrefix(v, "完整"):
			return true, true
		case strings.HasPrefix(v, "下界"):
			return false, true
		}
	}
	return false, false
}

// truncFiles / truncBig name the truncation notes so they appear once each.
const (
	truncFiles    = "files"
	truncBig      = "oversize"
	truncDeadline = "deadline"
	truncLines    = "lines"
	truncTooLong  = "toolong"
	truncDirs     = "excluded_dirs"
	truncExternal = "external"
)

// scanBudget is the wall-clock + line budget shared by every file in one pass.
// Checked per line (lines) and per file (deadline) so a pathological tree degrades into
// a disclosed partial index instead of an unbounded request.
type scanBudget struct {
	deadline time.Time
	maxLines int

	lines  int
	stale  bool
	reason string // why the pass stopped (truncLines / truncDeadline), set with stale
}

func (b *scanBudget) exhausted() bool {
	if b.stale {
		return true
	}
	if b.maxLines > 0 && b.lines >= b.maxLines {
		b.stale, b.reason = true, truncLines
		return true
	}
	if !b.deadline.IsZero() && time.Now().After(b.deadline) {
		b.stale, b.reason = true, truncDeadline
		return true
	}
	return false
}

// stopReason names why the pass stopped. It used to be hardcoded to "deadline", so a
// line-budget exhaustion was disclosed as a timeout — a wrong reason in the one place
// whose job is telling the reader WHERE the map has holes.
func (b *scanBudget) stopReason() string {
	if b.reason != "" {
		return b.reason
	}
	return truncDeadline
}

// excludedDir reports whether a directory can never hold audited source.//
// Two tiers on purpose. Strong signals (.git, node_modules, __pycache__, …) are noise
// at ANY depth. Weak signals (build/target/out/bin/dist) are only noise at the
// repository ROOT: a business package legitimately named `build` or a module called
// `services/target` is real source, and silently deleting it from the map is a
// coverage hole that nothing downstream can detect.
//
// `vendor` is a strong signal rather than a root-only one: it is third-party code in both
// Go and PHP, and Go modules put it next to each module, not only at the root.
// `rel` is the slash-separated path relative to the source root; name is the base name.
func excludedDir(rel, name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case ".git", ".svn", ".hg", ".idea", ".vscode", ".gradle", ".mvn",
		"node_modules", "bower_components", "__pycache__", ".pytest_cache",
		".mypy_cache", ".ruff_cache", ".tox", ".nyc_output", ".venv", "venv",
		"site-packages", "coverage",
		// 前端 / JS 构建产物：里面是压缩过的 bundle（单行可达数 MB），既会撞超长行上限，
		// 又会吃光行预算。一个带 .next 的仓库如果把它们当源码扫，索引会整体截断——分母
		// 偏小、闸门假通过，正是这个包要防的失败模式。
		".next", ".nuxt", ".svelte-kit", ".output", ".angular", ".parcel-cache",
		".turbo", ".vercel", ".cache", ".yarn",
		// 依赖缓存：vendor 在 Go/PHP 里永远是第三方代码，任何深度都不是受审源码
		// （原来是"仅根目录"，但 Go modules 的 vendor 可以出现在任意模块目录下）。
		"vendor", "third_party", "pods", "deriveddata",
		// 基础设施缓存
		".terraform":
		return true
	}
	// Root-only build output / dependency caches.
	if !strings.Contains(strings.Trim(rel, "/"), "/") {
		switch lower {
		case "build", "dist", "out", "target", "bin", "obj":
			return true
		}
	}
	return false
}

// languageOf maps a filename to a short language tag, or "" to skip the file. The
// tag is informational (it drives which rule family runs and what files.txt says).
func languageOf(name string) string {
	ext := strings.ToLower(path.Ext(name))
	switch ext {
	case ".java", ".kt", ".kts":
		return "java"
	case ".js", ".mjs", ".cjs", ".jsx":
		return "js"
	case ".ts", ".tsx":
		return "ts"
	case ".py":
		return "py"
	case ".go":
		return "go"
	case ".php":
		return "php"
	case ".rb":
		return "rb"
	case ".cs":
		return "cs"
	case ".jsp", ".jspx":
		return "jsp"
	case ".xml", ".yml", ".yaml", ".properties", ".conf", ".toml", ".json":
		return "config"
	case ".vue", ".svelte":
		return "js"
	case ".sh", ".bat", ".ps1":
		return "sh"
	case ".sql":
		return "sql"
	case ".md", ".txt", ".html", ".css", ".scss", ".less", ".svg", ".map":
		return "" // never interesting for an interface/sink map
	}
	return ""
}

// indexFile scans one file, appending to the collector.
func indexFile(abs, rel, lang string, opt Options, st *Stats, w *collector, budget *scanBudget) error {
	f, err := os.Open(abs)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), opt.MaxLineLen)

	lineNo := 0
	loc := 0
	// One state per file: class prefixes and route groups never cross file boundaries.
	fs := &fileState{}
	for sc.Scan() {
		if budget.exhausted() {
			// Stop mid-file too: the pass is over, and saying so beats pretending the
			// file was scanned.
			return errBudget
		}
		budget.lines++
		lineNo++
		line := sc.Text()
		if strings.TrimSpace(line) != "" {
			loc++
		}
		if lineNo == 1 && looksBinary(line) {
			return errors.New("binary")
		}
		scanLine(lang, rel, lineNo, line, w, fs)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			// The scanner STOPS at the first overlong line: everything after it in this
			// file is never examined. Record it and say so — a minified bundle would
			// otherwise look like "indexed, 0 findings".
			st.TooLong++
			w.note(truncTooLong)
		} else {
			return err
		}
	}
	// Some registrations are only complete at end of file (a gorilla/mux HandleFunc whose
	// .Methods() was on the last line, a Fastify route object closed by the last brace).
	finishFile(w, fs)
	st.Files++
	st.LOC += loc
	w.addFile(rel, loc, lang)
	return nil
}

// errBudget marks "the pass ran out of budget while reading this file".
var errBudget = errors.New("srcindex: scan budget exhausted")

// looksBinary is a cheap heuristic: NUL bytes in the first line mean "not source".
func looksBinary(firstLine string) bool { return strings.IndexByte(firstLine, 0) >= 0 }

// writeLines writes a slice of tab-separated records with a trailing newline.
func writeLines(p string, lines []string) error {
	f, err := os.Create(p)
	if err != nil {
		return err
	}
	defer f.Close()
	bw := bufio.NewWriter(f)
	for _, l := range lines {
		if _, err := bw.WriteString(l); err != nil {
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

// renderIndexMD builds the agent-facing summary. It deliberately states that the
// lists are heuristics: an agent that trusts them as complete would stop looking.
func renderIndexMD(st *Stats) string {
	var b strings.Builder
	b.WriteString("# 源码索引（候选面清单）\n\n")
	b.WriteString("本文件由平台在任务创建时自动生成，**不是**审计结论，而是给你一张地图用的：\n")
	b.WriteString("代码里【看起来】是入口 / 鉴权点 / 危险 Sink 的位置。全部条目都是正则启发式的**候选**，\n")
	b.WriteString("必须回到源码用 Read/Grep 复核后才能当事实使用。漏报与误报都存在。\n\n")
	b.WriteString("为不改动被测源码（审计证据必须可复现），索引单独放在任务目录下的 `sourceref/`，\n")
	b.WriteString("与 `source/` 平级：从你的工作目录看就是 `../sourceref/`。\n\n")
	b.WriteString("所有路径都相对源码根（你的工作目录下即 `../source`），行号是该条目的起始行。\n\n")
	fmt.Fprintf(&b, "## 规模\n\n- 已索引文件：%d（跳过 %d）\n- 有效代码行：%d\n", st.Files, st.Skipped, st.LOC)
	if st.SourceFingerprint != "" {
		fmt.Fprintf(&b, "- %s%s\n", fingerprintPrefix, st.SourceFingerprint)
	}
	if st.RoutesComplete {
		fmt.Fprintf(&b, "%s完整（对账基数就是本次扫描识别到的全部接口）\n", completenessPrefix)
	} else {
		fmt.Fprintf(&b, "%s下界（扫描被截断，真实接口数 ≥ 对账基数；100%% 只代表已识别的接口都登记了，不代表接口已齐）\n", completenessPrefix)
	}
	if st.ExternalNote != "" {
		if st.ExternalRoutes > 0 {
			fmt.Fprintf(&b, "- 外部识别：%s（去重后新增 %d 行，已并入 routes.txt）\n", st.ExternalNote, st.ExternalRoutes)
		} else {
			fmt.Fprintf(&b, "- 外部识别：%s（没有新增行）\n", st.ExternalNote)
		}
	}
	if st.ExternalFingerprint != "" && st.ExternalFingerprint != "off" {
		fmt.Fprintf(&b, "- %s%s\n", externalPrefix, st.ExternalFingerprint)
	}
	fmt.Fprintf(&b, "- 候选入口：%d 行（对账基数：%d 个去重接口）\n- 候选鉴权点：%d\n- 候选危险 Sink：%d\n",
		st.Routes, st.RoutesExpected, st.Auths, st.Sinks)
	if st.TooLong > 0 {
		fmt.Fprintf(&b, "- 含超长单行而提前停止扫描的文件：%d\n", st.TooLong)
	}
	if len(st.Truncated) > 0 {
		fmt.Fprintf(&b, "\n> ⚠️ 本索引**不完整**：%s。截断处的结论不成立，需要时请直接 Grep 源码。\n",
			strings.Join(st.Truncated, "；"))
	}
	if len(st.ExcludedDirs) > 0 {
		b.WriteString("\n> 被整体跳过的目录（这些位置的代码没有进任何清单，不要读成「不存在」）：\n")
		for _, d := range st.ExcludedDirs {
			fmt.Fprintf(&b, "> - `%s/`\n", d)
		}
	}
	b.WriteString("\n## 清单文件\n\n")
	b.WriteString("| 文件 | 内容 | 用途 |\n| --- | --- | --- |\n")
	b.WriteString("| `index/routes.txt` | `方法\\t路径\\t文件:行号\\t框架` | **接口对账**：代码里有哪些路由；与 `list_assets` 已登记的 endpoint 比对，没登记的就是覆盖缺口 |\n")
	b.WriteString("| `index/auth.txt` | `种类\\t标记\\t文件:行号` | **权限面**：鉴权注解/中间件/守卫在哪，接口权限判定要对着它来看 |\n")
	b.WriteString("| `index/sinks.txt` | `Sink\\t文件:行号\\t代码` | **危险点**：注入/命令执行/反序列化/XXE/文件读写等 Sink 的落点 |\n")
	b.WriteString("| `index/files.txt` | `文件\\t有效行\\t语言` | 判断哪些模块体量大、优先看哪里 |\n")
	b.WriteString("| `index/modules.txt` | `模块\\t文件数\\t有效行` | 模块级进度（哪个包还没被打开过） |\n")
	// 这张表之后才能写自由段落：Markdown 表格一旦被空行或引用块打断，后面的行就
	// 不再是表格的一部分，agent 读到的会是几行裸文本。
	b.WriteString("\n> `routes.txt` 的路径已合并**框架内前缀**：Spring `@RequestMapping`、JAX-RS `@Path`、\n")
	b.WriteString("> NestJS `@Controller`、Flask/FastAPI 的 `url_prefix`/`prefix`、Django `urls.py` 与 DRF `router.register`、\n")
	b.WriteString("> Go 的 `Group` 与 gorilla `.Methods(...)`、Laravel 路由组与 `resource` 宏、Symfony 类级 `#[Route]`/`@Route`、\n")
	b.WriteString("> Slim/Lumen/FastRoute 对象路由、Rails `namespace`/`scope`/`resources`、ASP.NET Core `[Route]`/`MapGet`、\n")
	b.WriteString("> Hapi/Fastify 的 `route({...})` 对象式。类级注解本身不单独成行。\n")
	b.WriteString("> **应用级/跨文件 base path 未合并**：Spring `server.servlet.context-path`、Laravel `routes/api.php`\n")
	b.WriteString("> 的 `/api`、跨文件 Express `app.use`、Django `include()`/FastAPI `include_router(prefix=)`、\n")
	b.WriteString("> Next.js 文件路由、网关/nginx 前缀都需要你自己补上，再登记 endpoint。\n")
	b.WriteString("> 一个注解写了多个路径（`@RequestMapping({\"/a\",\"/b\"})`、Kotlin `value = [\"/a\",\"/b\"]`）会展开成\n")
	b.WriteString("> 多行，因为每个路径都是独立接口；类级与方法级同时写多个时按笛卡尔积展开。\n")
	b.WriteString("> `MOUNT` 行是挂载点/路由前缀（`app.use('/x', router)`、Django `path('api/', include(...))`），\n")
	b.WriteString("> 不是接口，不计入对账基数。DRF `router.register` 展开的列表/详情两行记为 `ANY`：\n")
	b.WriteString("> 实际允许的方法取决于 ViewSet，索引只保证「这里有两个接口」，具体方法看代码。\n")
	b.WriteString("> 路径里的 `(见注解/类级前缀)` 表示确实有路由但路径被常量/变量藏起来了，需要自己去读代码；\n")
	b.WriteString("> `(未解析类前缀)/users` 表示类级前缀读不出来、方法自身路径可读——注册 endpoint 前必须先把前缀解析出来。\n")
	b.WriteString("> 这两种占位行也**不计入对账基数**：分母只数去重后的真实 `(方法, 路径)`。\n")
	b.WriteString("> 第 4 列是识别来源（如 `spring`/`php`/`noir`）。`noir` 行来自用户配置的外部扫描器，\n")
	b.WriteString("> 已按 `(方法, 路径)` 去重并入；未配置时不会出现该来源。\n\n")
	b.WriteString("## 怎么用\n\n")
	b.WriteString("1. 先 `Read ../sourceref/index/routes.txt`（很小），把**入口面**整体看一遍，再决定先审哪一块；\n")
	b.WriteString("2. 每确认一个接口，就 `insert_assets(type=endpoint, url, method, permission, file, line)` 登记，`file/line` 直接抄 routes.txt 里的坐标；\n")
	b.WriteString("3. 审完一个模块，用 `Grep ../sourceref/index/routes.txt` 对照该模块的接口，和已登记数对账（对账基数是去重后的真实接口数，不是行数）；\n")
	b.WriteString("4. Sink 清单用来反查「哪些危险点还没被追过」，而不是「有 Sink 就有漏洞」——参数是否可控仍要自己读。\n")
	return b.String()
}

// collector accumulates the output records with per-list caps.
type collector struct {
	max int

	files   []string
	mods    map[string]*moduleAgg
	routes  []string
	auths   []string
	sinks   []string
	cut     map[string]bool
	cutInfo map[string]int // list -> how many records/dirs were dropped
	dirs    []string       // excluded directories, so the map's holes stay visible
}

type moduleAgg struct {
	files int
	loc   int
}

func newCollector(max int) *collector {
	return &collector{
		max:     max,
		mods:    map[string]*moduleAgg{},
		cut:     map[string]bool{},
		cutInfo: map[string]int{},
	}
}

func (c *collector) addFile(rel string, loc int, lang string) {
	c.files = append(c.files, fmt.Sprintf("%s\t%d\t%s", rel, loc, lang))
	top := topModule(rel)
	m := c.mods[top]
	if m == nil {
		m = &moduleAgg{}
		c.mods[top] = m
	}
	m.files++
	m.loc += loc
}

func (c *collector) modules() []string {
	keys := make([]string, 0, len(c.mods))
	for k := range c.mods {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		m := c.mods[k]
		out = append(out, fmt.Sprintf("%s\t%d\t%d", k, m.files, m.loc))
	}
	return out
}

// add appends to a capped list; returns false (and records the drop) when full.
func (c *collector) add(list *[]string, name, rec string) bool {
	if len(*list) >= c.max {
		c.cut[name] = true
		c.cutInfo[name]++
		return false
	}
	*list = append(*list, rec)
	return true
}

// full reports whether a list already hit its cap.
func (c *collector) full(name string) bool { return c.cut[name] }

// routesComplete reports whether routes.txt can be trusted as the WHOLE route surface.
//
// Only truncations that can HIDE a route count. excluded_dirs (vendor/node_modules/build
// output) is deliberately absent: dropping those is the point, they are not audited
// source. Every other note means rows may be missing, so the denominator becomes a lower
// bound and the gate must say so instead of comparing against it as if it were exact.
func (c *collector) routesComplete() bool {
	if c.cut["routes"] {
		return false
	}
	for _, n := range []string{truncFiles, truncBig, truncDeadline, truncLines, truncTooLong, truncExternal} {
		if c.cut[n] {
			return false
		}
	}
	return true
}

// note records a truncation event. It MUST also bump cutInfo: truncatedNotes reads
// cutInfo, so a note that only sets `cut` is invisible and the index would claim to be
// complete while silently missing records — the exact failure this mechanism exists to
// prevent.
func (c *collector) note(name string) {
	if c.cutInfo == nil {
		c.cutInfo = map[string]int{}
	}
	c.cut[name] = true
	c.cutInfo[name]++
}

// noteDir records a directory that was excluded wholesale. Kept separately from the
// count-based notes because INDEX.md lists the paths (an agent needs to know WHICH hole
// exists, not just that some hole exists).
func (c *collector) noteDir(rel string) {
	if len(c.dirs) < 64 {
		c.dirs = append(c.dirs, rel)
	}
	if c.cutInfo == nil {
		c.cutInfo = map[string]int{}
	}
	c.cut[truncDirs] = true
	c.cutInfo[truncDirs]++
}

func (c *collector) truncatedNotes() []string {
	if len(c.cutInfo) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.cutInfo))
	for k := range c.cutInfo {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]string, 0, len(names))
	for _, n := range names {
		label := map[string]string{
			truncFiles:    fmt.Sprintf("文件数达到上限，其余 %d 个文件未索引", c.cutInfo[n]),
			truncBig:      fmt.Sprintf("%d 个超过大小上限的文件被跳过", c.cutInfo[n]),
			truncDeadline: "扫描时间预算耗尽，索引不完整（idx 越往后越缺）",
			truncLines:    fmt.Sprintf("累计扫描行数达到上限（%d），其余文件未索引", c.cutInfo[n]),
			truncTooLong:  fmt.Sprintf("%d 个文件因存在超长单行而在该行处停止扫描（该行之后未检查）", c.cutInfo[n]),
			truncDirs:     fmt.Sprintf("%d 个目录被整体跳过（清单见下）", c.cutInfo[n]),
		}[n]
		if label == "" {
			label = n
		}
		out = append(out, label)
	}
	return out
}

// topModule returns the first path segment (or the file itself for a root file) as
// the module bucket used by modules.txt.
func topModule(rel string) string {
	if i := strings.IndexByte(rel, '/'); i > 0 {
		return rel[:i]
	}
	return "(root)"
}
