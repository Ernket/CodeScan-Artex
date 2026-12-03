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
	Files     int // files indexed
	Skipped   int // skipped: binary / not source / oversize
	LOC       int
	Routes    int
	Auths     int
	Sinks     int
	TooLong   int      // files whose scan stopped at an overlong line (tail unscanned)
	Truncated []string // human-readable truncation notes, empty when nothing was cut
	// ExcludedDirs lists directories that were skipped wholesale, so a reader knows
	// exactly where the map has holes instead of reading "not listed" as "not there".
	ExcludedDirs []string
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
			w.note(truncDeadline)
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

	st.Routes = len(w.routes)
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
	if err := os.WriteFile(filepath.Join(outDir, IndexFile), []byte(renderIndexMD(st)), 0o644); err != nil {
		return nil, err
	}
	return st, nil
}

// truncFiles / truncBig name the truncation notes so they appear once each.
const (
	truncFiles    = "files"
	truncBig      = "oversize"
	truncDeadline = "deadline"
	truncLines    = "lines"
	truncTooLong  = "toolong"
	truncDirs     = "excluded_dirs"
)

// scanBudget is the wall-clock + line budget shared by every file in one pass.
// Checked per line (lines) and per file (deadline) so a pathological tree degrades into
// a disclosed partial index instead of an unbounded request.
type scanBudget struct {
	deadline time.Time
	maxLines int

	lines int
	stale bool
}

func (b *scanBudget) exhausted() bool {
	if b.stale {
		return true
	}
	if b.maxLines > 0 && b.lines >= b.maxLines {
		b.stale = true
		return true
	}
	if !b.deadline.IsZero() && time.Now().After(b.deadline) {
		b.stale = true
		return true
	}
	return false
}

func (b *scanBudget) overLines() bool { return b.maxLines > 0 && b.lines >= b.maxLines }

// excludedDir reports whether a directory can never hold audited source.
//
// Two tiers on purpose. Strong signals (.git, node_modules, __pycache__, …) are noise
// at ANY depth. Weak signals (build/target/out/bin/dist/vendor) are only noise at the
// repository ROOT: a business package legitimately named `build` or a module called
// `services/target` is real source, and silently deleting it from the map is a
// coverage hole that nothing downstream can detect.
//
// rel is the slash-separated path relative to the source root; name is the base name.
func excludedDir(rel, name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case ".git", ".svn", ".hg", ".idea", ".vscode", ".gradle", ".mvn",
		"node_modules", "bower_components", "__pycache__", ".pytest_cache",
		".mypy_cache", ".ruff_cache", ".tox", ".nyc_output", ".venv", "venv",
		"site-packages", "coverage":
		return true
	}
	// Root-only build output / dependency caches.
	if !strings.Contains(strings.Trim(rel, "/"), "/") {
		switch lower {
		case "build", "dist", "out", "target", "bin", "obj", "vendor":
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
		scanLine(lang, rel, lineNo, line, w)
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
	fmt.Fprintf(&b, "- 候选入口：%d\n- 候选鉴权点：%d\n- 候选危险 Sink：%d\n", st.Routes, st.Auths, st.Sinks)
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
	b.WriteString("| `index/modules.txt` | `模块\\t文件数\\t有效行` | 模块级进度（哪个包还没被打开过） |\n\n")
	b.WriteString("## 怎么用\n\n")
	b.WriteString("1. 先 `Read ../sourceref/index/routes.txt`（很小），把**入口面**整体看一遍，再决定先审哪一块；\n")
	b.WriteString("2. 每确认一个接口，就 `insert_assets(type=endpoint, url, method, permission, file, line)` 登记，`file/line` 直接抄 routes.txt 里的坐标；\n")
	b.WriteString("3. 审完一个模块，用 `Grep ../sourceref/index/routes.txt` 数一下该模块的路由条数，和已登记数对账；\n")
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
