package server

import (
	"bufio"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/internal/sourcehistory"
	"github.com/Autumn-27/artex/srcindex"
)

// SourceRefDirName is the per-task directory (sibling of source/) that holds the
// generated candidate-surface index. It is deliberately OUTSIDE source/: the audited
// tree is evidence, and writing generated files into it would make the conclusions
// non-reproducible (and could even change what a later Grep sees).
const SourceRefDirName = "sourceref"

// sourceIndexLocks serializes index builds per task id.
//
// Two call sites can reach the build for the same task in the same instant: the upload
// attach path and launchTask's safety net (a double-click on 开始, or create+start back
// to back). Without a lock both observe "INDEX.md missing" and then write the same five
// files concurrently, so a reader can see a torn routes.txt — and because INDEX.md is
// written last, a torn intermediate could survive as "index exists".
var sourceIndexLocks sync.Map // taskID string -> *sync.Mutex

func sourceIndexLock(taskID string) *sync.Mutex {
	v, _ := sourceIndexLocks.LoadOrStore(taskID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// EnsureSourceIndex builds source/../sourceref/{INDEX.md,index/*} for a task, and reuses an
// existing one only while the source tree still matches the fingerprint recorded in INDEX.md.
//
// Why: the audit loop is "LLM + Read/Glob/Grep", so nothing in the process knows how
// many interfaces the code has. Coverage is therefore self-reported — a missed
// controller shrinks the numerator and the denominator together, and the percentage
// keeps looking healthy. The index gives the planner and workers a map with file:line
// for every candidate entrypoint, authorization marker and dangerous sink.
//
// Best-effort by design: indexing must never block or fail task creation. A missing or
// failed index degrades to the previous behaviour (discover by LS/Grep).
//
// This is the fast variant used from upload/create: it builds the built-in map only. The
// optional external recognizer is run by EnsureSourceIndexWithExternal from the background
// launch path, so a slow noir scan can never stall an HTTP request.
func (s *Server) EnsureSourceIndex(t *Task) {
	s.ensureSourceIndex(t, false)
}

// EnsureSourceIndexWithExternal also runs the user-configured Noir scan and merges its
// rows. Called from launchTask, which is already a goroutine; the scan is bounded by
// noir.timeout_seconds and failure degrades to the built-in index.
func (s *Server) EnsureSourceIndexWithExternal(t *Task) {
	s.ensureSourceIndex(t, true)
}

func (s *Server) ensureSourceIndex(t *Task, withExternal bool) {
	if s == nil || s.m == nil || t == nil {
		return
	}
	srcRel := strings.TrimSpace(t.SourcePath)
	if srcRel == "" {
		return
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(srcRel))
	if history := readSourceHistory(filepath.Dir(srcRoot)); history != nil && history.Mode == sourcehistory.RangeMode {
		return
	}
	if fi, err := os.Stat(srcRoot); err != nil || !fi.IsDir() {
		return
	}
	outDir := filepath.Join(filepath.Dir(srcRoot), SourceRefDirName)

	lock := sourceIndexLock(t.ID)
	lock.Lock()
	defer lock.Unlock()

	// 已建过索引：只有源码指纹一致才复用它。
	//
	// 复用的前提是"还是同一份源码"。旧版本只看 INDEX.md 是否存在，于是任务重新挂载/覆盖
	// 源码（attachUploadToTask 在目标已存在时走 copyDirTree 合并）之后，routes.txt 与
	// routes_expected 会永久停留在第一次的源码上——地图与代码不一致，却依然被当成分母，
	// 比没有地图更糟。指纹不一致就重建；顺带把 routes_expected 校准一次（早期版本的写库
	// 失败会让它永远停在 0，"接口对账率"于是永久不可用，而 require 它的 prove_goal 闸门也
	// 就永久静默）。
	indexPath := filepath.Join(outDir, srcindex.IndexFile)
	routesPath := filepath.Join(outDir, srcindex.DirName, "routes.txt")
	// The external recognizer is optional and user-installed. On the launch path its
	// identity is part of the reuse decision: enabling/disabling/upgrading Noir must rebuild
	// the map, otherwise the denominator keeps rows produced by a tool that is no longer
	// configured. The fast path (upload/create) ignores the marker and never runs the scan.
	noirBin, _ := s.noirSettings()
	noirFP := noirFingerprint(noirBin)
	if old, ok := srcindex.ReadFingerprint(indexPath); ok {
		cur, ferr := srcindex.Fingerprint(srcRoot)
		switch {
		case ferr == nil && cur == old && (!withExternal || externalIndexCurrent(indexPath, noirFP)):
			if expected, ok := countExpectedRoutes(routesPath); ok {
				s.persistRouteIndex(t, expected, indexCompleteness(indexPath))
				return
			}
			// INDEX.md exists but routes.txt does not: the artifact the agent reads as the
			// interface map is gone. Reusing it would persist routes_expected=0 with
			// complete=true, which silently disarms the reconciliation gate — a coverage
			// check that reports "100%" because it has nothing to compare against.
			log.Printf("[srcindex] task %s 索引缺少 routes.txt，重建索引", t.ID)
		case ferr == nil && cur == old:
			log.Printf("[srcindex] task %s 外部识别未完成或配置已变化（%s），重建索引", t.ID, noirFP)
		case ferr != nil:
			log.Printf("[srcindex] task %s 源码指纹复算失败（%v），按已变化处理、重建索引", t.ID, ferr)
		default:
			log.Printf("[srcindex] task %s 源码已变化（%s → %s），重建索引", t.ID, old, cur)
		}
	} else if _, err := os.Stat(indexPath); err == nil {
		// 没有指纹行的旧索引：保持"复用"的老行为，避免升级后存量任务在点开始时集体重建。
		// 需要强制重建时删掉 sourceref 目录即可。完整性标记同理：旧 INDEX.md 没有它，
		// 按"完整"处理，否则一次升级就会把所有存量任务标成"分母只是下界"。
		// 但外部识别器一旦配置，旧索引里没有它的结果，点开始时必须重建。
		reuseOK := !withExternal || externalIndexCurrent(indexPath, noirFP)
		if reuseOK {
			if expected, ok := countExpectedRoutes(routesPath); ok {
				s.persistRouteIndex(t, expected, indexCompleteness(indexPath))
				return
			}
			log.Printf("[srcindex] task %s 旧索引缺少 routes.txt，重建索引", t.ID)
		} else {
			log.Printf("[srcindex] task %s 旧索引缺少外部识别结果（%s），重建索引", t.ID, noirFP)
		}
	}

	// The external pass is synchronous only on the launch path, and only when a user
	// explicitly configured a binary. Its result must be present before routes.txt/INDEX.md
	// are written — an async merge would leave the denominator (and the agent's map)
	// describing a different set of interfaces than the artifact on disk.
	var extRows []string
	var extNote, extFP string
	if withExternal {
		extRows, extNote, extFP = s.scanNoir(srcRoot)
	}
	opt := srcindex.Defaults()
	opt.ExternalRoutes = extRows
	opt.ExternalNote = extNote
	opt.ExternalFingerprint = extFP
	stats, err := srcindex.Index(srcRoot, outDir, opt)
	if err != nil {
		log.Printf("[srcindex] task %s 建索引失败（不阻断任务）: %v", t.ID, err)
		return
	}
	s.persistRouteIndex(t, stats.RoutesExpected, stats.RoutesComplete)
	msg := "无截断"
	if len(stats.Truncated) > 0 {
		msg = "已截断: " + strings.Join(stats.Truncated, "；")
	}
	log.Printf("[srcindex] task %s 索引完成 → %s：文件 %d（跳过 %d）/ 有效行 %d / 候选入口 %d（对账基数 %d，完整=%v）/ 鉴权点 %d / Sink %d / 外部新增 %d（%s）",
		t.ID, SourceRefDirName, stats.Files, stats.Skipped, stats.LOC, stats.Routes, stats.RoutesExpected,
		stats.RoutesComplete, stats.Auths, stats.Sinks, stats.ExternalRoutes, msg)
	if stats.ExternalNote != "" {
		log.Printf("[srcindex] task %s 外部识别：%s", t.ID, stats.ExternalNote)
	}
}

// indexCompleteness reads the denominator-completeness marker from an existing INDEX.md.
// A legacy index without the marker is treated as complete: the alternative is either
// rebuilding every pre-existing task at launch (the cost the reuse path exists to avoid)
// or labelling them all "lower bound" on upgrade, and both are worse than keeping the
// historical behaviour.
func indexCompleteness(indexPath string) bool {
	if complete, ok := srcindex.ReadRoutesComplete(indexPath); ok {
		return complete
	}
	return true
}

// persistRouteIndex writes the reconciliation denominator and whether it is exact.
// Failure is logged, not fatal: the metric degrades to "not indexed", which every caller
// already handles.
func (s *Server) persistRouteIndex(t *Task, routes int, complete bool) {
	id, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64)
	if err != nil || id <= 0 {
		return
	}
	if err := s.m.pg.SetTaskRouteIndex(id, routes, complete); err != nil {
		log.Printf("[srcindex] task %s 写入 routes_expected=%d (complete=%v) 失败: %v", t.ID, routes, complete, err)
	}
}

// countExpectedRoutes (re)derives the reconciliation denominator from an existing
// routes.txt. It must use the same rule as srcindex.ExpectedRoutes: distinct (verb, path)
// interfaces, excluding MOUNT rows and unresolved-path placeholders. Counting lines here
// would silently reintroduce the row-vs-asset mismatch for pre-built indexes.
//
// ok=false means the file could not be read at all. That is NOT the same as "zero
// interfaces": a zero denominator with complete=true tells the gate there is nothing to
// cover, so the caller must rebuild rather than reuse.
func countExpectedRoutes(p string) (int, bool) {
	f, err := os.Open(p)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var recs []string
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) != "" {
			recs = append(recs, line)
		}
	}
	return srcindex.ExpectedRoutes(recs), true
}

// SourceRefExists reports whether a task already has a generated index. Used by the
// API surface so the UI can tell "index not built yet" from "no source uploaded".
func (s *Server) SourceRefExists(t *Task) bool {
	if s == nil || s.m == nil || t == nil || strings.TrimSpace(t.SourcePath) == "" {
		return false
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(t.SourcePath))
	_, err := os.Stat(filepath.Join(filepath.Dir(srcRoot), SourceRefDirName, srcindex.IndexFile))
	return err == nil
}

// taskSourceAbs returns the absolute path of a task's audited source tree, or
// ("" , false) when the task declares none or the directory is not on disk.
// Callers that hand the path to an agent (e.g. the 复核 session, whose CWD lives under
// sessions/) need an absolute path: relative ones depend on a directory depth the agent
// has no way to know.
func (s *Server) taskSourceAbs(t *Task) (string, bool) {
	if s == nil || s.m == nil || t == nil {
		return "", false
	}
	rel := strings.TrimSpace(t.SourcePath)
	if rel == "" {
		return "", false
	}
	abs := filepath.Join(s.m.dir, filepath.FromSlash(rel))
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return "", false
	}
	return abs, true
}
