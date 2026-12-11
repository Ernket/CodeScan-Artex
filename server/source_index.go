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

// EnsureSourceIndex builds source/../sourceref/{INDEX.md,index/*} for a task, once.
//
// Why: the audit loop is "LLM + Read/Glob/Grep", so nothing in the process knows how
// many interfaces the code has. Coverage is therefore self-reported — a missed
// controller shrinks the numerator and the denominator together, and the percentage
// keeps looking healthy. The index gives the planner and workers a map with file:line
// for every candidate entrypoint, authorization marker and dangerous sink.
//
// Best-effort by design: indexing must never block or fail task creation. A missing or
// failed index degrades to the previous behaviour (discover by LS/Grep).
func (s *Server) EnsureSourceIndex(t *Task) {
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

	// 已建过索引：仍然把 routes_expected 补写一次。
	//
	// 这一点很关键：早期版本在写完 INDEX.md 之后才写库，一旦那次写库失败（或索引是在
	// 该列存在之前建的），早退路径会让 routes_expected 永远停在 0 —— 于是"接口对账率"
	// 对存量任务永久不可用，而 require 它的 prove_goal 闸门也就永久静默。从磁盘清单
	// 复算条数是零成本的，所以每次路过都校准一次。
	if _, err := os.Stat(filepath.Join(outDir, srcindex.IndexFile)); err == nil {
		s.persistRoutesExpected(t, countRouteLines(filepath.Join(outDir, srcindex.DirName, "routes.txt")))
		return
	}

	stats, err := srcindex.Index(srcRoot, outDir, srcindex.Defaults())
	if err != nil {
		log.Printf("[srcindex] task %s 建索引失败（不阻断任务）: %v", t.ID, err)
		return
	}
	s.persistRoutesExpected(t, stats.Routes)
	msg := "无截断"
	if len(stats.Truncated) > 0 {
		msg = "已截断: " + strings.Join(stats.Truncated, "；")
	}
	log.Printf("[srcindex] task %s 索引完成 → %s：文件 %d（跳过 %d）/ 有效行 %d / 候选入口 %d / 鉴权点 %d / Sink %d（%s）",
		t.ID, SourceRefDirName, stats.Files, stats.Skipped, stats.LOC, stats.Routes, stats.Auths, stats.Sinks, msg)
}

// persistRoutesExpected writes the reconciliation denominator. Failure is logged, not
// fatal: the metric degrades to "not indexed", which every caller already handles.
func (s *Server) persistRoutesExpected(t *Task, routes int) {
	id, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64)
	if err != nil || id <= 0 {
		return
	}
	if err := s.m.pg.SetTaskRoutesExpected(id, routes); err != nil {
		log.Printf("[srcindex] task %s 写入 routes_expected=%d 失败: %v", t.ID, routes, err)
	}
}

// countRouteLines counts non-empty lines in the generated routes.txt. Used to (re)derive
// routes_expected when the index already exists, so the number can never be lost.
func countRouteLines(p string) int {
	f, err := os.Open(p)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) != "" {
			n++
		}
	}
	return n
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
