package semgrep

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// IndexMarkStart / IndexMarkEnd delimit the block this package appends to INDEX.md.
//
// INDEX.md is owned by srcindex, but the agent only reads that one document — a leads
// file nobody points at is a file nobody reads. So srcindex writes the map and this
// package appends (or replaces) a single clearly-delimited section. The markers make
// the patch idempotent: a rescan replaces the block instead of stacking copies.
const (
	IndexMarkStart = "<!-- semgrep-leads:start -->"
	IndexMarkEnd   = "<!-- semgrep-leads:end -->"
)

// WriteLeads writes sourceref/index/leads.txt under outDir and returns the path.
//
// Tab-separated with a fixed column order so Grep works across it like it does across
// routes.txt:
//
//	severity <TAB> rule <TAB> path:line <TAB> sink <TAB> confidence <TAB> message <TAB> hint
//
// No header row: every other index list is headerless, and a header would be a false
// positive for any agent that greps for a rule name.
func WriteLeads(outDir string, res *Result) (string, error) {
	idxDir := filepath.Join(outDir, DirName)
	if err := os.MkdirAll(idxDir, 0o755); err != nil {
		return "", err
	}
	return writeLeadsInto(idxDir, res)
}

// ErrTargetGone means the task workspace (sourceref/) no longer exists — typically
// because the task was deleted or archived while the scan was in flight. Callers must
// treat this as "do not write", never as a reason to recreate the directory.
var ErrTargetGone = errors.New("semgrep: 目标目录已不存在")

// WriteLeadsIfExists is WriteLeads with one extra guarantee: it never recreates the
// task directory. A scan that finishes after the task was deleted/archived must not
// resurrect the task directory (or sourceref/) on disk. When the task directory still
// exists but sourceref/ was not created yet (srcindex may have failed), sourceref/index
// is created inside it and the write proceeds; if the task directory itself is gone the
// write fails with ErrTargetGone.
func WriteLeadsIfExists(outDir string, res *Result) (string, error) {
	fi, err := os.Stat(outDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", err
		}
		// outDir is the task's sourceref/ directory; its parent is the task directory.
		// Only the task directory's existence decides whether this is ErrTargetGone.
		taskDir := filepath.Dir(filepath.Clean(outDir))
		tfi, terr := os.Stat(taskDir)
		if terr != nil {
			if os.IsNotExist(terr) {
				return "", ErrTargetGone
			}
			return "", terr
		}
		if !tfi.IsDir() {
			return "", fmt.Errorf("semgrep: 任务目录不是目录: %s", taskDir)
		}
		// os.Mkdir (not MkdirAll) on purpose: it cannot recreate the task directory if
		// it vanished between the Stat above and this call.
		if merr := os.Mkdir(outDir, 0o755); merr != nil {
			if !os.IsExist(merr) {
				if os.IsNotExist(merr) {
					return "", ErrTargetGone
				}
				return "", merr
			}
		}
		fi, err = os.Stat(outDir)
		if err != nil {
			if os.IsNotExist(err) {
				return "", ErrTargetGone
			}
			return "", err
		}
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("semgrep: 目标路径不是目录: %s", outDir)
	}
	idxDir := filepath.Join(outDir, DirName)
	// os.Mkdir (not MkdirAll) on purpose: it cannot recreate outDir if it vanished
	// between the checks above and this call.
	if err := os.Mkdir(idxDir, 0o755); err != nil && !os.IsExist(err) {
		if os.IsNotExist(err) {
			return "", ErrTargetGone
		}
		return "", err
	}
	return writeLeadsInto(idxDir, res)
}

func writeLeadsInto(idxDir string, res *Result) (string, error) {
	p := filepath.Join(idxDir, LeadsFile)
	if res == nil || len(res.Leads) == 0 {
		// An empty file is the honest answer for "scanned, nothing found"; a missing
		// file is indistinguishable from "never scanned".
		return p, writeFileAtomic(p, nil)
	}
	var b strings.Builder
	for _, l := range res.Leads {
		// Sanitize EVERY column here as the last line of defence: parse() cleans rule
		// metadata, but WriteLeads is also callable with hand-built results/tests and a
		// tab/newline/NUL in any field would tear the TSV record or reach PG.
		sev := emptyDash(oneLine(l.Severity, 20))
		rule := emptyDash(oneLine(l.RuleID, 200))
		rel := emptyDash(oneLinePath(l.RelPath, 400))
		sink := emptyDash(oneLine(l.Sink, 120))
		conf := emptyDash(oneLine(l.Confidence, 40))
		msg := emptyDash(oneLine(l.Message, 240))
		hint := emptyDash(oneLine(l.Hint, 400))
		fmt.Fprintf(&b, "%s\t%s\t%s:%d\t%s\t%s\t%s\t%s\n",
			sev, rule, rel, l.Line, sink, conf, msg, hint)
	}
	return p, writeFileAtomic(p, []byte(b.String()))
}

// writeFileAtomic writes p via a temporary file in the same directory plus a rename.
//
// os.WriteFile would truncate first, and the API serves this file while the UI polls it
// every 3s during a scan: a read that lands in the truncation window sees an empty lead
// list (the page then says "没有可展示的线索"), and a read mid-write can see a torn last
// record. INDEX.md is written the same way for the same reason.
func writeFileAtomic(p string, data []byte) error {
	return writeFileAtomicWithPattern(p, data, ".leads-*")
}

// writeFileAtomicWithPattern is writeFileAtomic with a caller-chosen temp-file prefix.
// A unique same-directory temp name + rename means concurrent writers (srcindex
// rebuilding INDEX.md vs. semgrep patching its block) never collide on a fixed
// ".semgrep.tmp" path and readers never observe a truncated file.
func writeFileAtomicWithPattern(p string, data []byte, pattern string) error {
	tmp, err := os.CreateTemp(filepath.Dir(p), pattern)
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, werr := tmp.Write(data); werr != nil {
		cleanup()
		return werr
	}
	// Durability is best-effort: the rename already gives readers an atomic view, and a
	// filesystem that rejects fsync should not fail the write.
	_ = tmp.Sync()
	if cerr := tmp.Close(); cerr != nil {
		_ = os.Remove(name)
		return cerr
	}
	// CreateTemp uses 0600; every other file in this index is 0644.
	if cerr := os.Chmod(name, 0o644); cerr != nil {
		_ = os.Remove(name)
		return cerr
	}
	if rerr := renameWithRetry(name, p); rerr != nil {
		_ = os.Remove(name)
		return rerr
	}
	return nil
}

// renameRetryAttempts / renameRetryDelay bound the retry loop around os.Rename.
//
// On Windows, replacing a file that a reader (the API polling leads.txt / INDEX.md
// every 3s) currently has open fails with "Access is denied" / a sharing violation.
// A short retry usually succeeds once the read closes, instead of recording a
// successful scan as failed.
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

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// ReadLeads parses leads.txt back into leads. The API uses this instead of caching the
// list a second time in the database: one source of truth, and a rescan cannot leave
// the DB and the file disagreeing.
func ReadLeads(outDir string) ([]Lead, error) {
	p := filepath.Join(outDir, DirName, LeadsFile)
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var out []Lead
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		// 7 columns; the last (hint) may contain spaces but never tabs (sanitised).
		parts := strings.SplitN(line, "\t", 7)
		if len(parts) < 3 {
			continue
		}
		l := Lead{Severity: parts[0], RuleID: parts[1]}
		if i := strings.LastIndex(parts[2], ":"); i > 0 {
			l.RelPath = parts[2][:i]
			if n, cerr := strconv.Atoi(parts[2][i+1:]); cerr == nil {
				l.Line = n
			}
		} else {
			l.RelPath = parts[2]
		}
		if len(parts) > 3 {
			l.Sink = dashEmpty(parts[3])
		}
		if len(parts) > 4 {
			l.Confidence = dashEmpty(parts[4])
		}
		if len(parts) > 5 {
			l.Message = dashEmpty(parts[5])
		}
		if len(parts) > 6 {
			l.Hint = dashEmpty(parts[6])
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

func dashEmpty(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

// ErrNoIndex means INDEX.md does not exist yet, so there is nowhere to hang the pointer.
//
// Not a failure — the leads file is on disk and greppable — but the caller must log it:
// a leads file nobody points at is a file nobody reads, and the only way that happens is
// srcindex failing, which is exactly the kind of silent degradation worth a warning.
var ErrNoIndex = errors.New("sourceref/INDEX.md 不存在，线索未在索引里登记")

// PatchIndexMD appends (or replaces) the leads section in sourceref/INDEX.md.
//
// Best effort by contract: returning an error here must never fail a task. The caller
// logs and moves on — the leads file itself is already on disk and findable by Grep.
func PatchIndexMD(outDir string, res *Result) error {
	if res == nil {
		return errors.New("semgrep: PatchIndexMD 需要扫描结果")
	}
	return patchBlock(outDir, renderBlock(res))
}

// PatchIndexMDFailed replaces the leads section with an explicit failure note.
//
// Why patch on failure at all: the prompts use "INDEX.md 里有没有「静态扫描线索」一节"
// as the ONLY signal that leads.txt is current. If a rescan fails and the block is left
// untouched, the agent reads yesterday's counts as if they described this run — and has
// no timestamp to notice otherwise. The old block is replaced rather than kept, because
// the counts it carried are exactly what would mislead. The leads file itself is left
// alone: it is still the best evidence available, it is just older than it looks.
//
// Returns ErrNoIndex when srcindex never wrote INDEX.md — the same contract as
// PatchIndexMD, so the caller's logging stays one path.
func PatchIndexMDFailed(outDir, detail string) error {
	return patchBlock(outDir, renderFailureBlock(detail, time.Now()))
}

// PatchIndexMDSkipped replaces the leads section with an explicit "not scanned this
// time" note. unavailable/skipped are not scan failures, but leaving an old successful
// block in INDEX.md makes the agent read yesterday's counts as this run's result, so
// when a previous block exists the caller rewrites it with this stale-result warning.
func PatchIndexMDSkipped(outDir, detail string) error {
	return patchBlock(outDir, renderSkippedBlock(detail, time.Now()))
}

// indexPatchLocks serializes read-modify-write of one INDEX.md inside this process.
// A unique temp name fixes the fixed ".semgrep.tmp" collision, but on Windows two
// concurrent os.Rename calls onto the same target still fail with "Access is denied"
// while the destination is open. Per-path locking also keeps concurrent patches from
// losing each other's update.
var indexPatchLocks sync.Map // path string -> *sync.Mutex

func lockIndexPath(p string) func() {
	v, _ := indexPatchLocks.LoadOrStore(p, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// patchBlock replaces the marked section of INDEX.md, leaving the rest of the document
// (which srcindex owns) intact.
func patchBlock(outDir, block string) error {
	p := filepath.Join(outDir, IndexFile)
	unlock := lockIndexPath(p)
	defer unlock()
	cur, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return ErrNoIndex
		}
		return err
	}
	body := stripBlock(string(cur))
	out := strings.TrimRight(body, "\n")
	if out != "" {
		out += "\n\n"
	}
	out += block

	return writeFileAtomicWithPattern(p, []byte(out), ".semgrep-*")
}

// HasIndexBlock reports whether indexPath exists and contains a complete semgrep
// block (start marker followed by end marker). The task-start reuse check uses this:
// leads.txt can be on disk while INDEX.md no longer points at it (a srcindex rebuild
// used to drop the block), in which case the agent would never see the leads.
func HasIndexBlock(indexPath string) bool {
	b, err := os.ReadFile(indexPath)
	if err != nil {
		return false
	}
	return hasBlock(string(b))
}

func hasBlock(doc string) bool {
	_, ok := extractBlock(doc)
	return ok
}

// extractBlock returns the content between the start and end markers (inclusive).
func extractBlock(doc string) (string, bool) {
	i := strings.Index(doc, IndexMarkStart)
	if i < 0 {
		return "", false
	}
	j := strings.Index(doc[i+len(IndexMarkStart):], IndexMarkEnd)
	if j < 0 {
		return "", false
	}
	return doc[i : i+len(IndexMarkStart)+j+len(IndexMarkEnd)], true
}

// HasIndexSuccessBlock reports whether indexPath exists and contains a complete block
// produced by a successful scan — not a failure/skipped/running placeholder. Reuse
// decisions must not treat an old leads.txt plus a "本次未扫描/未成功" block as current.
func HasIndexSuccessBlock(indexPath string) bool {
	b, err := os.ReadFile(indexPath)
	if err != nil {
		return false
	}
	block, ok := extractBlock(string(b))
	if !ok {
		return false
	}
	if !strings.Contains(block, "扫描完成") {
		return false
	}
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		// Status lines are plain bullets; warning lines are blockquotes (`> - ...`) and
		// may legitimately mention skipped paths.
		if !strings.HasPrefix(trimmed, "- ") || strings.Contains(trimmed, "扫描完成") {
			continue
		}
		for _, bad := range []string{"本次未扫描", "本次扫描未成功", "扫描中", "不可用", "跳过"} {
			if strings.Contains(trimmed, bad) {
				return false
			}
		}
	}
	return true
}

// stripBlock removes every previously written block, leaving the original document
// intact. The end marker is searched only after the start marker (a stray end marker in
// the body must not stop the real block from being removed), and the loop cleans up
// duplicate/corrupted blocks instead of leaving them to accumulate on each patch.
func stripBlock(doc string) string {
	for {
		i := strings.Index(doc, IndexMarkStart)
		if i < 0 {
			return doc
		}
		j := strings.Index(doc[i+len(IndexMarkStart):], IndexMarkEnd)
		if j < 0 {
			return doc
		}
		end := i + len(IndexMarkStart) + j + len(IndexMarkEnd)
		doc = doc[:i] + doc[end:]
	}
}

// sanitizeIndexText cleans free-form engine text before it is embedded in INDEX.md:
// oneLine collapses newlines/tabs/control chars, and marker literals are removed in a
// loop so a crafted filename, warning or version string cannot close/open the leads
// block early or inject a second block into the document.
func sanitizeIndexText(s string, max int) string {
	s = oneLine(s, max)
	for {
		before := s
		s = strings.ReplaceAll(s, IndexMarkStart, "")
		s = strings.ReplaceAll(s, IndexMarkEnd, "")
		if s == before {
			break
		}
	}
	return strings.TrimSpace(s)
}

func renderBlock(res *Result) string {
	var b strings.Builder
	b.WriteString(IndexMarkStart + "\n")
	b.WriteString("## 静态扫描线索（Semgrep）\n\n")

	sev := res.BySeverity
	version := dashIfEmpty(sanitizeIndexText(res.Version, 200))
	rulesHash := dashIfEmpty(sanitizeIndexText(res.RulesHash, 200))
	fmt.Fprintf(&b, "- 引擎版本：`%s`　规则集：`%s`\n", version, rulesHash)
	fmt.Fprintf(&b, "- 扫描完成：%s\n", formatScanTime(res.ScannedAt))
	filesText := fmt.Sprintf("%d", res.Files)
	if res.Files < 0 {
		filesText = "未提供"
	}
	fmt.Fprintf(&b, "- 解析文件：%s　扫描自身报错：%d　耗时：%d ms\n", filesText, res.Errors, res.ElapsedMS)
	fmt.Fprintf(&b, "- 命中：共 %d 条（ERROR %d / WARNING %d / INFO %d）\n",
		res.Total, sev[SeverityError], sev[SeverityWarning], sev[SeverityInfo])
	if res.Truncated {
		fmt.Fprintf(&b, "- ⚠️ `index/%s` 只保留了按严重度/置信度排序的前 %d 条，其余未写入：**清单不全**。\n",
			LeadsFile, len(res.Leads))
	}
	if len(res.Warnings) > 0 {
		b.WriteString("\n> ⚠️ 本次扫描的覆盖面可能小于整棵源码树：\n")
		for _, w := range res.Warnings {
			fmt.Fprintf(&b, "> - %s\n", sanitizeIndexText(w, 400))
		}
		b.WriteString(">\n> 「没有命中」在这条前提下不等于「没有这个问题」。\n")
	}
	if res.Errors > 0 {
		b.WriteString("\n> ⚠️ 扫描器自身报错（解析失败等）：\n")
		for _, e := range res.ErrorDetail {
			fmt.Fprintf(&b, "> - `%s`\n", sanitizeIndexText(e, 400))
		}
	}
	b.WriteString("\n| 文件 | 内容 | 用途 |\n| --- | --- | --- |\n")
	fmt.Fprintf(&b, "| `index/%s` | `严重度\\t规则\\t文件:行号\\t类型\\t置信度\\t说明\\t判定提示` | **线索**：静态扫描认为「请求数据可能到达危险点」的位置；第三条带坐标，最后一列是**怎么否掉它** |\n", LeadsFile)
	b.WriteString("\n**这是线索，不是漏洞。** 每一条都必须 Read 到那一行确认参数是否真的可控。\n")
	b.WriteString("\n**与 `index/sinks.txt` 的分工（照这条做，别两边各验一遍）**：\n")
	b.WriteString("同一个 `文件:行号` 同时出现在两张表里时，**以本文件为准**——sinks.txt 是逐行正则\n")
	b.WriteString("看到的「这里有个危险调用」，本文件是「危险调用 + 疑似可控来源」，前者是后者的子集。\n")
	b.WriteString("那一行按本文件最后一列的判定提示验证**一次**就够；只出现在 sinks.txt 的行，说明规则\n")
	b.WriteString("没覆盖该语言或该写法，仍要按 sinks.txt 去看。\n")
	b.WriteString("\n文件可能很大，**用 Grep 按规则名或严重度筛，不要整读**（例如 " +
		"`Grep(pattern=\"^ERROR\", path=\"sourceref/index/leads.txt\", output_mode=\"content\")`）。\n")
	b.WriteString(IndexMarkEnd + "\n")
	return b.String()
}

// renderSkippedBlock is the block left behind when this run did not scan at all
// (engine unavailable, no source tree, range mode). Like the failure block it carries
// no counts; it explicitly warns that any existing leads.txt is from an older run.
func renderSkippedBlock(detail string, at time.Time) string {
	if strings.TrimSpace(detail) == "" {
		detail = "本次未执行扫描，原因未记录"
	}
	var b strings.Builder
	b.WriteString(IndexMarkStart + "\n")
	b.WriteString("## 静态扫描线索（Semgrep）\n\n")
	fmt.Fprintf(&b, "- ⚠️ 本次未扫描/不可用：%s\n", sanitizeIndexText(detail, 400))
	fmt.Fprintf(&b, "- 时间：%s\n", formatScanTime(at))
	b.WriteString("- `index/" + LeadsFile + "`（如果存在）是**上一次**成功扫描的结果，" +
		"可能已过期；不要把它当作本次扫描的产出。\n")
	b.WriteString(IndexMarkEnd + "\n")
	return b.String()
}

// renderFailureBlock is the block left behind when a scan did not produce a new result.
//
// It carries no counts on purpose: keeping the previous numbers would be the exact lie
// this block exists to prevent. The leads file is still on disk and still points at
// real code, so it is described as "older", not "invalid".
func renderFailureBlock(detail string, at time.Time) string {
	if strings.TrimSpace(detail) == "" {
		detail = "扫描未成功，原因未记录"
	}
	var b strings.Builder
	b.WriteString(IndexMarkStart + "\n")
	b.WriteString("## 静态扫描线索（Semgrep）\n\n")
	fmt.Fprintf(&b, "- ⚠️ 本次扫描未成功：%s\n", sanitizeIndexText(detail, 400))
	fmt.Fprintf(&b, "- 时间：%s\n", formatScanTime(at))
	b.WriteString("- `index/" + LeadsFile + "`（如果存在）是**上一次**成功扫描的结果，" +
		"可能已与当前源码不一致；不要把它当作本次扫描的产出。\n")
	b.WriteString(IndexMarkEnd + "\n")
	return b.String()
}

// formatScanTime renders the scan timestamp for INDEX.md. Local time, second precision:
// the reader is a human comparing it against the task log, not a machine parsing ISO.
func formatScanTime(t time.Time) string {
	if t.IsZero() {
		return "未记录"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
