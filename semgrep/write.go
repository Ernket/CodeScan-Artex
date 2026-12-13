package semgrep

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
	p := filepath.Join(idxDir, LeadsFile)
	if res == nil || len(res.Leads) == 0 {
		// An empty file is the honest answer for "scanned, nothing found"; a missing
		// file is indistinguishable from "never scanned".
		return p, writeFileAtomic(p, nil)
	}
	var b strings.Builder
	for _, l := range res.Leads {
		fmt.Fprintf(&b, "%s\t%s\t%s:%d\t%s\t%s\t%s\t%s\n",
			l.Severity, l.RuleID, l.RelPath, l.Line,
			emptyDash(l.Sink), emptyDash(l.Confidence), emptyDash(l.Message), emptyDash(l.Hint))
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
	tmp, err := os.CreateTemp(filepath.Dir(p), ".leads-*")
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
	if cerr := tmp.Close(); cerr != nil {
		_ = os.Remove(name)
		return cerr
	}
	// CreateTemp uses 0600; every other file in this index is 0644.
	if cerr := os.Chmod(name, 0o644); cerr != nil {
		_ = os.Remove(name)
		return cerr
	}
	if rerr := os.Rename(name, p); rerr != nil {
		_ = os.Remove(name)
		return rerr
	}
	return nil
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

// patchBlock replaces the marked section of INDEX.md, leaving the rest of the document
// (which srcindex owns) intact.
func patchBlock(outDir, block string) error {
	p := filepath.Join(outDir, IndexFile)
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

	tmp := p + ".semgrep.tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// stripBlock removes a previously written block, leaving the original document intact.
func stripBlock(doc string) string {
	i := strings.Index(doc, IndexMarkStart)
	if i < 0 {
		return doc
	}
	j := strings.Index(doc, IndexMarkEnd)
	if j < 0 || j < i {
		return doc
	}
	return doc[:i] + doc[j+len(IndexMarkEnd):]
}

func renderBlock(res *Result) string {
	var b strings.Builder
	b.WriteString(IndexMarkStart + "\n")
	b.WriteString("## 静态扫描线索（Semgrep）\n\n")

	sev := res.BySeverity
	fmt.Fprintf(&b, "- 引擎版本：`%s`　规则集：`%s`\n", dashIfEmpty(res.Version), dashIfEmpty(res.RulesHash))
	fmt.Fprintf(&b, "- 扫描完成：%s\n", formatScanTime(res.ScannedAt))
	fmt.Fprintf(&b, "- 解析文件：%d　扫描自身报错：%d　耗时：%d ms\n", res.Files, res.Errors, res.ElapsedMS)
	fmt.Fprintf(&b, "- 命中：共 %d 条（ERROR %d / WARNING %d / INFO %d）\n",
		res.Total, sev[SeverityError], sev[SeverityWarning], sev[SeverityInfo])
	if res.Truncated {
		fmt.Fprintf(&b, "- ⚠️ `index/%s` 只保留了按严重度排序的前 %d 条，其余未写入：**清单不全**。\n",
			LeadsFile, len(res.Leads))
	}
	if len(res.Warnings) > 0 {
		b.WriteString("\n> ⚠️ 本次扫描的覆盖面可能小于整棵源码树：\n")
		for _, w := range res.Warnings {
			fmt.Fprintf(&b, "> - %s\n", w)
		}
		b.WriteString(">\n> 「没有命中」在这条前提下不等于「没有这个问题」。\n")
	}
	if res.Errors > 0 {
		b.WriteString("\n> 扫描器自身报错（解析失败等）：\n")
		for _, e := range res.ErrorDetail {
			fmt.Fprintf(&b, "> - `%s`\n", e)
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
	b.WriteString("\n文件可能很大，**用 Grep 按规则名或严重度筛，不要整读**。\n")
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
	fmt.Fprintf(&b, "- ⚠️ 本次扫描未成功：%s\n", oneLine(detail, 400))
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
