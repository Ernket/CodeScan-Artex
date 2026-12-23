package greptool

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// skipDirs matches norma's pure-Go fallback. (ripgrep uses its own ignore
// rules instead; this list only applies when rg is unavailable/failed.)
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true}

// runGo is the in-process fallback. It keeps norma's output formats but uses
// the same bounded collector and honours context cancellation/timeout.
func (t *grepTool) runGo(parent context.Context, req grepRequest, re *regexp.Regexp) grepOutcome {
	ctx, cancel := context.WithTimeout(parent, t.timeout)
	defer cancel()

	col := &lineCollector{offset: req.offset, limit: req.limit}
	typeGlobs := rgTypeGlobs(req.typ)
	scan := func(path, base string) {
		if ctx.Err() != nil || col.stopped() {
			return
		}
		scanFileGo(ctx, path, base, re, req, col)
	}

	info, err := os.Stat(req.root)
	if err != nil {
		return grepOutcome{errText: fmt.Sprintf("Error: %v", err)}
	}
	if info.IsDir() {
		_ = filepath.WalkDir(req.root, func(p string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if p != req.root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			// Never follow symlinks from inside the tree: a link can point out
			// of the allowed root even though the requested root itself is safe.
			if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
				return nil
			}
			base := filepath.Base(p)
			if req.glob != "" {
				if ok, _ := filepath.Match(req.glob, base); !ok {
					return nil
				}
			}
			if len(typeGlobs) > 0 && !matchAnyGlob(typeGlobs, base) {
				return nil
			}
			scan(p, req.root)
			if col.stopped() {
				return fs.SkipAll
			}
			return nil
		})
	} else if info.Mode().IsRegular() {
		scan(req.root, filepath.Dir(req.root))
	}

	if col.stopped() {
		return col.outcome()
	}
	if parent.Err() != nil {
		return grepOutcome{errText: ctxErrorText(parent, t.timeout)}
	}
	if ctx.Err() != nil {
		return grepOutcome{errText: fmt.Sprintf("Error: Grep timed out after %s; narrow the path/pattern or add glob/type filters", t.timeout)}
	}
	return col.outcome()
}

func scanFileGo(ctx context.Context, path, base string, re *regexp.Regexp, req grepRequest, col *lineCollector) {
	if info, err := os.Stat(path); err != nil {
		return
	} else if info.Size() > MaxGoFileBytes {
		col.truncated = true
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || isBinary(data) {
		return
	}
	rel := path
	if r, err := filepath.Rel(base, path); err == nil {
		rel = r
	}
	lines := strings.Split(string(data), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1] // drop the empty element from a trailing newline
	}

	var matches []int
	if req.multi {
		lineStart := make([]int, len(lines))
		off := 0
		for i, ln := range lines {
			lineStart[i] = off
			off += len(ln) + 1
		}
		hit := make([]bool, len(lines))
		for _, loc := range re.FindAllIndex(data, -1) {
			s, e := loc[0], loc[1]
			for i := range lines {
				ls, le := lineStart[i], lineStart[i]+len(lines[i])
				if s <= le && e > ls {
					hit[i] = true
				}
			}
		}
		for i, h := range hit {
			if h {
				matches = append(matches, i)
			}
		}
	} else {
		for i, ln := range lines {
			if i&1023 == 0 && ctx.Err() != nil {
				return
			}
			if re.MatchString(ln) {
				matches = append(matches, i)
			}
		}
	}
	if len(matches) == 0 {
		return
	}
	if req.mode != "content" {
		if req.mode == "count" {
			col.add(fmt.Sprintf("%s: %d", rel, len(matches)))
		} else {
			col.add(rel)
		}
		return
	}

	isMatch := make(map[int]bool, len(matches))
	for _, m := range matches {
		isMatch[m] = true
	}
	var order []int
	seen := map[int]bool{}
	for _, m := range matches {
		lo, hi := m-req.before, m+req.after
		if lo < 0 {
			lo = 0
		}
		if hi >= len(lines) {
			hi = len(lines) - 1
		}
		for j := lo; j <= hi; j++ {
			if !seen[j] {
				seen[j] = true
				order = append(order, j)
			}
		}
	}
	sort.Ints(order)

	hasContext := req.before > 0 || req.after > 0
	prev := -2
	for _, j := range order {
		if ctx.Err() != nil || col.stopped() {
			return
		}
		if hasContext && prev >= 0 && j != prev+1 {
			if !col.add("--") {
				return
			}
		}
		sep := "-"
		if isMatch[j] {
			sep = ":"
		}
		var line string
		if req.showLine {
			line = fmt.Sprintf("%s%s%d%s%s", rel, sep, j+1, sep, lines[j])
		} else {
			line = fmt.Sprintf("%s%s%s", rel, sep, lines[j])
		}
		if !col.add(line) {
			return
		}
		prev = j
	}
}

func rgTypeGlobs(t string) []string {
	if t == "" {
		return nil
	}
	if g, ok := rgFileTypes[strings.ToLower(t)]; ok {
		return g
	}
	return []string{"*." + t}
}

func matchAnyGlob(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
	}
	return false
}

// isBinary uses the same heuristic as norma: a NUL byte in the first 8000 bytes.
func isBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}
