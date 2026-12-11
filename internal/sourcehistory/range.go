package sourcehistory

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const RangeMode = "change_range"
const RangeFile = "range.json"
const MaxRangePatchBytes = 192 << 10
const MaxRangeFiles = 200

type RangeCoverage struct {
	Files          int                 `json:"files"`
	EmptyFiles     int                 `json:"empty_files,omitempty"`
	Missing        int                 `json:"missing"`
	Incomplete     int                 `json:"incomplete_commits"`
	ContextReady   bool                `json:"context_ready"`
	MissingReasons RangeMissingReasons `json:"missing_reasons,omitzero"`
}

type RangeMissingReasons struct {
	NoPatch         int `json:"no_patch,omitempty"`
	InvalidPatch    int `json:"invalid_patch,omitempty"`
	PatchBudget     int `json:"patch_budget,omitempty"`
	InvalidMetadata int `json:"invalid_metadata,omitempty"`
	FileLimit       int `json:"file_limit,omitempty"`
}

func (reasons RangeMissingReasons) Total() int {
	return reasons.NoPatch + reasons.InvalidPatch + reasons.PatchBudget + reasons.InvalidMetadata + reasons.FileLimit
}

type RangeChange struct {
	SHA       string      `json:"sha"`
	Path      string      `json:"path"`
	Previous  string      `json:"previous,omitempty"`
	Status    string      `json:"status"`
	EmptyFile bool        `json:"empty_file,omitempty"`
	Hunks     []RangeHunk `json:"hunks,omitempty"`
}

type RangeHunk struct {
	Heading string      `json:"heading,omitempty"`
	Lines   []RangeLine `json:"lines"`
}

type RangeLine struct {
	Before int    `json:"before,omitempty"`
	After  int    `json:"after,omitempty"`
	Text   string `json:"text"`
}

type RangeGroup struct {
	Path    string        `json:"path"`
	Changes []RangeChange `json:"changes"`
}

type Reference struct {
	Location
	Text string `json:"text"`
}

type RangeBundle struct {
	Groups     []RangeGroup           `json:"groups"`
	References map[string][]Reference `json:"references,omitempty"`
}

func LoadRange(taskDir string) (*RangeBundle, error) {
	raw, err := os.ReadFile(filepath.Join(taskDir, Dir, RangeFile))
	if err != nil {
		return nil, err
	}
	var bundle RangeBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

func RangePath(path string) bool {
	return fs.ValidPath(path) && path != "." && !strings.ContainsAny(path, "\\\x00\r\n") && len(path) <= 512
}

var hunkHeader = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?: (.*))?$`)

func ParseRangePatch(patch string, additions, deletions int) ([]RangeHunk, bool) {
	if patch == "" || len(patch) > MaxRangePatchBytes || !utf8.ValidString(patch) || strings.ContainsRune(patch, 0) {
		return nil, false
	}
	var out []RangeHunk
	var before, after, leftBefore, leftAfter, added, removed int
	for _, raw := range strings.Split(strings.TrimSuffix(patch, "\n"), "\n") {
		if match := hunkHeader.FindStringSubmatch(raw); match != nil {
			if leftBefore != 0 || leftAfter != 0 || len(match[5]) > 512 {
				return nil, false
			}
			values := [4]int{0, 1, 0, 1}
			for index := range values {
				if match[index+1] != "" {
					value, err := strconv.ParseInt(match[index+1], 10, 31)
					if err != nil {
						return nil, false
					}
					values[index] = int(value)
				}
			}
			before, leftBefore, after, leftAfter = values[0], values[1], values[2], values[3]
			if (before == 0 && leftBefore > 0) || (after == 0 && leftAfter > 0) {
				return nil, false
			}
			out = append(out, RangeHunk{Heading: match[5]})
			continue
		}
		if len(out) == 0 || len(raw) == 0 || len(raw) > 1024 {
			return nil, false
		}
		line := RangeLine{Text: raw[1:]}
		switch raw[0] {
		case ' ':
			line.Before, line.After = before, after
		case '+':
			line.After = after
			added++
		case '-':
			line.Before = before
			removed++
		case '\\':
			if raw == `\ No newline at end of file` {
				continue
			}
			return nil, false
		default:
			return nil, false
		}
		if raw[0] != '+' {
			if leftBefore == 0 {
				return nil, false
			}
			before++
			leftBefore--
		}
		if raw[0] != '-' {
			if leftAfter == 0 {
				return nil, false
			}
			after++
			leftAfter--
		}
		hunk := &out[len(out)-1]
		hunk.Lines = append(hunk.Lines, line)
	}
	return out, leftBefore == 0 && leftAfter == 0 && added == additions && removed == deletions && added+removed > 0
}

func GroupChanges(changes []RangeChange) []RangeGroup {
	groups := make(map[string][]RangeChange)
	for _, change := range changes {
		if change.Status == "renamed" && change.Previous != change.Path {
			groups[change.Path] = append(groups[change.Path], groups[change.Previous]...)
			delete(groups, change.Previous)
		}
		groups[change.Path] = append(groups[change.Path], change)
	}
	result := make([]RangeGroup, 0, len(groups))
	for path, rows := range groups {
		result = append(result, RangeGroup{Path: path, Changes: rows})
	}
	slices.SortFunc(result, func(first, second RangeGroup) int { return strings.Compare(first.Path, second.Path) })
	return result
}

// callable matches a call site and captures the LAST segment of the callee, so
// `views.unauthorized_access(` yields `unauthorized_access` rather than `views`.
var callable = regexp.MustCompile(`(?:[A-Za-z_][A-Za-z_0-9]*[ \t]*\.)*([A-Za-z_][A-Za-z_0-9]{2,79})[ \t]*\(`)

// routeCallable matches a Django-style route target. `path('x/', views.foo)` has no
// call parenthesis after the view name, so the call-site pattern above never sees
// it — and the view function is exactly the end-period reference the model needs.
var routeCallable = regexp.MustCompile(`\b(?:path|re_path|url)[ \t]*\([^()\n]*,[ \t]*(?:[A-Za-z_][A-Za-z_0-9]*[ \t]*\.)*([A-Za-z_][A-Za-z_0-9]{2,79})(?:[ \t]*,[^()\n]*)?[ \t]*\)`)

// libraryCallables are builtin / framework call names. They say nothing about the
// change under review and they crowd out the real handlers: a Django repo burns the
// whole per-symbol budget on `path`, `get`, `save` while the view functions keep a
// single `def` line. Skipped at collection time, so they never become keys.
var libraryCallables = map[string]struct{}{
	// Python builtins
	"print": {}, "len": {}, "range": {}, "int": {}, "str": {}, "float": {}, "set": {}, "list": {}, "dict": {},
	"map": {}, "filter": {}, "append": {}, "extend": {}, "split": {}, "strip": {}, "replace": {}, "format": {},
	"lower": {}, "upper": {}, "startswith": {}, "endswith": {}, "open": {}, "read": {}, "write": {}, "close": {},
	"keys": {}, "items": {}, "values": {}, "getattr": {}, "setattr": {}, "hasattr": {}, "isinstance": {},
	"super": {}, "sorted": {}, "enumerate": {}, "zip": {}, "sum": {}, "min": {}, "max": {}, "any": {}, "all": {},
	"locals": {}, "dir": {}, "dumps": {}, "loads": {}, "randint": {}, "choice": {}, "choices": {},
	// Django / ORM
	"CharField": {}, "TextField": {}, "DateTimeField": {}, "IntegerField": {}, "FloatField": {}, "BooleanField": {},
	"EmailField": {}, "URLField": {}, "FileField": {}, "ImageField": {}, "SlugField": {}, "ForeignKey": {},
	"ManyToManyField": {}, "OneToOneField": {}, "BigAutoField": {}, "AutoField": {}, "AddField": {}, "CreateModel": {},
	"RenameField": {}, "AlterField": {}, "DeleteModel": {}, "Migration": {}, "get": {},
	"exclude": {}, "create": {}, "save": {}, "delete": {}, "update": {}, "order_by": {}, "values_list": {},
	"count": {}, "exists": {}, "first": {}, "last": {}, "annotate": {}, "aggregate": {}, "distinct": {},
	"select_related": {}, "prefetch_related": {}, "get_or_create": {}, "update_or_create": {}, "bulk_create": {},
	"path": {}, "Path": {}, "re_path": {}, "include": {}, "resolve": {}, "join": {}, "files": {}, "render": {}, "redirect": {},
	"as_view": {}, "setdefault": {}, "setup": {}, "execute_from_command_line": {}, "get_version": {},
	"get_wsgi_application": {}, "get_asgi_application": {},
}

// addSymbols appends every callable/route target in text that isn't a library name
// and hasn't been seen before, preserving first-seen order.
func addSymbols(names []string, seen map[string]struct{}, text string) []string {
	for _, match := range callable.FindAllStringSubmatch(text, -1) {
		names = addSymbol(names, seen, match[1])
	}
	for _, match := range routeCallable.FindAllStringSubmatch(text, -1) {
		names = addSymbol(names, seen, match[1])
	}
	return names
}

func addSymbol(names []string, seen map[string]struct{}, name string) []string {
	if _, skip := libraryCallables[name]; skip {
		return names
	}
	if _, duplicate := seen[name]; duplicate {
		return names
	}
	seen[name] = struct{}{}
	return append(names, name)
}

func groupSymbols(group RangeGroup) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, change := range group.Changes {
		for _, hunk := range change.Hunks {
			names = addSymbols(names, seen, hunk.Heading)
			for _, line := range hunk.Lines {
				names = addSymbols(names, seen, line.Text)
			}
		}
	}
	return names
}

// MaxGroupSymbols caps the symbols advertised per change group: enough to cover the
// group's real handlers without turning `history_range_scope` into a wall of text.
const MaxGroupSymbols = 8

// maxSymbolReferences is the per-symbol sample budget. 4 used to starve the real
// handlers (a view function had only its `def` line while `path`/`get` filled up);
// 8 leaves room for the definition, the route and a few call sites.
const maxSymbolReferences = 8

// Symbols returns the group's shared symbols, deduplicated and capped for callers
// that hand them back to the model (history_range_scope).
func (group RangeGroup) Symbols() []string {
	names := groupSymbols(group)
	if len(names) > MaxGroupSymbols {
		return names[:MaxGroupSymbols]
	}
	return names
}

func (bundle *RangeBundle) SymbolGroups(symbol string) []int {
	var groups []int
	for index, group := range bundle.Groups {
		if slices.Contains(groupSymbols(group), symbol) {
			groups = append(groups, index+1)
		}
	}
	return groups
}

func (bundle *RangeBundle) CollectReferences(root, tip string) error {
	names := make(map[string][]Reference)
collect:
	for _, group := range bundle.Groups {
		for _, name := range groupSymbols(group) {
			if len(names) >= 96 {
				break collect
			}
			switch name {
			case "for", "while", "switch", "case", "return", "catch", "function", "require", "import", "print", "println", "raise":
				continue
			}
			names[name] = nil
		}
	}
	if len(names) == 0 {
		return nil
	}
	var scanned int64
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "vendor":
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 256<<10 || info.Size() == 0 {
			return nil
		}
		if scanned+info.Size() > 24<<20 {
			return fs.SkipAll
		}
		local, err := filepath.Rel(root, path)
		if err != nil || !RangePath(filepath.ToSlash(local)) {
			return nil
		}
		scanned += info.Size()
		file, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 256<<10)
		for number := 1; scanner.Scan(); number++ {
			text := scanner.Text()
			if len(text) > 480 || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
				continue
			}
			loc := Location{SHA: tip, Path: filepath.ToSlash(local), Line: number}
			record := func(symbol string) {
				refs, ok := names[symbol]
				if ok && len(refs) < maxSymbolReferences && (len(refs) == 0 || refs[len(refs)-1].Location != loc) {
					names[symbol] = append(refs, Reference{Location: loc, Text: text})
				}
			}
			for _, match := range callable.FindAllStringSubmatch(text, -1) {
				record(match[1])
			}
			for _, match := range routeCallable.FindAllStringSubmatch(text, -1) {
				record(match[1])
			}
		}
		return scanner.Err()
	})
	if err == nil {
		bundle.References = names
	}
	return err
}

func (m *Manifest) VerifyRangeImpact(bundle *RangeBundle, input Impact) (*Impact, string, error) {
	if m.Mode != RangeMode || input.Introduced == nil || len(input.Versions) != 0 {
		return nil, "", errors.New("区间审计必须以实际改动行为引入证据，且不接受标签结论")
	}
	order, parents := make(map[string]int), make(map[string]string)
	for index, commit := range m.Commits {
		order[commit.SHA], parents[commit.SHA] = index+1, commit.Parent
	}
	verify := func(at *Location) (Location, int, string, bool) {
		if at == nil || order[at.SHA] == 0 || at.Line < 1 || (at.Side != "" && at.Side != "before" && at.Side != "after") {
			return Location{}, 0, "", false
		}
		for index, group := range bundle.Groups {
			for _, change := range group.Changes {
				if change.SHA != at.SHA {
					continue
				}
				for _, hunk := range change.Hunks {
					for _, line := range hunk.Lines {
						if at.Side == "before" && change.Previous == at.Path && line.Before == at.Line && line.After == 0 && parents[at.SHA] != "" {
							return Location{SHA: at.SHA, Revision: parents[at.SHA], Path: at.Path, Line: at.Line, Side: "before"}, index, line.Text, true
						}
						if at.Side != "before" && change.Path == at.Path && line.After == at.Line && line.Before == 0 {
							return Location{SHA: at.SHA, Path: at.Path, Line: at.Line}, index, line.Text, true
						}
					}
				}
			}
		}
		return Location{}, 0, "", false
	}
	intro, group, text, ok := verify(input.Introduced)
	if !ok {
		return nil, "", errors.New("引入位置必须是区间内实际增加或删除的行")
	}
	result := &Impact{Mode: RangeMode, RepoURL: m.RepoURL, Observed: intro, Introduced: &intro, PeriodStatus: "unknown", Versions: []Version{}}
	evidence := fmt.Sprintf("引入 %s %s:%d\n%s", intro.SHA, intro.Path, intro.Line, text)
	linked := input.Symbol != "" && slices.Contains(groupSymbols(bundle.Groups[group]), input.Symbol)
	endSource, endGroup, endText := intro, group, text
	if input.Fixed != nil {
		fixed, fixedGroup, fixedText, ok := verify(input.Fixed)
		if !ok || order[fixed.SHA] <= order[intro.SHA] || (fixedGroup != group && !(linked && slices.Contains(groupSymbols(bundle.Groups[fixedGroup]), input.Symbol))) {
			return nil, "", errors.New("修复位置必须是同一变更链或共享符号上的后续实际改动")
		}
		result.Fixed = &fixed
		endSource, endGroup, endText = fixed, fixedGroup, fixedText
		evidence += fmt.Sprintf("\n\n修复 %s %s:%d\n%s", fixed.SHA, fixed.Path, fixed.Line, fixedText)
	}
	verifyRef := func(at *Location, field, label string) (*Location, error) {
		if at == nil {
			return nil, nil
		}
		candidate := *at
		if candidate.Side == "after" {
			candidate.Side = ""
		}
		if linked {
			for _, ref := range bundle.References[input.Symbol] {
				if at.SHA == m.Tip && ref.Location == candidate {
					evidence += fmt.Sprintf("\n\n%s %s %s:%d\n%s", label, at.SHA, at.Path, at.Line, ref.Text)
					result.Symbol = input.Symbol
					return &ref.Location, nil
				}
			}
		}
		return nil, fmt.Errorf("%s 必须从符号 %s 的期末引用点中选择：\n%s\n调用 history_range_context(symbol=%q) 可查看全部可用位置",
			field, input.Symbol, describeReferences(bundle.References[input.Symbol]), input.Symbol)
	}
	// requireLinked explains the two distinct ways the shared symbol can be wrong:
	// it was omitted, or it does not belong to the group the introduced line lives in.
	// They used to collapse into the same "context must be an end reference" text,
	// which made five of the observed failures impossible to diagnose.
	requireLinked := func(field string) error {
		groupRow := bundle.Groups[group]
		if input.Symbol == "" {
			return fmt.Errorf("%s 需要提供 symbol：从引入位置所在变更组（组 %d：%s）的共享符号中选择；该组可用符号：%s",
				field, group+1, groupRow.Path, describeSymbols(groupRow))
		}
		if !linked {
			return fmt.Errorf("符号 %s 不在引入位置所在变更组（组 %d：%s）的补丁中；该组可用符号：%s",
				input.Symbol, group+1, groupRow.Path, describeSymbols(groupRow))
		}
		return nil
	}
	var err error
	if input.Affected != nil {
		if err := requireLinked("affected"); err != nil {
			return nil, "", err
		}
	}
	if result.Affected, err = verifyRef(input.Affected, "affected", "受影响位置（上下文）"); err != nil {
		return nil, "", err
	}
	if input.AtEnd != nil {
		endChanges := bundle.Groups[endGroup].Changes
		last := endChanges[len(endChanges)-1]
		at := input.AtEnd
		if endSource.Side == "" && last.SHA == endSource.SHA && last.Path == endSource.Path && at.SHA == m.Tip &&
			at.Path == endSource.Path && at.Line == endSource.Line && (at.Side == "" || at.Side == "after") {
			result.AtEnd = &Location{SHA: m.Tip, Path: endSource.Path, Line: endSource.Line}
			evidence += fmt.Sprintf("\n\n期末核对 %s %s:%d\n%s", m.Tip, endSource.Path, endSource.Line, endText)
		} else {
			if err := requireLinked("at_end"); err != nil {
				return nil, "", err
			}
			if result.AtEnd, err = verifyRef(input.AtEnd, "at_end", "期末核对"); err != nil {
				return nil, "", err
			}
		}
	}
	// 覆盖率是“整段区间里所有文件是否都拿到补丁”，任何一个图片/二进制都会让它为假。
	// 拿它当单条 finding 的门槛会让 period_status 永远停在 unknown，所以只看该
	// finding 的期末变更组本身是否有可核对的补丁。
	if coverage := m.RangeCoverage; result.AtEnd != nil && m.CommitsComplete && coverage != nil && coverage.Incomplete == 0 && bundle.Groups[endGroup].HasPatch() {
		switch {
		case result.Fixed != nil && input.PeriodStatus == "fixed":
			result.PeriodStatus = "fixed"
		case result.Fixed == nil && input.PeriodStatus == "open":
			result.PeriodStatus = "open"
		}
	}
	return result, evidence, nil
}

// HasPatch reports whether the group carries at least one auditable patch (or an
// explicitly verified empty file).
func (g RangeGroup) HasPatch() bool {
	for _, change := range g.Changes {
		if len(change.Hunks) > 0 || change.EmptyFile {
			return true
		}
	}
	return false
}

// describeSymbols renders the group's usable symbols for an error message.
func describeSymbols(group RangeGroup) string {
	names := group.Symbols()
	if len(names) == 0 {
		return "（无）"
	}
	return strings.Join(names, ", ")
}

// describeReferences renders the end-period reference samples a symbol actually has,
// so a rejected affected/at_end can be corrected without another round of guessing.
func describeReferences(refs []Reference) string {
	if len(refs) == 0 {
		return "  （该符号没有收集到期末引用样本）"
	}
	lines := make([]string, 0, len(refs))
	for _, ref := range refs {
		text := strings.TrimSpace(ref.Text)
		if runes := []rune(text); len(runes) > 120 {
			text = string(runes[:120]) + "…"
		}
		sha := ref.SHA
		if len(sha) > 8 {
			sha = sha[:8]
		}
		lines = append(lines, fmt.Sprintf("  %s %s:%d  %s", sha, ref.Path, ref.Line, text))
	}
	return strings.Join(lines, "\n")
}
