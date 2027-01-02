package semgrep

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

func writeFixture(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInspectRulesDirRejectsNonStringMetadata(t *testing.T) {
	cases := []struct {
		name      string
		metadata  string
		wantField string
	}{
		{"category number", "category: 123\n      subcategory: x\n      confidence: HIGH\n      audit-hint: h", "metadata.category"},
		{"subcategory sequence", "subcategory: [a, b]\n      confidence: HIGH\n      audit-hint: h", "metadata.subcategory"},
		{"confidence bool", "subcategory: x\n      confidence: true\n      audit-hint: h", "metadata.confidence"},
		{"impact number", "subcategory: x\n      confidence: HIGH\n      impact: 1.5\n      audit-hint: h", "metadata.impact"},
		{"audit-hint number", "subcategory: x\n      confidence: HIGH\n      audit-hint: 42", "metadata.audit-hint"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			body := "rules:\n  - id: audit.x\n    metadata:\n      " + c.metadata + "\n"
			if err := os.WriteFile(filepath.Join(dir, "r.yml"), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			_, _, err := InspectRulesDir(dir)
			if err == nil {
				t.Fatalf("non-string %s should be rejected", c.wantField)
			}
			msg := err.Error()
			if !strings.Contains(msg, "r.yml") || !strings.Contains(msg, c.wantField) || !strings.Contains(msg, "字符串标量") {
				t.Fatalf("error should name file and field: %v", err)
			}
		})
	}

	// Quoted numbers are strings and must still be accepted.
	dir := t.TempDir()
	body := "rules:\n  - id: audit.quoted\n    metadata:\n      subcategory: x\n      confidence: HIGH\n      audit-hint: \"42\"\n"
	if err := os.WriteFile(filepath.Join(dir, "q.yml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InspectRulesDir(dir); err != nil {
		t.Fatalf("quoted string metadata should be accepted: %v", err)
	}
}

func TestParseTolerantMetadata(t *testing.T) {
	root := t.TempDir()
	raw := `{
  "results": [
    {"check_id":"r1","path":"a.php","start":{"line":1},
     "extra":{"message":"m","severity":"WARNING",
       "metadata":{"category":123,"subcategory":456,"confidence":true,"impact":false,"audit-hint":789}}},
    {"check_id":"r2","path":"b.php","start":{"line":2},
     "extra":{"message":"m2","severity":"ERROR","metadata":"not-an-object"}},
    {"check_id":"r3","path":"c.php","start":{"line":3},
     "extra":{"message":"m3","severity":"INFO",
       "metadata":{"subcategory":["x"],"confidence":{"a":1},"audit-hint":null}}}
  ],
  "errors": [],
  "paths": {"scanned": ["a.php","b.php","c.php"]}
}`
	res, err := parse(root, []byte(raw))
	if err != nil {
		t.Fatalf("numeric/bool metadata must not fail report decode: %v", err)
	}
	if res.Total != 3 || len(res.Leads) != 3 {
		t.Fatalf("total=%d leads=%d, want 3/3: %+v", res.Total, len(res.Leads), res.Leads)
	}
	byID := map[string]Lead{}
	for _, l := range res.Leads {
		byID[l.RuleID] = l
	}
	if l := byID["r1"]; l.Sink != "456" || l.Confidence != "TRUE" || l.Hint != "789" {
		t.Fatalf("numeric/bool metadata not converted to text: %+v", l)
	}
	if l := byID["r2"]; l.Sink != "" || l.Confidence != "" || l.Hint != "" {
		t.Fatalf("non-object metadata should yield empty fields: %+v", l)
	}
	if l := byID["r3"]; l.Sink != "" || l.Confidence != "" || l.Hint != "" {
		t.Fatalf("array/object/null metadata should yield empty fields: %+v", l)
	}
}

func TestStripBlockHandlesStrayEndAndDuplicates(t *testing.T) {
	doc := "head\n" + IndexMarkEnd + "\n" +
		IndexMarkStart + "\nblock1\n" + IndexMarkEnd + "\nmid\n" +
		IndexMarkStart + "\nblock2\n" + IndexMarkEnd + "\ntail\n"
	out := stripBlock(doc)
	if strings.Contains(out, IndexMarkStart) || strings.Contains(out, "block1") || strings.Contains(out, "block2") {
		t.Fatalf("blocks not removed:\n%s", out)
	}
	for _, want := range []string{"head", "mid", "tail"} {
		if !strings.Contains(out, want) {
			t.Fatalf("original content %q lost:\n%s", want, out)
		}
	}
}

func TestPatchIndexMDStrayEndMarkerNoDuplicateBlocks(t *testing.T) {
	dir := t.TempDir()
	orig := "# 源码索引\n\n正文先有结束标记：\n" + IndexMarkEnd + "\n"
	indexPath := filepath.Join(dir, IndexFile)
	if err := os.WriteFile(indexPath, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	res := &Result{
		Total: 2, Files: 3, Version: "1.2.3", RulesHash: "h",
		BySeverity: map[string]int{SeverityError: 2}, ScannedAt: time.Now(),
	}
	for i := 0; i < 3; i++ {
		if err := PatchIndexMD(dir, res); err != nil {
			t.Fatalf("patch %d: %v", i, err)
		}
	}
	doc := string(mustRead(t, indexPath))
	if n := strings.Count(doc, IndexMarkStart); n != 1 {
		t.Fatalf("start marker appears %d times, want 1:\n%s", n, doc)
	}
	if n := strings.Count(doc, "## 静态扫描线索（Semgrep）"); n != 1 {
		t.Fatalf("block appears %d times, want 1:\n%s", n, doc)
	}
	if !strings.Contains(doc, "正文先有结束标记") {
		t.Fatalf("original body lost:\n%s", doc)
	}
	if !HasIndexBlock(indexPath) {
		t.Fatal("patched document should still contain a complete block")
	}
}

func TestRenderBlockSanitizesInjectedMarkers(t *testing.T) {
	res := &Result{
		Version:     "1.2.3\n" + IndexMarkEnd + "\n" + IndexMarkStart + "\n# 注入标题",
		RulesHash:   "hash\n" + IndexMarkStart,
		Warnings:    []string{"warn line\n" + IndexMarkEnd + " trailing", "split\n<!--\nsemgrep-leads:start\n-->\nend"},
		ErrorDetail: []string{"err\n" + IndexMarkStart + " tail"},
		Errors:      1,
		BySeverity:  map[string]int{SeverityError: 1},
		ScannedAt:   time.Now(),
	}
	block := renderBlock(res)
	if n := strings.Count(block, IndexMarkStart); n != 1 {
		t.Fatalf("start marker appears %d times, want 1:\n%s", n, block)
	}
	if n := strings.Count(block, IndexMarkEnd); n != 1 {
		t.Fatalf("end marker appears %d times, want 1:\n%s", n, block)
	}
	if strings.Contains(block, "\n# 注入标题") {
		t.Fatalf("newline from Version was not collapsed:\n%s", block)
	}
	foundWarn, foundErr, foundVersion := false, false, false
	for _, line := range strings.Split(block, "\n") {
		if strings.Contains(line, "warn line") {
			foundWarn = true
			if !strings.Contains(line, "trailing") {
				t.Fatalf("warning tail lost: %q", line)
			}
		}
		if strings.Contains(line, "split") {
			if !strings.Contains(line, "end") || strings.Contains(line, IndexMarkStart) {
				t.Fatalf("marker split across lines not sanitised: %q", line)
			}
		}
		if strings.Contains(line, "err") && strings.Contains(line, "tail") {
			foundErr = true
		}
		if strings.Contains(line, "引擎版本") && strings.Contains(line, "1.2.3") {
			foundVersion = true
		}
	}
	if !foundWarn || !foundErr || !foundVersion {
		t.Fatalf("sanitised lines missing (warn=%v err=%v version=%v):\n%s", foundWarn, foundErr, foundVersion, block)
	}
}

func TestHiddenEnvTargetsSensitiveDotfilesAndCaseInsensitive(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{
		".ENV", ".env.prod", ".npmrc", ".netrc", ".git-credentials", ".pypirc",
		"sub/.npmrc", ".env.example",
	} {
		writeFixture(t, root, rel, "X=1\n")
	}
	targets, _ := hiddenEnvTargets(context.Background(), root, Defaults().MaxTargetBytes)
	var rel []string
	for _, p := range targets {
		r, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		rel = append(rel, filepath.ToSlash(r))
	}
	sort.Strings(rel)
	want := []string{".ENV", ".env.prod", ".git-credentials", ".netrc", ".npmrc", ".pypirc"}
	if strings.Join(rel, ",") != strings.Join(want, ",") {
		t.Fatalf("targets = %v, want %v", rel, want)
	}
}

func TestHiddenEnvTargetsExcludeDerivedAndSymlinkRoot(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "customdir/.env", "A=1\n")
	writeFixture(t, root, "build/.env", "B=2\n")
	targets, warnings := hiddenEnvTargetsWithExclude(context.Background(), root, Defaults().MaxTargetBytes, []string{"customdir"})
	if len(targets) != 1 || filepath.ToSlash(targets[0]) != filepath.ToSlash(filepath.Join(root, "build", ".env")) {
		t.Fatalf("targets = %v, want build/.env only", targets)
	}
	joined := strings.Join(warnings, "；")
	if !strings.Contains(joined, "customdir/") || strings.Contains(joined, "build/") {
		t.Fatalf("exclude warning should mention customdir only: %v", warnings)
	}

	// A symlinked srcRoot must still be walked, with returned paths expressed under the
	// caller's srcRoot.
	realRoot := t.TempDir()
	writeFixture(t, realRoot, ".env", "C=3\n")
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "src-link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlink not supported here: %v", err)
	}
	got, _ := hiddenEnvTargets(context.Background(), link, Defaults().MaxTargetBytes)
	if len(got) != 1 {
		t.Fatalf("symlink root targets = %v, want 1", got)
	}
	rel, err := filepath.Rel(link, got[0])
	if err != nil || filepath.ToSlash(rel) != ".env" {
		t.Fatalf("symlink root target = %q (rel=%q, err=%v), want .env under link", got[0], rel, err)
	}
	if _, err := os.Stat(got[0]); err != nil {
		t.Fatalf("target not accessible: %v", err)
	}
}

func TestEnvTargetArgRelativeAndBudget(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "backend", ".env.local")
	got, ok := envTargetArg(root, target)
	if !ok || got != "backend/.env.local" {
		t.Fatalf("envTargetArg = %q, %v; want backend/.env.local", got, ok)
	}
	if _, ok := envTargetArg(root, filepath.Join(filepath.Dir(root), "outside.env")); ok {
		t.Fatal("outside target must not be converted to a relative arg")
	}

	// 200 targets under a long absolute root: absolute args would exceed Windows' 32767
	// character limit, relative args stay well under the budget.
	base := t.TempDir()
	longRoot := filepath.Join(base, strings.Repeat("r", 200))
	if err := os.MkdirAll(longRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	var many []string
	for i := 0; i < maxHiddenEnvTargets; i++ {
		many = append(many, filepath.Join(longRoot, fmt.Sprintf(".env.%03d", i)))
	}
	args, dropped := envTargetArgs(longRoot, many)
	if dropped != 0 || len(args) != len(many) {
		t.Fatalf("relative conversion dropped %d of %d targets", dropped, len(many))
	}
	absTotal, relTotal := 0, 0
	for i, a := range args {
		if filepath.IsAbs(a) {
			t.Fatalf("arg %d is absolute: %q", i, a)
		}
		relTotal += len(a) + 1
	}
	for _, m := range many {
		absTotal += len(m) + 1
	}
	if absTotal <= 32767 {
		t.Fatalf("fixture absolute args only %d chars, need > 32767 to exercise Windows limit", absTotal)
	}
	if relTotal > maxEnvTargetArgBytes {
		t.Fatalf("relative args total %d > budget %d", relTotal, maxEnvTargetArgBytes)
	}

	// Paths whose relative forms still exceed the total budget are dropped and counted.
	var huge []string
	for i := 0; i < maxHiddenEnvTargets; i++ {
		huge = append(huge, filepath.Join(root, strings.Repeat("d", 80), fmt.Sprintf(".env.%03d", i)))
	}
	args, dropped = envTargetArgs(root, huge)
	if dropped == 0 || len(args) == 0 || len(args)+dropped != len(huge) {
		t.Fatalf("budget truncation: kept=%d dropped=%d total=%d", len(args), dropped, len(huge))
	}
}

func TestInspectRulesDirLimits(t *testing.T) {
	t.Run("file count", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < maxRuleFiles+1; i++ {
			name := fmt.Sprintf("r%04d.yml", i)
			if err := os.WriteFile(filepath.Join(dir, name), []byte("rules: []\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := InspectRulesDir(dir)
		if err == nil || !strings.Contains(err.Error(), "数量超过上限") || !strings.Contains(err.Error(), fmt.Sprint(maxRuleFiles)) {
			t.Fatalf("file count limit not enforced: %v", err)
		}
	})
	t.Run("total bytes", func(t *testing.T) {
		dir := t.TempDir()
		blob := bytes.Repeat([]byte("a"), maxRuleFileBytes)
		files := maxRuleTotalBytes/maxRuleFileBytes + 1 // 9 files of 4 MiB = 36 MiB
		for i := 0; i < files; i++ {
			name := fmt.Sprintf("r%02d.yml", i)
			if err := os.WriteFile(filepath.Join(dir, name), blob, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := InspectRulesDir(dir)
		if err == nil || !strings.Contains(err.Error(), "总大小超过上限") {
			t.Fatalf("total size limit not enforced: %v", err)
		}
	})
}

func TestVersionNegativeCache(t *testing.T) {
	stub := buildRunStub(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(stub), "version-fail"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := Runner{Bin: stub}
	if v := Version(context.Background(), r, ""); v != "" {
		t.Fatalf("failing stub returned version %q", v)
	}
	if v := Version(context.Background(), r, ""); v != "" {
		t.Fatalf("cached failure returned version %q", v)
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(stub), "version-count"))
	if err != nil {
		t.Fatalf("version-count missing: %v", err)
	}
	if n := len(strings.Split(strings.TrimSpace(string(b)), "\n")); n != 1 {
		t.Fatalf("--version invoked %d times, want 1 (negative cache): %q", n, b)
	}

	// A canceled context must return immediately without starting a probe.
	stub2 := buildRunStub(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if v := Version(ctx, Runner{Bin: stub2}, ""); v != "" {
		t.Fatalf("canceled Version = %q, want empty", v)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(stub2), "version-count")); !os.IsNotExist(err) {
		t.Fatalf("canceled Version still spawned a probe: %v", err)
	}
}

func TestEmbeddedRulesMetadataContract(t *testing.T) {
	files, names, err := embeddedRules()
	if err != nil {
		t.Fatalf("embeddedRules: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("no embedded rule files")
	}
	for _, n := range names {
		if err := validateRuleFile(n, files[n]); err != nil {
			t.Errorf("规则文件 %s 未通过 validateRuleFile: %v", n, err)
		}
		var doc struct {
			Rules []struct {
				ID       string `yaml:"id"`
				Metadata struct {
					AuditHint string `yaml:"audit-hint"`
				} `yaml:"metadata"`
			} `yaml:"rules"`
		}
		if err := yaml.Unmarshal(files[n], &doc); err != nil {
			t.Errorf("规则文件 %s YAML 解析失败: %v", n, err)
			continue
		}
		for _, r := range doc.Rules {
			hint := oneLine(r.Metadata.AuditHint, 0)
			if count := utf8.RuneCountInString(hint); count > 400 {
				t.Errorf("规则 %s 的 audit-hint 折叠空白后为 %d rune，超过 400 上限", r.ID, count)
			}
		}
	}
}
