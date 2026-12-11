package sourcehistory

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRangeImpactRetainsBrokenAndRestoredBehavior(t *testing.T) {
	baseline := strings.Repeat("a", 40)
	broken := strings.Repeat("b", 40)
	fixed := strings.Repeat("c", 40)
	bad, ok := ParseRangePatch("@@ -1,2 +1,2 @@ func resolveScope() {\n func resolveScope() {\n-  checkScope()\n+  loadScope()", 1, 1)
	if !ok {
		t.Fatal("introducing patch rejected")
	}
	good, ok := ParseRangePatch("@@ -1,2 +1,2 @@ func resolveScope() {\n func resolveScope() {\n-  loadScope()\n+  checkScope()", 1, 1)
	if !ok {
		t.Fatal("restoring patch rejected")
	}
	manifest := Manifest{Mode: RangeMode, Baseline: baseline, Tip: fixed, CommitsComplete: true,
		RangeCoverage: &RangeCoverage{Files: 2, ContextReady: true}, Commits: []Commit{{SHA: broken, Parent: baseline}, {SHA: fixed, Parent: broken}}}
	bundle := RangeBundle{Groups: GroupChanges([]RangeChange{
		{SHA: broken, Path: "policy.go", Previous: "policy.go", Hunks: bad},
		{SHA: fixed, Path: "policy.go", Previous: "policy.go", Hunks: good},
	})}
	root := t.TempDir()
	for path, text := range map[string]string{"caller.go": "func runExport() {\n  resolveScope()\n}", "policy.go": "func resolveScope() {\n  checkScope()\n}"} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := bundle.CollectReferences(root, fixed); err != nil {
		t.Fatal(err)
	}
	introduced := &Location{SHA: broken, Path: "policy.go", Line: 2, Side: "before"}
	caller := &Location{SHA: fixed, Path: "caller.go", Line: 2}
	repair := &Location{SHA: fixed, Path: "policy.go", Line: 2}
	claim := Impact{Introduced: introduced, Affected: caller, Symbol: "resolveScope", Fixed: repair, AtEnd: repair, PeriodStatus: "fixed"}
	verified, evidence, err := manifest.VerifyRangeImpact(&bundle, claim)
	if err != nil || verified.PeriodStatus != "fixed" || verified.Introduced.Revision != baseline || *verified.Affected != *caller || !strings.Contains(evidence, "checkScope()") {
		t.Fatalf("full change chain: %#v %q %v", verified, evidence, err)
	}
	manifest.RangeCoverage.Missing++
	verified, _, err = manifest.VerifyRangeImpact(&bundle, claim)
	if err != nil || verified.PeriodStatus != "fixed" || verified.Fixed == nil {
		t.Fatalf("missing files outside this finding's group must not erase its patch evidence: %#v %v", verified, err)
	}
	manifest.RangeCoverage.Missing--
	manifest.Tip, manifest.Commits = broken, manifest.Commits[:1]
	bundle.Groups[0].Changes = bundle.Groups[0].Changes[:1]
	caller.SHA = broken
	if err := bundle.CollectReferences(root, broken); err != nil {
		t.Fatal(err)
	}
	claim.Fixed, claim.AtEnd, claim.PeriodStatus = nil, &Location{SHA: broken, Path: "policy.go", Line: 2}, "open"
	claim.Introduced = &Location{SHA: broken, Path: "policy.go", Line: 2}
	verified, _, err = manifest.VerifyRangeImpact(&bundle, claim)
	if err != nil || verified.PeriodStatus != "open" || verified.Introduced.SHA != broken || verified.Affected.Path != "caller.go" {
		t.Fatalf("unchanged caller must be attributed to B: %#v %v", verified, err)
	}
	for label, invalid := range map[string]Location{
		"context line":     {SHA: broken, Path: "policy.go", Line: 1},
		"unchanged caller": *caller,
		"out of scope":     {SHA: baseline, Path: "policy.go", Line: 2},
		"arbitrary path":   {SHA: broken, Path: "../secret", Line: 2},
	} {
		claim.Introduced = &invalid
		if _, _, err := manifest.VerifyRangeImpact(&bundle, claim); err == nil {
			t.Errorf("accepted %s as change evidence", label)
		}
	}
}

func TestRangeChangesPreserveRenamesAndRejectTruncatedPatches(t *testing.T) {
	for _, patch := range []string{"", "@@ -1,2 +1,2 @@\n-old\n+new", "@@ -1 +1 @@\n-old\n+new\n+unexpected"} {
		if _, ok := ParseRangePatch(patch, 1, 1); ok {
			t.Errorf("accepted incomplete/malformed patch %q", patch)
		}
	}
	if _, ok := ParseRangePatch("@@ -1 +1 @@\n-old\n+new", 2, 1); ok {
		t.Fatal("accepted patch that disagrees with upstream line counts")
	}
	groups := GroupChanges([]RangeChange{{SHA: "one", Path: "original"},
		{SHA: "two", Previous: "original", Path: "renamed", Status: "renamed"}, {SHA: "three", Path: "renamed"}})
	if len(groups) != 1 || groups[0].Path != "renamed" || len(groups[0].Changes) != 3 || groups[0].Changes[0].SHA != "one" {
		t.Fatalf("rename dropped history: %+v", groups)
	}
}

// A Django route passes the view as a plain argument (`views.foo`), which the
// call-site pattern misses because there is no `(` after the name. Without the
// route pattern the view keeps only its `def` line while `path` eats the budget.
func TestRangeSymbolsCollectRoutesAndSkipLibraryCallables(t *testing.T) {
	tip := strings.Repeat("a", 40)
	group := RangeGroup{Path: "urls.py", Changes: []RangeChange{{SHA: tip, Path: "urls.py", Hunks: []RangeHunk{{Lines: []RangeLine{
		{After: 1, Text: "urlpatterns = ["},
		{After: 2, Text: "    path('unauthorized/', views.unauthorized_access),"},
		{After: 3, Text: "    order = models.CharField(max_length=10)"},
		{After: 4, Text: "    total = Order.objects.filter(pk=1).count()"},
	}}}}}}
	if got := group.Symbols(); !slices.Equal(got, []string{"unauthorized_access"}) {
		t.Fatalf("symbols = %v, want [unauthorized_access]", got)
	}
	bundle := RangeBundle{Groups: []RangeGroup{group}}
	if got := bundle.SymbolGroups("unauthorized_access"); !slices.Equal(got, []int{1}) {
		t.Fatalf("route target not grouped: %v", got)
	}
	for _, library := range []string{"CharField", "path", "filter", "count"} {
		if got := bundle.SymbolGroups(library); len(got) != 0 {
			t.Errorf("library callable %s still occupies a symbol slot: %v", library, got)
		}
	}
}

func TestRangeSymbolsCapAndReferenceBudget(t *testing.T) {
	var lines []RangeLine
	for index := 0; index < 10; index++ {
		lines = append(lines, RangeLine{After: index + 1, Text: fmt.Sprintf("    handler%d()", index)})
	}
	group := RangeGroup{Path: "views.py", Changes: []RangeChange{{Path: "views.py", Hunks: []RangeHunk{{Lines: lines}}}}}
	if got := group.Symbols(); len(got) != MaxGroupSymbols || got[0] != "handler0" {
		t.Fatalf("symbols = %v, want %d from handler0", got, MaxGroupSymbols)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "views.py"), []byte(strings.Repeat("handler0()\n", 12)), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := RangeBundle{Groups: []RangeGroup{group}}
	if err := bundle.CollectReferences(root, strings.Repeat("b", 40)); err != nil {
		t.Fatal(err)
	}
	if refs := bundle.References["handler0"]; len(refs) != maxSymbolReferences {
		t.Fatalf("references for handler0 = %d, want %d", len(refs), maxSymbolReferences)
	}
	// The 8 cap is display-only (history_range_scope); references are still collected
	// for every group symbol so a valid symbol stays usable if the model names it.
	if len(bundle.References) != 10 {
		t.Fatalf("collected %d symbols, want 10", len(bundle.References))
	}
}

func TestRangeImpactDiagnosticsListCandidates(t *testing.T) {
	baseline, tip := strings.Repeat("a", 40), strings.Repeat("b", 40)
	manifest := Manifest{Mode: RangeMode, Baseline: baseline, Tip: tip, CommitsComplete: true,
		RangeCoverage: &RangeCoverage{Files: 1, ContextReady: true},
		Commits:       []Commit{{SHA: tip, Parent: baseline}}}
	bundle := RangeBundle{Groups: []RangeGroup{{Path: "views.py", Changes: []RangeChange{{SHA: tip, Path: "views.py", Hunks: []RangeHunk{{Lines: []RangeLine{
		{Before: 1, After: 1, Text: "def unauthorized_access(request):"},
		{After: 2, Text: "    order = Order.objects.get(id=request.GET['id'])"},
	}}}}}}}}
	root := t.TempDir()
	lines := "import os\ndef unauthorized_access(request):\n    pass\n"
	if err := os.WriteFile(filepath.Join(root, "views.py"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bundle.CollectReferences(root, tip); err != nil {
		t.Fatal(err)
	}
	claim := Impact{Introduced: &Location{SHA: tip, Path: "views.py", Line: 2}, Symbol: "unauthorized_access",
		Affected: &Location{SHA: tip, Path: "views.py", Line: 3}}
	_, _, err := manifest.VerifyRangeImpact(&bundle, claim)
	if err == nil {
		t.Fatal("accepted a context line as an end reference")
	}
	for _, want := range []string{"affected 必须从符号 unauthorized_access 的期末引用点中选择", "views.py:2", `history_range_context(symbol="unauthorized_access")`} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err, want)
		}
	}
	claim.Symbol = "DEBUG"
	_, _, err = manifest.VerifyRangeImpact(&bundle, claim)
	if err == nil {
		t.Fatal("accepted a symbol outside the introduced group")
	}
	for _, want := range []string{"符号 DEBUG 不在引入位置所在变更组", "该组可用符号：unauthorized_access"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err, want)
		}
	}
	// at_end filled with the vulnerability line instead of the symbol's end reference
	// must name the offending field, not reuse the affected wording.
	claim.Symbol, claim.Affected = "unauthorized_access", nil
	claim.AtEnd = &Location{SHA: tip, Path: "views.py", Line: 3}
	_, _, err = manifest.VerifyRangeImpact(&bundle, claim)
	if err == nil || !strings.Contains(err.Error(), "at_end 必须从符号 unauthorized_access 的期末引用点中选择") {
		t.Fatalf("at_end rejection is not diagnosable: %v", err)
	}
}
