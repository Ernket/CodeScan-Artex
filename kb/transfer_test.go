package kb

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestExportImportRoundTrip pins the external transfer contract: an exported
// bundle carries no engagement/asset_target (customer/local context must not
// leave the machine), yet importing it back — including into another knowledge
// base — must still succeed. Regression for the three-piece-set gate rejecting
// every normal exported entry during Import.
func TestExportImportRoundTrip(t *testing.T) {
	src, _ := newTestKB(t)
	bundle, err := src.Export(ExportOptions{IncludeContent: true})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if bundle.Count == 0 || bundle.Schema != ExportSchema {
		t.Fatalf("unexpected bundle: count=%d schema=%q", bundle.Count, bundle.Schema)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	if strings.Contains(string(raw), `"engagement`) || strings.Contains(string(raw), `"asset_target"`) {
		t.Fatalf("export leaked local context: %s", raw)
	}

	dst, _ := newTestKB(t)
	// Destination starts with the same fixture codes; remove them so Import
	// exercises the create path instead of the skip path.
	if _, err := dst.db.Exec(`DELETE FROM poc`); err != nil {
		t.Fatal(err)
	}

	dry, err := dst.Import(bundle, ImportOptions{DryRun: true, Overwrite: false})
	if err != nil {
		t.Fatalf("Import dry-run: %v", err)
	}
	if dry.Created != bundle.Count || dry.Failed != 0 {
		t.Fatalf("dry-run: created=%d failed=%d errors=%v", dry.Created, dry.Failed, dry.Errors)
	}

	res, err := dst.Import(bundle, ImportOptions{DryRun: false, Overwrite: false})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if res.Created != bundle.Count || res.Failed != 0 {
		t.Fatalf("import: created=%d failed=%d errors=%v", res.Created, res.Failed, res.Errors)
	}

	// Re-importing the same codes without overwrite must skip everything.
	again, err := dst.Import(bundle, ImportOptions{DryRun: false, Overwrite: false})
	if err != nil {
		t.Fatalf("Import again: %v", err)
	}
	if again.Skipped != bundle.Count || again.Created != 0 || again.Failed != 0 {
		t.Fatalf("second import: %+v", again)
	}

	// The verified fixture entry must keep its verified note and content after
	// the round trip (Manual relaxes engagement/asset_target, not evidence).
	e, err := dst.Get("1panel-面板登录验证码绕过", GetOptions{})
	if err != nil {
		t.Fatalf("Get imported entry: %v", err)
	}
	if !e.Verified || !strings.Contains(e.VerifiedNote, "bzp88") {
		t.Fatalf("verified evidence lost: verified=%v note=%q", e.Verified, e.VerifiedNote)
	}
	if !strings.Contains(e.Content, "print(") {
		t.Fatalf("content lost on round trip: %q", e.Content)
	}
}
