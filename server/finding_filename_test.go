package server

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Long Chinese titles used to be sliced mid-rune by FindingFilename, producing
// invalid UTF-8 zip entry names that Windows extracted as mojibake. Every entry
// must stay valid UTF-8 and keep the finding id suffix.
func TestFindingFilenameZipEntriesValidUTF8(t *testing.T) {
	longTitle := strings.Repeat("非常长的中文漏洞标题", 20)
	findings := []*db.DBFinding{
		{ID: 7, Severity: "critical", Name: longTitle},
		{ID: 8, Severity: "high", Name: "SQL注入"},
		{ID: 7, Severity: "critical", Name: longTitle}, // duplicate id exercises dedupe suffix
	}
	var buf bytes.Buffer
	if err := writeFindingsEvidenceZip(&buf, findings, t.TempDir(), time.Now()); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(archive.File) != len(findings) {
		t.Fatalf("zip entries = %d, want %d", len(archive.File), len(findings))
	}
	seenSuffix := 0
	for _, entry := range archive.File {
		if !utf8.ValidString(entry.Name) {
			t.Errorf("zip entry name is not valid UTF-8: %q", entry.Name)
		}
		if strings.HasSuffix(entry.Name, "_#7.md") || strings.HasSuffix(entry.Name, "_#7-2.md") {
			seenSuffix++
		}
		if strings.Contains(entry.Name, "_#8.md") && !strings.HasPrefix(entry.Name, "high_SQL注入") {
			t.Errorf("normal finding name changed: %q", entry.Name)
		}
	}
	if seenSuffix != 2 {
		t.Fatalf("long-title entries did not keep id suffix: %d", seenSuffix)
	}
}
