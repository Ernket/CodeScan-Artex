package githubsrc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

func rangeCommit(sha, date string, parents ...string) historyCommitRow {
	var row historyCommitRow
	row.SHA = sha
	row.Commit.Committer.Date, _ = time.Parse(time.RFC3339, date)
	for _, parent := range parents {
		row.Parents = append(row.Parents, struct{ SHA string }{SHA: parent})
	}
	return row
}

func TestHistoryChangeRecognizesOnlyVerifiedEmptyFiles(t *testing.T) {
	empty := HistoryChange{SHA: "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391", Status: "added"}
	for _, test := range []struct {
		name string
		edit func(*HistoryChange)
		want bool
	}{
		{name: "empty addition", want: true},
		{name: "empty removal", edit: func(change *HistoryChange) { change.Status = "removed" }, want: true},
		{name: "unverified blob", edit: func(change *HistoryChange) { change.SHA = strings.Repeat("a", 40) }},
		{name: "missing blob", edit: func(change *HistoryChange) { change.SHA = "" }},
		{name: "unknown before content", edit: func(change *HistoryChange) { change.Status = "modified" }},
		{name: "inconsistent line counts", edit: func(change *HistoryChange) { change.Additions = 1 }},
		{name: "contradictory patch", edit: func(change *HistoryChange) { change.Patch = "not empty" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			change := empty
			if test.edit != nil {
				test.edit(&change)
			}
			if got := change.IsEmptyFileChange(); got != test.want {
				t.Fatalf("IsEmptyFileChange() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestRangeChangesFollowsFilePagesWithinBudget(t *testing.T) {
	commit := sourcehistory.Commit{SHA: strings.Repeat("a", 40)}
	spec := Spec{Provider: ProviderGitHub, Path: "o/r"}
	for _, test := range []struct {
		name          string
		budget        int
		lastPageFails bool
		wantPages     []string
		wantFiles     int
		wantComplete  bool
	}{
		{name: "two pages", budget: 200, wantPages: []string{"", "2"}, wantFiles: 101, wantComplete: true},
		{name: "budget stops pagination", budget: 100, wantPages: []string{""}, wantFiles: 100},
		{name: "failed page preserves earlier rows", budget: 200, lastPageFails: true, wantPages: []string{"", "2"}, wantFiles: 100},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests := make(chan string, 3)
			client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				page := r.URL.Query().Get("page")
				requests <- page
				if r.URL.Path != "/repos/o/r/commits/"+commit.SHA || r.URL.Query().Get("per_page") != "100" {
					t.Errorf("unexpected request: %s", r.URL)
				}
				var files []HistoryChange
				switch page {
				case "":
					w.Header().Set("Link", `<?page=2>; rel="next"`)
					for index := range 100 {
						files = append(files, HistoryChange{Path: fmt.Sprintf("first-%d.go", index)})
					}
				case "2":
					if test.lastPageFails {
						http.Error(w, "unavailable", http.StatusInternalServerError)
						return
					}
					files = []HistoryChange{{Path: "last.go"}}
				default:
					t.Errorf("unexpected page: %q", page)
					http.Error(w, "unexpected page", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"sha": commit.SHA, "files": files})
			}))
			files, complete, err := client.RangeChanges(t.Context(), spec, commit, test.budget)
			if len(files) != test.wantFiles || complete != test.wantComplete || (err != nil) != test.lastPageFails {
				t.Fatalf("got %d files, complete=%t, err=%v", len(files), complete, err)
			}
			if complete && files[len(files)-1].Path != "last.go" {
				t.Fatal("second-page file was not retained")
			}
			close(requests)
			var pages []string
			for page := range requests {
				pages = append(pages, page)
			}
			if !slices.Equal(pages, test.wantPages) {
				t.Fatalf("requested pages %q, want %q", pages, test.wantPages)
			}
		})
	}
}

func TestHistoryRangeWalksPinnedFirstParentAndIncludesUTCEndDay(t *testing.T) {
	base, start, end, anchor, side := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40), strings.Repeat("e", 40)
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("sha") {
		case anchor:
			_ = json.NewEncoder(w).Encode([]historyCommitRow{
				rangeCommit(anchor, "2026-12-03T00:00:00Z", end), rangeCommit(side, "2026-12-02T05:00:00Z", base),
				rangeCommit(end, "2026-12-02T23:59:59Z", start, side),
			})
		case start:
			_ = json.NewEncoder(w).Encode([]historyCommitRow{
				rangeCommit(start, "2026-11-30T19:00:00-05:00", base), rangeCommit(base, "2026-11-30T23:59:59Z"),
			})
		default:
			t.Errorf("unexpected anchor: %s", r.URL)
			http.Error(w, "unexpected", 400)
		}
	}))
	result, err := client.ListHistoryRange(t.Context(), Spec{Provider: ProviderGitHub, Path: "o/r"}, anchor,
		sourcehistory.Window{From: "2026-12-01", To: "2026-12-02"})
	if err != nil || result.Baseline != base || len(result.Commits) != 2 || result.Commits[0].Commit.SHA != start || result.Commits[1].Commit.SHA != end || !result.Commits[1].Commit.Merge {
		t.Fatalf("incorrect range: %+v %v", result, err)
	}
}

func TestHistoryRangeDoesNotSilentlyTruncate(t *testing.T) {
	sha := func(index int) string { return fmt.Sprintf("%040x", index) }
	var rows []historyCommitRow
	for index := HistoryRangeLimit + 1; index > 0; index-- {
		rows = append(rows, rangeCommit(sha(index), "2026-12-01T01:00:00Z", sha(index-1)))
	}
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(rows) }))
	result, err := client.ListHistoryRange(t.Context(), Spec{Provider: ProviderGitHub, Path: "o/r"}, rows[0].SHA,
		sourcehistory.Window{From: "2026-12-01", To: "2026-12-01"})
	if !errors.Is(err, ErrHistoryRangeLimit) || len(result.Commits) > 0 {
		t.Fatalf("over-limit selection returned partial success: %+v %v", result, err)
	}
}
