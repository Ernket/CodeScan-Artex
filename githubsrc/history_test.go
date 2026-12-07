package githubsrc

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

func TestHistoryCommitsUsePinnedRefAndUTCWindow(t *testing.T) {
	head := strings.Repeat("a", 40)
	parent := strings.Repeat("b", 40)
	mergeParent := strings.Repeat("c", 40)
	client, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() == "/repos/o/r/branches/release%2Fone" {
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]any{"sha": head}})
			return
		}
		q := r.URL.Query()
		if r.URL.Path != "/repos/o/r/commits" || q.Get("sha") != head || q.Get("since") != "2026-10-31T23:59:59Z" || q.Get("until") != "2026-11-03T00:00:00Z" {
			t.Errorf("unexpected history request: %s", r.URL)
			http.Error(w, "unexpected request", 400)
			return
		}
		w.Header().Set("Link", `<https://api.github.com/repos/o/r/commits?page=2>; rel="next"`)
		_, _ = w.Write([]byte(`[
			{"sha":"` + mergeParent + `","commit":{"committer":{"date":"2026-11-03T00:00:00Z"}}},
			{"sha":"` + head + `","commit":{"committer":{"date":"2026-11-01T00:00:00Z"}},"parents":[{"sha":"` + parent + `"},{"sha":"` + mergeParent + `"}]}
		]`))
	}))
	spec := Spec{Provider: ProviderGitHub, Path: "o/r", Ref: "release/one"}
	resolved, err := client.ResolveHistoryBranch(context.Background(), spec)
	if err != nil || resolved != head {
		t.Fatalf("branch: %q %v", resolved, err)
	}
	commits, complete, err := client.ListHistoryCommits(context.Background(), spec, resolved, sourcehistory.Window{From: "2026-11-01", To: "2026-11-02"})
	if err != nil || complete || len(commits) != 1 || commits[0].SHA != head || commits[0].Parent != parent {
		t.Fatalf("commits: %+v complete=%v err=%v", commits, complete, err)
	}
}
