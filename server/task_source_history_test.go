package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/githubsrc"
	"github.com/Autumn-27/artex/internal/sourcehistory"
)

type historyTestTransport func(*http.Request) (*http.Response, error)

func (transport historyTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return transport(r)
}

func TestRangeProofAndPreparationKeepOnlyScopedMaterial(t *testing.T) {
	baseline, tip, anchor := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	spec := githubsrc.Spec{Provider: githubsrc.ProviderGitHub, Path: "o/repo", Ref: "main"}
	window := sourcehistory.Window{From: "2026-12-01", To: "2026-12-02"}
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	for path, body := range map[string]string{"policy.go": "package policy\nfunc resolveScope() {}\n", "unrelated.txt": "DO NOT RETAIN"} {
		file, err := writer.Create("repo-archive/" + path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	client := githubsrc.NewClient("", nil, false)
	client.HC = &http.Client{Transport: historyTestTransport(func(r *http.Request) (*http.Response, error) {
		var body io.Reader
		switch r.URL.Path {
		case "/repos/o/repo/compare/" + baseline + "..." + tip:
			body = strings.NewReader(fmt.Sprintf(`{"merge_base_commit":{"sha":%q},"files":[{"filename":"policy.go","status":"modified","additions":1,"deletions":1,"patch":"@@ -2 +2 @@\n-func oldScope() {}\n+func resolveScope() {}"},{"filename":"image.png","status":"modified"}]}`, baseline))
		case "/o/repo/zip/" + tip:
			body = bytes.NewReader(archive.Bytes())
		default:
			t.Errorf("out-of-scope download: %s", r.URL)
			return nil, fmt.Errorf("unexpected URL")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(body), Header: make(http.Header)}, nil
	})}
	s := &Server{jwtKey: []byte("range-test"), githubSrc: client}
	proof := s.signHistoryProof(historyPreviewProof{Repo: spec.WebURL(), Ref: spec.Ref, Head: anchor, Range: &window, Expires: time.Now().Add(time.Hour).Unix()})
	if got, err := s.verifyRangeProof(spec, window, proof); err != nil || got != anchor {
		t.Fatalf("range proof: %s %v", got, err)
	}
	if _, err := s.verifyRangeProof(spec, sourcehistory.Window{From: "2026-12-02", To: window.To}, proof); err == nil {
		t.Fatal("range proof accepted different bounds")
	}
	if _, _, err := s.verifyHistorySelection(spec, []string{proof}); err == nil {
		t.Fatal("range proof accepted as old commit selection")
	}
	stage := t.TempDir()
	_, _, err := s.prepareRangeHistory(t.Context(), stage, spec, "repo-", sourcehistory.Manifest{Mode: sourcehistory.RangeMode, Head: anchor, Tip: tip,
		Commits: []sourcehistory.Commit{{SHA: tip, Parent: baseline, Merge: true}}})
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := sourcehistory.Load(stage)
	if err != nil || manifest.RangeCoverage.Missing != 1 || manifest.RangeCoverage.MissingReasons.NoPatch != 1 ||
		!manifest.RangeCoverage.ContextReady || len(manifest.Warnings) != 1 {
		t.Fatalf("range coverage: %+v %v", manifest, err)
	}
	for _, path := range []string{stage, filepath.Join(stage, "source")} {
		entries, err := os.ReadDir(path)
		if err != nil || (path == stage && len(entries) != 2) || (path != stage && len(entries) != 0) {
			t.Fatalf("unexpected retained files at %s: %v %v", path, entries, err)
		}
	}
	bundle, err := sourcehistory.LoadRange(stage)
	if err != nil || len(bundle.References["resolveScope"]) != 1 || len(bundle.Groups) != 2 {
		t.Fatalf("range bundle: %+v %v", bundle, err)
	}
}

func TestPrepareRangeHistoryClassifiesCoverageGaps(t *testing.T) {
	parent, tip := strings.Repeat("a", 40), strings.Repeat("b", 40)
	patch := "@@ -0,0 +1 @@\n+package policy"
	rows := []githubsrc.HistoryChange{
		{Path: "no-patch.png", Status: "modified"},
		{Path: "truncated.go", Status: "added", Patch: patch, Additions: 2},
		{Path: "large.go", Status: "added", Patch: strings.Repeat("x", sourcehistory.MaxRangePatchBytes+1), Additions: 1},
		{Path: "../outside.go", Status: "added"},
		{Path: "moved.go", Status: "renamed"},
		{Path: "unknown.go", Status: "unknown"},
		{Path: "policy.go", Status: "added", Patch: patch, Additions: 1},
	}
	for index := range sourcehistory.MaxRangeFiles - 3 {
		rows = append(rows, githubsrc.HistoryChange{Path: fmt.Sprintf("new-%d.go", index), Previous: fmt.Sprintf("old-%d.go", index), Status: "renamed"})
	}
	client := githubsrc.NewClient("", nil, false)
	client.HC = &http.Client{Transport: historyTestTransport(func(r *http.Request) (*http.Response, error) {
		var body bytes.Buffer
		status := http.StatusOK
		switch r.URL.Path {
		case "/repos/o/repo/compare/" + parent + "..." + tip:
			if err := json.NewEncoder(&body).Encode(map[string]any{"merge_base_commit": map[string]string{"sha": parent}, "files": rows}); err != nil {
				return nil, err
			}
		case "/o/repo/zip/" + tip:
			status = http.StatusNotFound
		default:
			t.Errorf("unexpected request: %s", r.URL)
			return nil, fmt.Errorf("unexpected URL")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(&body), Header: make(http.Header)}, nil
	})}
	s := &Server{githubSrc: client}
	stage := t.TempDir()
	spec := githubsrc.Spec{Provider: githubsrc.ProviderGitHub, Path: "o/repo"}
	files, used, err := s.prepareRangeHistory(t.Context(), stage, spec, "repo-", sourcehistory.Manifest{
		Mode: sourcehistory.RangeMode, Tip: tip, Commits: []sourcehistory.Commit{{SHA: tip, Parent: parent, Merge: true}},
	})
	if err != nil || files != sourcehistory.MaxRangeFiles || used != int64(len(patch)) {
		t.Fatalf("prepared files=%d bytes=%d err=%v", files, used, err)
	}
	manifest, err := sourcehistory.Load(stage)
	if err != nil {
		t.Fatal(err)
	}
	want := sourcehistory.RangeMissingReasons{NoPatch: 1, InvalidPatch: 1, PatchBudget: 1, InvalidMetadata: 3, FileLimit: 1}
	if got := manifest.RangeCoverage; got.MissingReasons != want || got.Missing != want.Total() || got.Incomplete != 0 || !manifest.Commits[0].Changes {
		t.Fatalf("unexpected coverage: %+v", got)
	}
}

func TestPrepareRangeHistoryDeadlineDoesNotPublish(t *testing.T) {
	stage := t.TempDir()
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	s := &Server{}
	spec := githubsrc.Spec{Provider: githubsrc.ProviderGitHub, Path: "o/repo", Ref: "main"}
	_, _, err := s.prepareRangeHistory(ctx, stage, spec, "repo-", sourcehistory.Manifest{
		Mode:    sourcehistory.RangeMode,
		Commits: []sourcehistory.Commit{{SHA: strings.Repeat("a", 40)}},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("prepareRangeHistory error = %v, want context.DeadlineExceeded", err)
	}
	entries, err := os.ReadDir(stage)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("deadline must not publish range materials, found %v", entries)
	}
}

func TestPrepareRangeHistoryTracksChangesAfterPatchBudgetIsSpent(t *testing.T) {
	first, tip := strings.Repeat("a", 40), strings.Repeat("b", 40)
	emptyBlob := "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
	header := "@@ -0,0 +1,256 @@"
	patch := header + strings.Repeat("\n+"+strings.Repeat("a", 766), 255)
	patch += "\n+" + strings.Repeat("a", sourcehistory.MaxRangePatchBytes-len(patch)-2)
	client := githubsrc.NewClient("", nil, false)
	client.HC = &http.Client{Transport: historyTestTransport(func(request *http.Request) (*http.Response, error) {
		status := http.StatusOK
		var payload any
		switch request.URL.Path {
		case "/repos/o/repo/commits/" + first:
			payload = map[string]any{"sha": first, "files": []githubsrc.HistoryChange{
				{Path: "large.txt", Status: "added", Patch: patch, Additions: 256},
			}}
		case "/repos/o/repo/commits/" + tip:
			payload = map[string]any{"sha": tip, "files": []githubsrc.HistoryChange{
				{Path: "empty.txt", Status: "added", SHA: emptyBlob},
				{Path: "image.png", Status: "added"},
				{Path: "later.txt", Status: "added", Patch: "@@ -0,0 +1 @@\n+later", Additions: 1},
			}}
		case "/o/repo/zip/" + tip:
			status = http.StatusNotFound
		default:
			t.Errorf("unexpected request: %s", request.URL)
			status = http.StatusBadRequest
		}
		var body bytes.Buffer
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(&body), Header: make(http.Header)}, nil
	})}
	server := &Server{githubSrc: client}
	stage := t.TempDir()
	files, used, err := server.prepareRangeHistory(t.Context(), stage, githubsrc.Spec{Provider: githubsrc.ProviderGitHub, Path: "o/repo"}, "repo-", sourcehistory.Manifest{
		Mode: sourcehistory.RangeMode, Tip: tip, Commits: []sourcehistory.Commit{{SHA: first}, {SHA: tip, Parent: first}},
	})
	if err != nil || files != 4 || used != sourcehistory.MaxRangePatchBytes {
		t.Fatalf("prepared files=%d bytes=%d err=%v", files, used, err)
	}
	manifest, err := sourcehistory.Load(stage)
	if err != nil {
		t.Fatal(err)
	}
	coverage := manifest.RangeCoverage
	wantReasons := sourcehistory.RangeMissingReasons{NoPatch: 1, PatchBudget: 1}
	if coverage.EmptyFiles != 1 || coverage.Missing != 2 || coverage.Incomplete != 0 || coverage.MissingReasons != wantReasons {
		t.Fatalf("unexpected coverage: %+v", coverage)
	}
	bundle, err := sourcehistory.LoadRange(stage)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Groups) != 4 || bundle.Groups[0].Path != "empty.txt" || !bundle.Groups[0].Changes[0].EmptyFile {
		t.Fatalf("empty file was not preserved as path-only evidence")
	}
}

func TestPrepareAndAttachSourceHistory(t *testing.T) {
	head, changed := strings.Repeat("a", 40), strings.Repeat("b", 40)
	parent, missing := strings.Repeat("c", 40), strings.Repeat("d", 40)
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	file, err := writer.Create("repo-archive/main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(file, "package main\n")
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	requested := map[string]int{}
	client := githubsrc.NewClient("", nil, false)
	client.HC = &http.Client{Transport: historyTestTransport(func(r *http.Request) (*http.Response, error) {
		requested[r.URL.Path]++
		status := http.StatusOK
		var body io.Reader
		switch r.URL.Path {
		case "/repos/o/repo/commits":
			body = strings.NewReader(fmt.Sprintf(`[{"sha":%q,"parents":[{"sha":%q}],"commit":{"committer":{"date":"2026-11-01T12:00:00Z"}}}]`, changed, parent))
		case "/repos/o/repo/commits/" + changed:
			body = strings.NewReader(fmt.Sprintf(`{"sha":%q,"files":[{"filename":"main.go","status":"modified"}]}`, changed))
		case "/repos/o/repo/tags":
			body = strings.NewReader(fmt.Sprintf(`[{"name":"v2","commit":{"sha":%q}},{"name":"v1","commit":{"sha":%q}}]`, changed, missing))
		case "/o/repo/zip/" + changed, "/o/repo/zip/" + parent:
			body = bytes.NewReader(archive.Bytes())
		case "/o/repo/zip/" + missing:
			status, body = http.StatusNotFound, strings.NewReader("")
		default:
			return nil, fmt.Errorf("unexpected URL: %s", r.URL)
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(body), Header: make(http.Header)}, nil
	})}
	server := &Server{githubSrc: client}
	stage, task := t.TempDir(), t.TempDir()
	spec := githubsrc.Spec{Provider: githubsrc.ProviderGitHub, Path: "o/repo", Ref: "main"}
	err = server.prepareSourceHistory(context.Background(), stage, spec, head, "repo-", &sourcehistory.Window{From: "2026-11-01", To: "2026-11-02"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if requested["/o/repo/zip/"+changed] != 1 || requested["/o/repo/zip/"+head] != 0 {
		t.Fatalf("duplicate archive requests: %+v", requested)
	}
	up := &db.TaskUpload{Origin: "github", State: db.UploadStateReady, SourcePath: filepath.Join(stage, "source")}
	manifest := sourceHistoryForUpload(up)
	if manifest == nil || len(manifest.Commits) != 1 || len(manifest.Tags) != 2 || manifest.Snapshots[missing] || len(manifest.Warnings) == 0 {
		t.Fatalf("manifest: %+v", manifest)
	}
	if err := moveSourceHistory(up, task); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(task, sourcehistory.Dir, "snapshots", parent, "main.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(task, sourcehistory.Dir, "changes", changed+".json")); err != nil {
		t.Fatal(err)
	}
	selectedStage := t.TempDir()
	if err := server.prepareSourceHistory(context.Background(), selectedStage, spec, head, "repo-", nil, manifest.Commits); err != nil {
		t.Fatal(err)
	}
	selectedManifest := readSourceHistory(selectedStage)
	if selectedManifest == nil || selectedManifest.From != "" || !selectedManifest.CommitsComplete || len(selectedManifest.Commits) != 1 ||
		selectedManifest.Commits[0].SHA != changed || requested["/repos/o/repo/commits"] != 1 {
		t.Fatalf("selection must not fetch a date window: %+v; requests: %+v", selectedManifest, requested)
	}
}

func TestPreviewTaskHistoryPinsBranchAcrossPages(t *testing.T) {
	head, older := strings.Repeat("a", 40), strings.Repeat("b", 40)
	var resolved int
	client := githubsrc.NewClient("", nil, false)
	client.HC = &http.Client{Transport: historyTestTransport(func(r *http.Request) (*http.Response, error) {
		header := make(http.Header)
		var body string
		switch r.URL.Path {
		case "/repos/o/repo/branches/main":
			resolved++
			body = fmt.Sprintf(`{"commit":{"sha":%q}}`, head)
		case "/repos/o/repo/commits":
			query := r.URL.Query()
			if query.Get("sha") != head || query.Get("since") != "" || query.Get("until") != "" {
				return nil, fmt.Errorf("unexpected history query: %s", r.URL)
			}
			switch query.Get("page") {
			case "1":
				header.Set("Link", `<https://api.github.com/repos/o/repo/commits?page=2>; rel="next"`)
				body = fmt.Sprintf(`[{"sha":%q,"parents":[{"sha":%q}],"commit":{"message":"Latest change\nDetails","author":{"name":"release-bot"},"committer":{"date":"2026-11-20T12:00:00Z"}}}]`, head, older)
			case "2":
				body = fmt.Sprintf(`[{"sha":%q,"commit":{"message":"Older change","committer":{"date":"2025-01-01T12:00:00Z"}}}]`, older)
			default:
				return nil, fmt.Errorf("unexpected page: %s", r.URL)
			}
		default:
			return nil, fmt.Errorf("unexpected path: %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	server := &Server{githubSrc: client, jwtKey: []byte("test-signing-key")}
	loadPage := func(cursor string) ([]historyPreviewItem, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/tasks/import/github/commits", strings.NewReader(fmt.Sprintf(`{"repo_url":"https://github.com/o/repo","ref":"main","cursor":%q}`, cursor)))
		req = req.WithContext(context.WithValue(req.Context(), authCtxKey{}, &db.User{IsAdmin: true}))
		rec := httptest.NewRecorder()
		server.previewTaskHistory(rec, req)
		var page struct {
			Items  []historyPreviewItem `json:"items"`
			Cursor string               `json:"next_cursor"`
			Limit  int                  `json:"selection_limit"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &page) != nil || page.Limit != githubsrc.HistoryCommitLimit {
			t.Fatalf("unexpected preview response: %d %s", rec.Code, rec.Body.String())
		}
		return page.Items, page.Cursor
	}
	first, cursor := loadPage("")
	second, next := loadPage(cursor)
	if len(first) != 1 || first[0].Title != "Latest change" || first[0].Author != "release-bot" ||
		len(second) != 1 || second[0].SHA != older || cursor == "" || next != "" || resolved != 1 {
		t.Fatalf("incorrect branch history: first=%+v, second=%+v, branch resolutions=%d", first, second, resolved)
	}
	spec := githubsrc.Spec{Provider: githubsrc.ProviderGitHub, Path: "o/repo", Ref: "main"}
	selectedHead, selected, err := server.verifyHistorySelection(spec, []string{second[0].Token, first[0].Token})
	if err != nil || selectedHead != head || len(selected) != 2 || selected[0].Parent != older || selected[1].SHA != older {
		t.Fatalf("invalid exact selection: head=%q, commits=%+v, err=%v", selectedHead, selected, err)
	}
	for label, tokens := range map[string][]string{
		"duplicate": {first[0].Token, first[0].Token}, "tampered": {first[0].Token + "x"}, "cursor": {cursor},
		"too many": make([]string, githubsrc.HistoryCommitLimit+1),
		"expired":  {server.signHistoryProof(historyPreviewProof{Repo: spec.WebURL(), Ref: spec.Ref, Head: head, Expires: time.Now().Add(-time.Minute).Unix(), Commit: &selected[0]})},
	} {
		if _, _, err := server.verifyHistorySelection(spec, tokens); err == nil {
			t.Errorf("accepted %s selection", label)
		}
	}
	spec.Ref = "other"
	if _, _, err := server.verifyHistorySelection(spec, []string{first[0].Token}); err == nil {
		t.Fatal("accepted receipt from another branch")
	}
}
