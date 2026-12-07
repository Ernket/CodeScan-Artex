package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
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
