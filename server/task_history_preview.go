package server

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/githubsrc"
	"github.com/Autumn-27/artex/internal/sourcehistory"
)

const historyPreviewTTL = time.Hour

var errHistoryPreview = errors.New("提交列表已失效或与当前仓库、分支不匹配，请重新加载列表")

type historyPreviewProof struct {
	Repo    string                `json:"repo"`
	Ref     string                `json:"ref"`
	Head    string                `json:"head"`
	Expires int64                 `json:"expires"`
	Page    int                   `json:"page,omitempty"`
	Commit  *sourcehistory.Commit `json:"commit,omitempty"`
	Range   *sourcehistory.Window `json:"range,omitempty"`
}

type historyPreviewItem struct {
	SHA    string    `json:"sha"`
	Date   time.Time `json:"date"`
	Title  string    `json:"title"`
	Author string    `json:"author"`
	Token  string    `json:"token"`
}

func (s *Server) previewTaskHistory(w http.ResponseWriter, r *http.Request) {
	me := currentUser(r)
	if me == nil {
		writeErr(w, 401, "未授权")
		return
	}
	if ok, err := s.canCreateTask(me); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if !ok {
		writeErr(w, 403, "当前账号没有创建任务的权限")
		return
	}
	if config.GitHubSettings().Disabled {
		writeErr(w, 503, "仓库导入功能已关闭")
		return
	}
	var req struct {
		RepoURL string                `json:"repo_url"`
		Ref     string                `json:"ref"`
		Cursor  string                `json:"cursor"`
		Range   *sourcehistory.Window `json:"history_range"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, 400, "请求格式不正确")
		return
	}
	spec, err := githubsrc.ParseRepoURLWithHosts(req.RepoURL, nil)
	if err != nil || spec.Provider != githubsrc.ProviderGitHub || spec.Origin != "" {
		writeErr(w, 400, "历史审计仅支持公开 GitHub 仓库")
		return
	}
	if strings.TrimSpace(req.Ref) != "" {
		spec.Ref, err = githubsrc.NormalizeRef(req.Ref)
		if err != nil {
			writeErr(w, 400, importGithubMessage(err))
			return
		}
	}
	if len(s.jwtKey) == 0 {
		writeErr(w, 503, "提交预览功能暂不可用")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	client := s.githubClient()
	proof := historyPreviewProof{Repo: spec.WebURL(), Ref: spec.Ref, Page: 1, Expires: time.Now().Add(historyPreviewTTL).Unix()}
	if req.Range != nil {
		if _, _, err := req.Range.Bounds(); err != nil || req.Cursor != "" {
			writeErr(w, 400, "请选择最多 90 天的有效 UTC 日期区间")
			return
		}
		head, err := client.ResolveHistoryBranch(ctx, spec)
		if err != nil {
			writeErr(w, statusForImportError(err), importGithubMessage(err))
			return
		}
		selection, err := client.ListHistoryRange(ctx, spec, head, *req.Range)
		if err != nil {
			writeErr(w, historyRangeErrorStatus(err), importGithubMessage(err))
			return
		}
		proof.Head, proof.Range, proof.Page = head, req.Range, 0
		items := make([]historyPreviewItem, 0, len(selection.Commits))
		for _, row := range selection.Commits {
			items = append(items, historyPreviewItem{SHA: row.Commit.SHA, Date: row.Commit.Date, Title: row.Title})
		}
		writeJSON(w, 200, map[string]any{"items": items, "baseline": selection.Baseline, "tip": items[len(items)-1].SHA,
			"head": head, "proof": s.signHistoryProof(proof), "selection_limit": githubsrc.HistoryRangeLimit})
		return
	}
	if req.Cursor == "" {
		proof.Head, err = client.ResolveHistoryBranch(ctx, spec)
		if err != nil {
			writeErr(w, statusForImportError(err), importGithubMessage(err))
			return
		}
	} else {
		proof, err = s.readHistoryProof(spec, req.Cursor)
		if err != nil || proof.Page < 2 || proof.Commit != nil || proof.Range != nil {
			writeErr(w, 400, errHistoryPreview.Error())
			return
		}
	}
	rows, more, err := client.BrowseHistoryCommits(ctx, spec, proof.Head, proof.Page)
	if err != nil {
		writeErr(w, statusForImportError(err), importGithubMessage(err))
		return
	}
	items := make([]historyPreviewItem, 0, len(rows))
	for _, row := range rows {
		itemProof := proof
		itemProof.Page, itemProof.Commit = 0, &row.Commit
		items = append(items, historyPreviewItem{
			SHA: row.Commit.SHA, Date: row.Commit.Date, Title: row.Title, Author: row.Author,
			Token: s.signHistoryProof(itemProof),
		})
	}
	var cursor string
	if more {
		proof.Page++
		cursor = s.signHistoryProof(proof)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_cursor": cursor, "selection_limit": githubsrc.HistoryCommitLimit})
}

func historyRangeErrorStatus(err error) int {
	switch {
	case errors.Is(err, githubsrc.ErrHistoryRangeEmpty), errors.Is(err, githubsrc.ErrHistoryRangeLimit),
		errors.Is(err, githubsrc.ErrHistoryRangeDepth), errors.Is(err, githubsrc.ErrHistoryRangeOrder):
		return 400
	default:
		return statusForImportError(err)
	}
}

func (s *Server) verifyRangeProof(spec githubsrc.Spec, window sourcehistory.Window, token string) (string, error) {
	proof, err := s.readHistoryProof(spec, token)
	if err != nil || proof.Page != 0 || proof.Commit != nil || proof.Range == nil || *proof.Range != window {
		return "", errHistoryPreview
	}
	return proof.Head, nil
}

func (s *Server) historyProofMAC(payload string) []byte {
	mac := hmac.New(sha256.New, s.jwtKey)
	mac.Write([]byte("github-history-preview\x00"))
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}

func (s *Server) signHistoryProof(proof historyPreviewProof) string {
	raw, _ := json.Marshal(proof)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(s.historyProofMAC(payload))
}

func (s *Server) readHistoryProof(spec githubsrc.Spec, token string) (historyPreviewProof, error) {
	var proof historyPreviewProof
	if len(s.jwtKey) == 0 || len(token) > 2048 {
		return proof, errHistoryPreview
	}
	payload, signature, ok := strings.Cut(token, ".")
	decodedSignature, err := base64.RawURLEncoding.DecodeString(signature)
	if !ok || err != nil || !hmac.Equal(decodedSignature, s.historyProofMAC(payload)) {
		return proof, errHistoryPreview
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || json.Unmarshal(raw, &proof) != nil || proof.Expires <= time.Now().Unix() ||
		proof.Repo != spec.WebURL() || proof.Ref != spec.Ref || !githubsrc.IsCommitSHA(proof.Head) {
		return proof, errHistoryPreview
	}
	return proof, nil
}

func (s *Server) verifyHistorySelection(spec githubsrc.Spec, tokens []string) (string, []sourcehistory.Commit, error) {
	if len(tokens) == 0 || len(tokens) > githubsrc.HistoryCommitLimit {
		return "", nil, fmt.Errorf("请选择 1 至 %d 条提交", githubsrc.HistoryCommitLimit)
	}
	var head string
	commits := make([]sourcehistory.Commit, 0, len(tokens))
	seen := make(map[string]bool, len(tokens))
	for _, token := range tokens {
		proof, err := s.readHistoryProof(spec, token)
		if err != nil || proof.Page != 0 || proof.Commit == nil || proof.Range != nil || (head != "" && proof.Head != head) {
			return "", nil, errHistoryPreview
		}
		if seen[proof.Commit.SHA] {
			return "", nil, errors.New("不能重复选择同一条提交")
		}
		head = proof.Head
		seen[proof.Commit.SHA] = true
		commits = append(commits, *proof.Commit)
	}
	slices.SortFunc(commits, func(first, second sourcehistory.Commit) int {
		return cmp.Or(second.Date.Compare(first.Date), strings.Compare(first.SHA, second.SHA))
	})
	return head, commits, nil
}
