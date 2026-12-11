package githubsrc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

const (
	HistoryCommitLimit    = 12
	HistoryTagLimit       = 8
	historyChangePageSize = 100
)

func (c *Client) historyURL(sp Spec, endpoint string) string {
	return fmt.Sprintf("%s/repos/%s/%s/%s", c.githubAPIBase(sp), url.PathEscape(sp.Owner()), url.PathEscape(sp.Repo()), endpoint)
}

func (c *Client) historyJSON(ctx context.Context, sp Spec, endpoint string, query url.Values, out any) (bool, error) {
	if sp.Provider != ProviderGitHub || sp.Origin != "" {
		return false, ErrInvalidURL
	}
	address := c.historyURL(sp, endpoint)
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	resp, err := c.get(ctx, address)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if err := classify(resp); err != nil {
		return false, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, apiBodyLimit+1))
	if err != nil {
		return false, err
	}
	if len(raw) > apiBodyLimit {
		return false, errors.New("GitHub 历史数据超出单次响应上限")
	}
	return strings.Contains(resp.Header.Get("Link"), `rel="next"`), json.Unmarshal(raw, out)
}

func (c *Client) ResolveHistoryBranch(ctx context.Context, sp Spec) (string, error) {
	if sp.Ref == "" {
		return c.ResolveCommit(ctx, sp)
	}
	var value struct {
		Commit struct{ SHA string } `json:"commit"`
	}
	_, err := c.historyJSON(ctx, sp, "branches/"+url.PathEscape(sp.Ref), nil, &value)
	if errors.Is(err, ErrRepoNotFound) {
		return "", ErrRefNotFound
	}
	if err != nil {
		return "", err
	}
	if !IsCommitSHA(value.Commit.SHA) {
		return "", ErrRefNotFound
	}
	return strings.ToLower(value.Commit.SHA), nil
}

type HistoryCommitPreview struct {
	Commit sourcehistory.Commit
	Title  string
	Author string
}

func (c *Client) BrowseHistoryCommits(ctx context.Context, sp Spec, head string, page int) ([]HistoryCommitPreview, bool, error) {
	if !IsCommitSHA(head) || page < 1 {
		return nil, false, ErrRefNotFound
	}
	query := url.Values{"sha": {head}, "page": {strconv.Itoa(page)}, "per_page": {"20"}}
	rows, more, err := c.historyCommitRows(ctx, sp, query)
	if err != nil {
		return nil, false, err
	}
	items := make([]HistoryCommitPreview, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		commit, err := row.historyCommit(seen)
		if err != nil {
			return nil, false, err
		}
		title, _, _ := strings.Cut(row.Commit.Message, "\n")
		items = append(items, HistoryCommitPreview{Commit: commit, Title: previewText(title, 512), Author: previewText(row.Commit.Author.Name, 128)})
	}
	return items, more && len(items) > 0, nil
}

func previewText(text string, maxRunes int) string {
	runes := []rune(strings.TrimSpace(text))
	return string(runes[:min(len(runes), maxRunes)])
}

type historyCommitRow struct {
	SHA    string
	Commit struct {
		Message   string
		Author    struct{ Name string }
		Committer struct{ Date time.Time }
	}
	Parents []struct{ SHA string }
}

func (row historyCommitRow) historyCommit(seen map[string]bool) (sourcehistory.Commit, error) {
	sha := strings.ToLower(row.SHA)
	if !IsCommitSHA(sha) || seen[sha] || row.Commit.Committer.Date.IsZero() {
		return sourcehistory.Commit{}, errors.New("GitHub 返回了无效或重复的历史提交")
	}
	seen[sha] = true
	item := sourcehistory.Commit{SHA: sha, Date: row.Commit.Committer.Date}
	if len(row.Parents) > 0 {
		item.Parent = strings.ToLower(row.Parents[0].SHA)
		if !IsCommitSHA(item.Parent) {
			return sourcehistory.Commit{}, errors.New("GitHub 返回了无效的父提交")
		}
	}
	return item, nil
}

func (c *Client) historyCommitRows(ctx context.Context, sp Spec, query url.Values) ([]historyCommitRow, bool, error) {
	var rows []historyCommitRow
	more, err := c.historyJSON(ctx, sp, "commits", query, &rows)
	return rows, more, err
}

func (c *Client) ListHistoryCommits(ctx context.Context, sp Spec, head string, window sourcehistory.Window) ([]sourcehistory.Commit, bool, error) {
	from, to, err := window.Bounds()
	if err != nil {
		return nil, false, err
	}
	since := from.Add(-time.Second)
	if since.Before(time.Unix(0, 0)) {
		since = from
	}
	query := url.Values{"sha": {head}, "since": {since.Format(time.RFC3339)}, "until": {to.Format(time.RFC3339)}, "per_page": {strconv.Itoa(HistoryCommitLimit + 1)}}
	rows, more, err := c.historyCommitRows(ctx, sp, query)
	if err != nil {
		return nil, false, err
	}
	result := make([]sourcehistory.Commit, 0, min(len(rows), HistoryCommitLimit))
	seen := make(map[string]bool)
	for _, row := range rows {
		date := row.Commit.Committer.Date
		if date.Before(from) || !date.Before(to) {
			continue
		}
		if len(result) == HistoryCommitLimit {
			return result, false, nil
		}
		item, err := row.historyCommit(seen)
		if err != nil {
			return nil, false, err
		}
		result = append(result, item)
	}
	return result, !more, nil
}

func (c *Client) ListHistoryTags(ctx context.Context, sp Spec) ([]sourcehistory.Tag, bool, error) {
	var rows []struct {
		Name   string
		Commit struct{ SHA string }
	}
	more, err := c.historyJSON(ctx, sp, "tags", url.Values{"per_page": {strconv.Itoa(HistoryTagLimit + 1)}}, &rows)
	if err != nil {
		return nil, false, err
	}
	tags := make([]sourcehistory.Tag, 0, min(len(rows), HistoryTagLimit))
	seen := make(map[string]bool)
	for _, row := range rows {
		if len(tags) == HistoryTagLimit {
			return tags, false, nil
		}
		sha := strings.ToLower(row.Commit.SHA)
		if !IsCommitSHA(sha) || row.Name == "" || seen[row.Name] {
			return nil, false, errors.New("GitHub 返回了无效或重复的标签")
		}
		seen[row.Name] = true
		tags = append(tags, sourcehistory.Tag{Name: row.Name, SHA: sha})
	}
	return tags, !more, nil
}

type HistoryChange struct {
	SHA       string `json:"sha,omitempty"`
	Path      string `json:"filename"`
	Previous  string `json:"previous_filename,omitempty"`
	Status    string `json:"status"`
	Patch     string `json:"patch,omitempty"`
	Additions int    `json:"additions,omitempty"`
	Deletions int    `json:"deletions,omitempty"`
}

func (change HistoryChange) IsEmptyFileChange() bool {
	const emptyGitBlobSHA = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
	return (change.Status == "added" || change.Status == "removed") &&
		change.Patch == "" && change.Additions == 0 && change.Deletions == 0 &&
		strings.EqualFold(change.SHA, emptyGitBlobSHA)
}

func (c *Client) HistoryChanges(ctx context.Context, sp Spec, sha string) ([]HistoryChange, bool, error) {
	return c.historyChangePage(ctx, sp, sha, 1)
}

func (c *Client) historyChangePage(ctx context.Context, sp Spec, sha string, page int) ([]HistoryChange, bool, error) {
	if !IsCommitSHA(sha) {
		return nil, false, ErrRefNotFound
	}
	var row struct {
		SHA   string
		Files []HistoryChange
	}
	query := url.Values{"per_page": {strconv.Itoa(historyChangePageSize)}}
	if page > 1 {
		query.Set("page", strconv.Itoa(page))
	}
	more, err := c.historyJSON(ctx, sp, "commits/"+sha, query, &row)
	if err != nil {
		return nil, false, err
	}
	if !strings.EqualFold(row.SHA, sha) || row.Files == nil {
		return nil, false, errors.New("GitHub 未返回该提交的文件清单")
	}
	return row.Files, !more, nil
}
