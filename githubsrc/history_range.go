package githubsrc

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

const HistoryRangeLimit = 40

var (
	ErrHistoryRangeEmpty = errors.New("该日期范围内没有第一父链提交")
	ErrHistoryRangeLimit = errors.New("日期范围内超过 40 条第一父链提交，请缩短区间")
	ErrHistoryRangeDepth = errors.New("未能在回溯预算内确认区间边界，请选择更接近分支头的范围")
	ErrHistoryRangeOrder = errors.New("分支第一父链的提交时间倒挂，无法可靠划定该区间")
)

func (c *Client) RangeChanges(ctx context.Context, sp Spec, commit sourcehistory.Commit, fileBudget int) ([]HistoryChange, bool, error) {
	if fileBudget <= 0 {
		return nil, false, nil
	}
	if !commit.Merge {
		var files []HistoryChange
		maxPages := 1 + (min(fileBudget, sourcehistory.MaxRangeFiles)-1)/historyChangePageSize
		for page := 1; page <= maxPages && len(files) < fileBudget; page++ {
			rows, complete, err := c.historyChangePage(ctx, sp, commit.SHA, page)
			files = append(files, rows...)
			if err != nil || complete {
				return files, complete, err
			}
		}
		return files, false, nil
	}
	if !IsCommitSHA(commit.Parent) || !IsCommitSHA(commit.SHA) {
		return nil, false, ErrRefNotFound
	}
	var comparison struct {
		Base  struct{ SHA string } `json:"merge_base_commit"`
		Files []HistoryChange      `json:"files"`
	}
	_, err := c.historyJSON(ctx, sp, "compare/"+commit.Parent+"..."+commit.SHA, url.Values{"page": {"1"}, "per_page": {"1"}}, &comparison)
	if err != nil {
		return nil, false, err
	}
	if !strings.EqualFold(comparison.Base.SHA, commit.Parent) || comparison.Files == nil {
		return nil, false, errors.New("合并补丁未能固定到第一父提交")
	}
	return comparison.Files, len(comparison.Files) < 300, nil
}

type HistoryRange struct {
	Baseline string
	Commits  []HistoryCommitPreview
}

func (c *Client) ListHistoryRange(ctx context.Context, sp Spec, head string, window sourcehistory.Window) (HistoryRange, error) {
	from, to, err := window.Bounds()
	if err != nil {
		return HistoryRange{}, err
	}
	if !IsCommitSHA(head) {
		return HistoryRange{}, ErrRefNotFound
	}
	var result HistoryRange
	var newer time.Time
	rowsBySHA := make(map[string]historyCommitRow)
	seen := make(map[string]bool)
	requests := 0
	for current := head; current != ""; {
		if row, ok := rowsBySHA[current]; !ok {
			if requests == 8 {
				return HistoryRange{}, ErrHistoryRangeDepth
			}
			requests++
			rows, _, err := c.historyCommitRows(ctx, sp, url.Values{"sha": {current}, "per_page": {"50"}})
			if err != nil {
				return HistoryRange{}, err
			}
			for _, row := range rows {
				rowsBySHA[strings.ToLower(row.SHA)] = row
			}
			if _, ok := rowsBySHA[current]; !ok {
				return HistoryRange{}, ErrHistoryRangeDepth
			}
		} else {
			commit, err := row.historyCommit(seen)
			if err != nil {
				return HistoryRange{}, err
			}
			if !newer.IsZero() && commit.Date.After(newer) {
				return HistoryRange{}, ErrHistoryRangeOrder
			}
			if commit.Date.Before(from) {
				result.Baseline = commit.SHA
				break
			}
			if commit.Date.Before(to) {
				if len(result.Commits) == HistoryRangeLimit {
					return HistoryRange{}, ErrHistoryRangeLimit
				}
				commit.Merge = len(row.Parents) > 1
				title, _, _ := strings.Cut(row.Commit.Message, "\n")
				result.Commits = append(result.Commits, HistoryCommitPreview{Commit: commit, Title: previewText(title, 512)})
			}
			current, newer = commit.Parent, commit.Date
		}
	}
	if len(result.Commits) == 0 {
		return HistoryRange{}, ErrHistoryRangeEmpty
	}
	slices.Reverse(result.Commits)
	return result, nil
}
