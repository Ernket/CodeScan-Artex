package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/githubsrc"
	"github.com/Autumn-27/artex/internal/sourcehistory"
)

func (s *Server) prepareRangeHistory(ctx context.Context, dir string, spec githubsrc.Spec, wrapper string, manifest sourcehistory.Manifest) (int, int64, error) {
	client := s.githubClient()
	coverage := &sourcehistory.RangeCoverage{}
	manifest.RangeCoverage = coverage
	var changes []sourcehistory.RangeChange
	remaining := sourcehistory.MaxRangePatchBytes
	for index, commit := range manifest.Commits {
		if coverage.Files >= sourcehistory.MaxRangeFiles || ctx.Err() != nil {
			coverage.Incomplete++
			continue
		}
		rows, complete, err := client.RangeChanges(ctx, spec, commit, sourcehistory.MaxRangeFiles-coverage.Files)
		if err != nil || !complete {
			coverage.Incomplete++
		}
		seen := make(map[string]bool, len(rows))
		for _, row := range rows {
			if coverage.Files >= sourcehistory.MaxRangeFiles {
				coverage.MissingReasons.FileLimit++
				continue
			}
			if seen[row.Path] || !sourcehistory.RangePath(row.Path) || (row.Previous != "" && !sourcehistory.RangePath(row.Previous)) ||
				(row.Status == "renamed" && (row.Previous == "" || row.Previous == row.Path)) || row.Additions < 0 || row.Deletions < 0 {
				coverage.MissingReasons.InvalidMetadata++
				continue
			}
			before := row.Previous
			switch row.Status {
			case "added", "removed", "modified", "renamed", "copied", "changed", "unchanged":
			default:
				coverage.MissingReasons.InvalidMetadata++
				continue
			}
			if before == "" {
				before = row.Path
			}
			seen[row.Path] = true
			change := sourcehistory.RangeChange{SHA: commit.SHA, Path: row.Path, Previous: before, Status: row.Status}
			switch {
			case row.IsEmptyFileChange():
				change.EmptyFile = true
				coverage.EmptyFiles++
			case row.Patch == "":
				if row.Status != "renamed" || row.Additions != 0 || row.Deletions != 0 {
					coverage.MissingReasons.NoPatch++
				}
			case len(row.Patch) > remaining:
				coverage.MissingReasons.PatchBudget++
			default:
				if hunks, ok := sourcehistory.ParseRangePatch(row.Patch, row.Additions, row.Deletions); ok {
					change.Hunks = hunks
					remaining -= len(row.Patch)
					manifest.Commits[index].Changes = true
				} else {
					coverage.MissingReasons.InvalidPatch++
				}
			}
			changes = append(changes, change)
			coverage.Files++
		}
	}
	coverage.Missing = coverage.MissingReasons.Total()
	if coverage.Incomplete > 0 {
		manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("%d 条提交的文件清单不完整（上游分页、拉取失败或预算上限）。", coverage.Incomplete))
	}
	if coverage.Missing > 0 {
		manifest.Warnings = append(manifest.Warnings, fmt.Sprintf("%d 项文件变更未取得可核对的文本证据。", coverage.Missing))
	}
	bundle := sourcehistory.RangeBundle{Groups: sourcehistory.GroupChanges(changes)}
	if len(changes) > 0 && ctx.Err() == nil {
		temp, err := os.MkdirTemp(dir, "range-context-")
		if err != nil {
			return 0, 0, err
		}
		defer os.RemoveAll(temp)
		if _, _, err := saveHistorySnapshot(ctx, client, spec, manifest.Tip, wrapper, temp, historySnapshotBytes, historySnapshotBytes); err == nil {
			coverage.ContextReady = bundle.CollectReferences(filepath.Join(temp, "snapshots", manifest.Tip), manifest.Tip) == nil
		}
	}
	if !coverage.ContextReady {
		manifest.Warnings = append(manifest.Warnings, "未取得期末引用上下文；需要该上下文的期末状态保持未知。")
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	root := filepath.Join(dir, sourcehistory.Dir)
	for _, folder := range []string{root, filepath.Join(dir, "source")} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			return 0, 0, err
		}
	}
	if err := writeHistoryJSON(filepath.Join(root, sourcehistory.RangeFile), bundle); err != nil {
		return 0, 0, err
	}
	if err := writeHistoryJSON(filepath.Join(root, "manifest.json"), manifest); err != nil {
		return 0, 0, err
	}
	return coverage.Files, int64(sourcehistory.MaxRangePatchBytes - remaining), nil
}
