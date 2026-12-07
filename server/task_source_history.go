package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/githubsrc"
	"github.com/Autumn-27/artex/internal/sourcehistory"
)

const historySnapshotBytes = 24 << 20
const historyBudgetBytes = 192 << 20

var errHistoryUnavailable = errors.New("无法取得历史提交，请缩短日期范围或稍后重试")

func sourceHistoryForUpload(up *db.TaskUpload) *sourcehistory.Manifest {
	if up.Origin != "github" || up.State != db.UploadStateReady {
		return nil
	}
	return readSourceHistory(filepath.Dir(up.SourcePath))
}

func readSourceHistory(dir string) *sourcehistory.Manifest {
	m, err := sourcehistory.Load(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[history] manifest read failed: %v", err)
	}
	return m
}

func (s *Server) taskHistory(t *Task) *sourcehistory.Manifest {
	if dir, ok := s.taskSourceAbs(t); ok {
		return readSourceHistory(filepath.Dir(dir))
	}
	return nil
}

func moveSourceHistory(up *db.TaskUpload, taskDir string) error {
	if up.Origin != "github" {
		return nil
	}
	from := filepath.Join(filepath.Dir(up.SourcePath), sourcehistory.Dir)
	if _, err := os.Stat(from); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	to := filepath.Join(taskDir, sourcehistory.Dir)
	if err := os.Rename(from, to); err != nil {
		return copyDirTree(from, to)
	}
	return nil
}

func (s *Server) prepareSourceHistory(ctx context.Context, dir string, spec githubsrc.Spec, head, wrapper string, window *sourcehistory.Window, selected []sourcehistory.Commit) error {
	client := s.githubClient()
	m := sourcehistory.Manifest{
		RepoURL: spec.WebURL(), Branch: spec.Ref, Head: head, Commits: selected, CommitsComplete: true,
		Snapshots: map[string]bool{head: true},
	}
	if window != nil {
		commits, complete, err := client.ListHistoryCommits(ctx, spec, head, *window)
		if err != nil {
			return fmt.Errorf("%w: %w", errHistoryUnavailable, err)
		}
		m.Window, m.Commits, m.CommitsComplete = *window, commits, complete
		if !complete {
			m.Warnings = append(m.Warnings, "提交列表已达上限，仅保留前 12 条；请缩短日期范围。")
		}
	}
	tags, tagsComplete, err := client.ListHistoryTags(ctx, spec)
	m.Tags, m.TagsComplete = tags, tagsComplete
	if err != nil {
		m.Warnings = append(m.Warnings, "未能取得标签列表，版本影响未知。")
	} else if !tagsComplete {
		m.Warnings = append(m.Warnings, "只列出 GitHub 返回的前 8 个标签，其余版本影响未知。")
	}
	root := filepath.Join(dir, sourcehistory.Dir)
	changesDir := filepath.Join(root, "changes")
	if err := os.MkdirAll(changesDir, 0o755); err != nil {
		return err
	}
	var gaps, unlisted int
	remaining := int64(historyBudgetBytes)
	compressedRemaining := int64(historyBudgetBytes)
	capture := func(sha string) error {
		if sha == "" {
			return nil
		}
		if _, known := m.Snapshots[sha]; known {
			return nil
		}
		var ok bool
		if remaining > 0 && compressedRemaining > 0 && ctx.Err() == nil {
			bytes, downloaded, err := saveHistorySnapshot(ctx, client, spec, sha, wrapper, root, min(remaining, historySnapshotBytes), min(compressedRemaining, historySnapshotBytes))
			compressedRemaining -= downloaded
			if err == nil {
				ok, remaining = true, remaining-bytes
			}
		}
		m.Snapshots[sha] = ok
		if !ok {
			gaps++
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		return nil
	}
	for index, commit := range m.Commits {
		files, complete, err := client.HistoryChanges(ctx, spec, commit.SHA)
		if err == nil {
			if err := writeHistoryJSON(filepath.Join(changesDir, commit.SHA+".json"), files); err != nil {
				return err
			}
			m.Commits[index].Changes = true
		}
		if err != nil || !complete {
			unlisted++
		}
		if err := capture(commit.SHA); err != nil {
			return err
		}
		if err := capture(commit.Parent); err != nil {
			return err
		}
	}
	for _, tag := range m.Tags {
		if err := capture(tag.SHA); err != nil {
			return err
		}
	}
	if unlisted > 0 {
		m.Warnings = append(m.Warnings, fmt.Sprintf("有 %d 条提交的变更清单不完整，不能据此声明全量覆盖。", unlisted))
	}
	if gaps > 0 {
		m.Warnings = append(m.Warnings, fmt.Sprintf("有 %d 份历史源码快照因大小限制或下载失败未取得。", gaps))
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		m.Warnings = append(m.Warnings, "历史材料拉取达到时间上限，仅保留已取得的材料。")
	}
	return writeHistoryJSON(filepath.Join(root, "manifest.json"), m)
}

func writeHistoryJSON(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

func saveHistorySnapshot(ctx context.Context, client *githubsrc.Client, spec githubsrc.Spec, sha, wrapper, root string, extractLimit, downloadLimit int64) (int64, int64, error) {
	body, _, err := client.OpenArchive(ctx, spec, sha)
	if err != nil {
		return 0, 0, err
	}
	defer body.Close()
	zip, err := os.CreateTemp(root, "snapshot-*.zip")
	if err != nil {
		return 0, 0, err
	}
	defer os.Remove(zip.Name())
	downloaded, readErr := io.Copy(zip, io.LimitReader(body, downloadLimit+1))
	closeErr := zip.Close()
	if readErr != nil || closeErr != nil || downloaded > downloadLimit {
		return 0, downloaded, errors.New("历史快照下载中断或超过上限")
	}
	dest := filepath.Join(root, "snapshots", sha)
	stats, err := extractZipArchiveOpts(zip.Name(), dest, extractOptions{WrapperPrefix: wrapper, MaxBytes: extractLimit, MaxFiles: 15000, Context: ctx})
	if err != nil || stats.Files == 0 {
		_ = os.RemoveAll(dest)
		return 0, downloaded, errors.New("无法解压历史快照或超过上限")
	}
	return stats.Bytes, downloaded, nil
}
