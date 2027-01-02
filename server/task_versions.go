package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/sourcehistory"
	actool "github.com/Autumn-27/norma/tool"
)

// 任务级多源码版本。
//
// 原始任务的 tasks/<id>/source 是不可变基线，新版本存到
// tasks/<id>/versions/<versionID>/source。上传只解压、计算摘要、登记元数据，
// 不覆盖基线、不创建任务、不自动建全量索引或触发全量审计：版本只服务于漏洞
// 详情里显式选择了目标版本的「版本修复核验」。

const taskVersionsDirName = "versions"

// taskForVersionRequest resolves task-scoped write/read access explicitly, in
// addition to guardTaskAccess, so direct handler tests and future routes cannot
// bypass department visibility / read-only visitor rules.
func (s *Server) taskForVersionRequest(w http.ResponseWriter, r *http.Request, write bool) (*Task, *db.User, bool) {
	u := currentUser(r)
	if u == nil {
		writeErr(w, 401, "未授权")
		return nil, nil, false
	}
	rawID := strings.TrimSpace(r.PathValue("id"))
	t, ok := s.m.Task(rawID)
	if !ok || t == nil {
		writeErr(w, 404, "task not found")
		return nil, nil, false
	}
	access := s.taskAccessFor(u, t)
	if !access.View {
		writeErr(w, 404, "task not found")
		return nil, nil, false
	}
	if write && !access.Write {
		writeErr(w, 403, "只读权限：部门访客不能修改任务版本")
		return nil, nil, false
	}
	return t, u, true
}

// beginTaskVersionMutation registers a version upload/delete/versioned review
// with the task's delete/archive barrier. Once archiving has started, new
// mutations are rejected; an operation admitted first keeps inflight non-zero,
// so archive's waitTaskQuiescent waits for it before moving files or snapshotting.
func (s *Server) beginTaskVersionMutation(taskID string) (func(), bool) {
	if s == nil || s.engine == nil || taskID == "" || !s.engine.beginTaskOperation(taskID) {
		return nil, false
	}
	return func() { s.engine.decInflight(taskID) }, true
}

func versionActorName(u *db.User) string {
	if u == nil {
		return ""
	}
	if name := strings.TrimSpace(u.DisplayName); name != "" {
		return name
	}
	return strings.TrimSpace(u.Username)
}

func versionTaskID(t *Task) (int64, error) {
	if t == nil {
		return 0, errors.New("task is nil")
	}
	id, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("invalid task id %q", t.ID)
	}
	return id, nil
}

// taskVersionSourceAbs resolves an active version's extracted source root.
func (s *Server) taskVersionSourceAbs(v *db.TaskVersion) (string, bool) {
	if s == nil || s.m == nil || v == nil || !db.ValidTaskVersionID(v.ID) {
		return "", false
	}
	rel := strings.TrimSpace(v.SourceRel)
	if rel == "" {
		return "", false
	}
	abs, err := filepath.Abs(filepath.Join(s.m.dir, filepath.FromSlash(rel)))
	if err != nil {
		return "", false
	}
	dataRoot, err := filepath.Abs(s.m.dir)
	if err != nil {
		return "", false
	}
	if relToRoot, err := filepath.Rel(dataRoot, abs); err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) {
		return "", false
	}
	if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
		return "", false
	}
	return abs, true
}

// verifyTaskVersionDigest makes sure the bytes about to be reviewed (or used to
// mark a finding fixed) are still the exact tree that was registered at upload.
// The digest is an integrity check, not a security boundary on its own: the
// retester also runs without filesystem write tools.
func verifyTaskVersionDigest(v *db.TaskVersion, sourceAbs string) error {
	if v == nil || v.Digest == "" {
		return errors.New("目标版本缺少登记摘要")
	}
	digest, err := digestSourceTree(sourceAbs)
	if err != nil {
		return fmt.Errorf("读取目标版本源码校验摘要失败：%w", err)
	}
	if digest != v.Digest {
		return errors.New("目标版本源码内容与登记时不一致")
	}
	return nil
}

// taskVersionDir is the canonical on-disk root owned by one candidate version.
// Deletion ignores any stored path and only removes this derived directory.
func (s *Server) taskVersionDir(task *Task, versionID string) (string, error) {
	if task == nil || !db.ValidTaskVersionID(versionID) {
		return "", db.ErrTaskVersionNotFound
	}
	root := filepath.Join(s.m.dir, "tasks", task.ID, taskVersionsDirName)
	return filepath.Join(root, versionID), nil
}

// listTaskVersions returns the protected baseline plus active uploaded versions.
func (s *Server) listTaskVersions(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.taskForVersionRequest(w, r, false)
	if !ok {
		return
	}
	taskID, err := versionTaskID(t)
	if err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	baseline := &db.TaskVersion{
		ID:         "baseline",
		TaskID:     taskID,
		Label:      "原始版本",
		IsBaseline: true,
		CreatedAt:  time.Unix(t.CreatedAt, 0),
	}
	if baseline.CreatedAt.Unix() <= 0 {
		baseline.CreatedAt = time.Time{}
	}
	if _, ok := s.taskSourceAbs(t); ok {
		baseline.SourceAvailable = true
	}
	if up, err := s.m.pg.TaskUploads().GetTaskUploadByTaskID(taskID); err == nil && up != nil {
		baseline.UploadedFilename = up.Filename
		baseline.FileCount = up.FileCount
		baseline.SizeBytes = up.TotalBytes
		baseline.CreatedAt = up.CreatedAt
		if up.CreatedBy != nil {
			baseline.CreatedBy = *up.CreatedBy
		}
	}
	versions, err := s.m.pg.ListTaskVersions(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, v := range versions {
		_, available := s.taskVersionSourceAbs(v)
		v.SourceAvailable = available
	}
	writeJSON(w, 200, map[string]any{"baseline": baseline, "versions": versions})
}

// uploadTaskVersion accepts multipart/form-data with a version display label
// and a full source archive. It extracts into the version's own directory,
// computes a stable tree digest, then registers the row. Any failure removes the
// partial version directory; the original task source is never touched.
// It deliberately does NOT run a static scan on the uploaded version: source_leads
// only describes the task baseline; version-fix reviews must Read/Grep target source.
func (s *Server) uploadTaskVersion(w http.ResponseWriter, r *http.Request) {
	t, u, ok := s.taskForVersionRequest(w, r, true)
	if !ok {
		return
	}
	release, admitted := s.beginTaskVersionMutation(t.ID)
	if !admitted {
		writeErr(w, 409, "任务正在归档或删除，无法上传源码版本")
		return
	}
	defer release()
	taskID, err := versionTaskID(t)
	if err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	baseAbs, ok := s.taskSourceAbs(t)
	if !ok {
		writeErr(w, 409, "任务原始源码基线不存在或未上传，无法添加源码版本")
		return
	}
	if h := readSourceHistory(filepath.Dir(baseAbs)); h != nil && h.Mode == sourcehistory.RangeMode {
		writeErr(w, 409, "区间审计任务只有固定提交的变更材料，不支持添加源码版本")
		return
	}

	versionID := "ver_" + newUploadID()
	if !db.ValidTaskVersionID(versionID) {
		writeErr(w, 500, "生成版本 id 失败")
		return
	}
	versionDir, err := s.taskVersionDir(t, versionID)
	if err != nil {
		writeErr(w, 500, "生成版本目录失败")
		return
	}
	if err := os.MkdirAll(versionDir, 0o755); err != nil {
		writeErr(w, 500, "创建版本目录失败："+err.Error())
		return
	}
	cleanup := func() { _ = os.RemoveAll(versionDir) }
	success := false
	defer func() {
		if !success {
			cleanup()
		}
	}()

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		writeErr(w, 400, "请求不是合法的文件上传")
		return
	}
	var (
		label      string
		savedName  string
		zipPath    string
		fileNameOK bool
	)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeErr(w, 400, "读取上传内容失败："+err.Error())
			return
		}
		switch {
		case part.FormName() == "label":
			raw, rerr := io.ReadAll(io.LimitReader(part, 4096))
			_ = part.Close()
			if rerr != nil {
				writeErr(w, 400, "读取版本名失败："+rerr.Error())
				return
			}
			label = string(raw)
		case part.FormName() == "file" && part.FileName() != "":
			if zipPath != "" {
				_ = part.Close()
				writeErr(w, 400, "一次只能上传一个源码压缩包")
				return
			}
			name := sanitizeUploadFilename(part.FileName())
			if !strings.HasSuffix(strings.ToLower(name), ".zip") {
				_ = part.Close()
				writeErr(w, 400, "只支持 .zip 源码压缩包")
				return
			}
			// Staging zip lives inside this version's own directory; removed once extracted.
			zipPath = filepath.Join(versionDir, "upload.zip")
			f, cerr := os.Create(zipPath)
			if cerr != nil {
				_ = part.Close()
				writeErr(w, 500, "保存上传文件失败："+cerr.Error())
				return
			}
			_, cpErr := io.Copy(f, part)
			closeErr := f.Close()
			_ = part.Close()
			if cpErr != nil {
				writeErr(w, 400, "保存上传文件失败："+cpErr.Error())
				return
			}
			if closeErr != nil {
				writeErr(w, 500, "写入上传文件失败："+closeErr.Error())
				return
			}
			savedName = name
			fileNameOK = true
		default:
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 64<<10))
			_ = part.Close()
		}
	}
	if !fileNameOK || zipPath == "" {
		writeErr(w, 400, "未收到源码文件（表单字段名应为 file）")
		return
	}
	normalized, err := db.NormalizeTaskVersionLabel(label)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	taken, err := s.m.pg.TaskVersionLabelTaken(r.Context(), taskID, normalized)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if taken {
		writeErr(w, 409, fmt.Sprintf("版本名「%s」已存在，请换一个版本名", normalized))
		return
	}

	sourceDir := filepath.Join(versionDir, "source")
	stats, err := extractZipArchive(zipPath, sourceDir)
	if err != nil {
		writeErr(w, 400, "解压失败："+err.Error())
		return
	}
	if stats.Files == 0 {
		writeErr(w, 400, "压缩包内没有可解压的源码文件")
		return
	}
	digest, err := digestSourceTree(sourceDir)
	if err != nil {
		writeErr(w, 500, "计算源码摘要失败："+err.Error())
		return
	}
	_ = os.Remove(zipPath)
	v, err := s.m.pg.CreateTaskVersion(r.Context(), db.CreateTaskVersionInput{
		ID:               versionID,
		TaskID:           taskID,
		Label:            normalized,
		Digest:           digest,
		SourceRel:        db.NewTaskVersionSourceRel(taskID, versionID),
		UploadedFilename: savedName,
		FileCount:        stats.Files,
		SizeBytes:        stats.Bytes,
		CreatedBy:        u.ID,
		CreatedByName:    versionActorName(u),
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskVersionLabelTaken) {
			writeErr(w, 409, fmt.Sprintf("版本名「%s」已存在，请换一个版本名", normalized))
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	success = true
	v.SourceAvailable = true
	log.Printf("[task-version] 任务 #%d 新增版本 %s（%s）：%d 个文件 / %.1f MB / %s", taskID, v.Label, v.ID, v.FileCount, float64(v.SizeBytes)/(1<<20), shortDigest(v.Digest))
	writeJSON(w, 201, map[string]any{
		"version": v,
		"note":    "上传版本不会自动运行静态扫描；静态扫描线索（source_leads）只覆盖任务基线版本，不适用于目标版本，版本核验时请直接 Read/Grep 目标版本源码。",
	})
}

// deleteTaskVersion detaches a candidate version's own directory before the
// tombstone commits and physically removes it only afterwards. Baseline is
// rejected explicitly; in-use versions are rejected by PurgeTaskVersion;
// completed review records keep their label/digest snapshot.
func (s *Server) deleteTaskVersion(w http.ResponseWriter, r *http.Request) {
	t, u, ok := s.taskForVersionRequest(w, r, true)
	if !ok {
		return
	}
	release, admitted := s.beginTaskVersionMutation(t.ID)
	if !admitted {
		writeErr(w, 409, "任务正在归档或删除，无法删除源码版本")
		return
	}
	defer release()
	taskID, err := versionTaskID(t)
	if err != nil {
		writeErr(w, 400, "bad task id")
		return
	}
	versionID := strings.TrimSpace(r.PathValue("versionID"))
	if versionID == "baseline" {
		writeErr(w, 409, db.ErrTaskVersionBaseline.Error())
		return
	}
	if !db.ValidTaskVersionID(versionID) {
		writeErr(w, 404, "version not found")
		return
	}
	versionDir, err := s.taskVersionDir(t, versionID)
	if err != nil {
		writeErr(w, 404, "version not found")
		return
	}
	versionsRoot := filepath.Dir(versionDir)
	// The source directory is first renamed atomically to a sibling trash path.
	// A failed/rolled-back database transaction can therefore rename it back
	// intact; only a committed tombstone is followed by the irreversible delete.
	detachedPath := ""
	v, err := s.m.pg.PurgeTaskVersion(r.Context(), taskID, versionID, u.ID, versionActorName(u), func(v *db.TaskVersion) error {
		// The directory is derived only from server-validated task id + version id.
		// Never RemoveAll a path read from the database or request.
		rel, relErr := filepath.Rel(versionsRoot, versionDir)
		if relErr != nil || rel != v.ID || strings.Contains(rel, "..") {
			return errors.New("拒绝清理非法版本路径")
		}
		trashPath := filepath.Join(versionsRoot, "."+versionID+".deleting-"+newUploadID())
		if renameErr := os.Rename(versionDir, trashPath); renameErr != nil {
			if errors.Is(renameErr, os.ErrNotExist) {
				// Already absent from disk (missing-source version): only the
				// tombstone remains to be written.
				return nil
			}
			return fmt.Errorf("移出版本源码失败：%w", renameErr)
		}
		detachedPath = trashPath
		return nil
	})
	if err != nil && detachedPath != "" {
		if restoreErr := os.Rename(detachedPath, versionDir); restoreErr != nil {
			log.Printf("[task-version] 任务 #%d 恢复版本 %s 源码失败：%v", taskID, versionID, restoreErr)
			err = errors.Join(err, fmt.Errorf("恢复版本源码失败：%w", restoreErr))
		}
	}
	switch {
	case errors.Is(err, db.ErrTaskVersionNotFound):
		writeErr(w, 404, "version not found")
		return
	case errors.Is(err, db.ErrTaskVersionInUse):
		writeErr(w, 409, "该版本正在复核中，请等待复核结束或先停止复核后再删除")
		return
	case err != nil:
		log.Printf("[task-version] 任务 #%d 删除版本 %s 失败：%v", taskID, versionID, err)
		writeErr(w, 500, "删除版本失败："+err.Error())
		return
	}
	// The tombstone is committed and the canonical source path is already gone,
	// so the version can no longer be listed or selected. Reclaiming the detached
	// directory is now ordinary garbage collection; a transient Windows lock can
	// no longer leave an active version with half-deleted source files.
	if detachedPath != "" {
		if rmErr := os.RemoveAll(detachedPath); rmErr != nil {
			log.Printf("[task-version] 任务 #%d 版本 %s 已删除，但回收临时目录失败：%v", taskID, versionID, rmErr)
		}
	}
	log.Printf("[task-version] 任务 #%d 已删除版本「%s」%s，释放约 %.1f MB", taskID, v.Label, v.ID, float64(v.SizeBytes)/(1<<20))
	writeJSON(w, 200, map[string]any{"deleted": v.ID, "label": v.Label, "released_bytes": v.SizeBytes})
}

func shortDigest(digest string) string {
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

// digestSourceTree computes a stable digest over relative paths + per-file
// SHA-256. WalkDir visits entries in lexical order, so no explicit sort is needed.
func digestSourceTree(root string) (string, error) {
	total := sha256.New()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(total, "%s\x00%x\n", filepath.ToSlash(rel), sum)
		return nil
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(total.Sum(nil)), nil
}

func fileSHA256(p string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	f, err := os.Open(p)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

type sourceFileStamp struct {
	sum  [sha256.Size]byte
	size int64
}

// scanSourceTree returns regular files keyed by slash-separated relative path.
// Symlinks and .git internals are skipped; source archives normally contain neither.
func scanSourceTree(root string) (map[string]sourceFileStamp, error) {
	out := map[string]sourceFileStamp{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" && p != root {
				return fs.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = sourceFileStamp{sum: sum, size: info.Size()}
		return nil
	})
	return out, err
}

type versionChangeFile struct {
	Path          string `json:"path"`
	Status        string `json:"status"` // added | modified | deleted
	BaselineBytes int64  `json:"baseline_bytes,omitempty"`
	TargetBytes   int64  `json:"target_bytes,omitempty"`
}

const versionDiffPageLimit = 200

// diffSourceTrees compares baseline and target at file granularity. It is a
// deterministic navigation aid for the reviewing agent, not a vulnerability
// verdict: the agent still reads the target source before concluding. Results
// are paginated over changed files so a large diff never silently hides paths.
func diffSourceTrees(baseRoot, targetRoot string, offset, limit int) (map[string]any, error) {
	base, err := scanSourceTree(baseRoot)
	if err != nil {
		return nil, fmt.Errorf("读取基线版本源码失败：%w", err)
	}
	target, err := scanSourceTree(targetRoot)
	if err != nil {
		return nil, fmt.Errorf("读取目标版本源码失败：%w", err)
	}
	paths := make([]string, 0, len(base)+len(target))
	seen := make(map[string]struct{}, len(base)+len(target))
	for p := range base {
		seen[p] = struct{}{}
		paths = append(paths, p)
	}
	for p := range target {
		if _, ok := seen[p]; !ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	var added, modified, deleted, unchanged int
	changes := make([]versionChangeFile, 0)
	changedIndex := 0
	for _, p := range paths {
		b, inBase := base[p]
		t, inTarget := target[p]
		switch {
		case inBase && inTarget && b.sum == t.sum:
			unchanged++
			continue
		case !inBase:
			added++
			if changedIndex >= offset && len(changes) < limit {
				changes = append(changes, versionChangeFile{Path: p, Status: "added", TargetBytes: t.size})
			}
		case !inTarget:
			deleted++
			if changedIndex >= offset && len(changes) < limit {
				changes = append(changes, versionChangeFile{Path: p, Status: "deleted", BaselineBytes: b.size})
			}
		default:
			modified++
			if changedIndex >= offset && len(changes) < limit {
				changes = append(changes, versionChangeFile{Path: p, Status: "modified", BaselineBytes: b.size, TargetBytes: t.size})
			}
		}
		changedIndex++
	}
	changedTotal := added + modified + deleted
	returned := len(changes)
	nextOffset := 0
	hasMore := false
	if offset+returned < changedTotal {
		hasMore = true
		nextOffset = offset + returned
	}
	hint := ""
	switch {
	case changedTotal == 0:
		hint = "两个版本的源码文件内容完全一致（忽略 .git 内部文件），目标版本没有任何源码改动；请基于源码证据判断原漏洞在该版本中的状态。"
	case hasMore:
		hint = fmt.Sprintf("当前仅返回从第 %d 个开始的变化文件（本页 %d 个，共 %d 个），仍有 %d 个变化未列出。绝不能把未出现在当前页的文件当成未修改：请用 offset=%d 继续获取下一页，或直接用 Read/Grep 核对 target_source_root。",
			offset+1, returned, changedTotal, changedTotal-offset-returned, nextOffset)
	case offset > 0:
		hint = fmt.Sprintf("本页已到达全部 %d 个变化文件的末尾，未列出的普通文件与基线一致（忽略 .git 内部文件）。以上仅为文件级差异摘要，不含代码正文；请用 Read/Grep 打开 base_source_root 与 target_source_root 下与漏洞证据、调用链相关的文件，核对目标版本中原因果链是否仍成立。", changedTotal)
	default:
		hint = fmt.Sprintf("本页已列出全部 %d 个变化文件；未列出的普通文件与基线一致（忽略 .git 内部文件）。以上仅为文件级差异摘要，不含代码正文；请用 Read/Grep 打开 base_source_root 与 target_source_root 下与漏洞证据、调用链相关的文件，核对目标版本中原因果链是否仍成立。", changedTotal)
	}
	return map[string]any{
		"summary": map[string]any{
			"added": added, "modified": modified, "deleted": deleted,
			"unchanged": unchanged, "changed_total": changedTotal,
			"returned": returned, "offset": offset, "limit": limit,
			"truncated": hasMore, "has_more": hasMore,
			"next_offset": nextOffset,
		},
		"files":              changes,
		"base_source_root":   baseRoot,
		"target_source_root": targetRoot,
		"hint":               hint,
	}, nil
}

// toolFindingVersionChanges is the read-only diff-navigation tool bound to the
// manual review agent. Ownership and target come exclusively from the runtime
// conversation's retest row; no finding/task/version ids are accepted from the LLM.
func (s *Server) toolFindingVersionChanges() actool.CoreTool {
	return roTool("get_finding_version_changes",
		"仅用于「版本修复核验」会话：读取当前会话的原基线版本与目标版本之间的文件级变化摘要（新增/修改/删除的路径、大小与计数，不含代码正文）。归属由会话决定，不接受 finding/task/version 参数。默认最多返回 200 条；当 summary.has_more=true 时必须用 offset=summary.next_offset 继续分页，不能把当前页未出现的文件当成未修改。拿到路径后用 Read/Grep 读取返回的 base_source_root 与 target_source_root 下真实源码进行核对。",
		objSchema(map[string]any{
			"offset": map[string]any{"type": "integer", "minimum": 0, "description": "可选：跳过前多少个变化文件，默认 0。summary.has_more=true 时用 summary.next_offset 继续取下一页。"},
			"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": versionDiffPageLimit, "description": "可选：本页最多返回多少个变化文件，默认及最大均为 200。"},
		}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var a struct {
				Offset int `json:"offset"`
				Limit  int `json:"limit"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &a); err != nil {
					return actool.Errorf(fmt.Sprintf("版本差异参数不合法：%v", err)), nil
				}
			}
			if a.Offset < 0 {
				return actool.Errorf("offset 不能小于 0"), nil
			}
			limit := a.Limit
			if limit == 0 {
				limit = versionDiffPageLimit
			}
			if limit < 1 || limit > versionDiffPageLimit {
				return actool.Errorf(fmt.Sprintf("limit 需在 1 到 %d 之间", versionDiffPageLimit)), nil
			}
			r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if r == nil {
				return actool.Errorf("当前会话未关联复核记录"), nil
			}
			if r.TargetVersionLabel == "" {
				return actool.Errorf("本轮是原基线真实性复核，没有目标版本；只有选择了源码版本的版本修复核验才能查看版本差异"), nil
			}
			if r.TargetVersionPurged || r.TargetVersionID == "" {
				return actool.Errorf(fmt.Sprintf("目标版本「%s」的源码已清理，无法读取版本差异；历史结论仍然保留", r.TargetVersionLabel)), nil
			}
			f, err := s.m.pg.GetFinding(r.FindingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if f == nil || f.TaskID == nil {
				return actool.Errorf("漏洞或所属任务已不存在，无法读取版本差异"), nil
			}
			task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10))
			if !ok || task == nil {
				return actool.Errorf("任务当前未加载，无法读取版本差异"), nil
			}
			v, err := s.m.pg.GetTaskVersion(ctx, *f.TaskID, r.TargetVersionID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if v == nil {
				return actool.Errorf(fmt.Sprintf("目标版本「%s」不存在或源码已清理", r.TargetVersionLabel)), nil
			}
			baseAbs, ok := s.taskSourceAbs(task)
			if !ok {
				return actool.Errorf("原基线源码不存在或未上传，无法比较版本差异"), nil
			}
			targetAbs, ok := s.taskVersionSourceAbs(v)
			if !ok {
				return actool.Errorf(fmt.Sprintf("目标版本「%s」的源码目录不存在，无法比较版本差异", r.TargetVersionLabel)), nil
			}
			if err := verifyTaskVersionDigest(v, targetAbs); err != nil {
				return actool.Errorf("目标版本源码完整性校验失败：" + err.Error() + "；不能基于当前目录判断修复情况，请保存 inconclusive"), nil
			}
			diff, err := diffSourceTrees(baseAbs, targetAbs, a.Offset, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			diff["mode"] = "version_fix"
			diff["target_version"] = map[string]any{"id": v.ID, "label": v.Label, "digest": v.Digest, "source_root": targetAbs}
			diff["baseline_version"] = map[string]any{"label": "原始版本", "source_root": baseAbs}
			return jsonResult(diff)
		})
}

const settingVersionDiffPaginationMigrated = "retester.version_diff_pagination_v1"

const legacyVersionDiffToolDescription = "仅用于「版本修复核验」会话：读取当前会话的原基线版本与目标版本之间的文件级变化摘要（新增/修改/删除的路径、大小与计数，不含代码正文）。无参数，归属由会话决定。拿到路径后用 Read/Grep 读取返回的 base_source_root 与 target_source_root 下真实源码进行核对。"

// migrateVersionDiffPaginationTool propagates the optional offset/limit schema
// to already-seeded databases. tools.schema overrides the code-defined schema at
// runtime, so without this one-time update existing installs would never show
// the model the pagination arguments. A user-edited description is preserved.
func (s *Server) migrateVersionDiffPaginationTool() error {
	if v, ok, err := s.m.pg.GetSetting(settingVersionDiffPaginationMigrated); err == nil && ok && v == "1" {
		return nil
	}
	var builtin actool.CoreTool
	for _, t := range s.findingRetestTools() {
		if t.Name() == "get_finding_version_changes" {
			builtin = t
			break
		}
	}
	if builtin == nil {
		return nil
	}
	row, err := s.m.pg.GetTool(builtin.Name())
	if err != nil {
		return err
	}
	if row != nil && row.System {
		schema, err := json.Marshal(builtin.InputSchema())
		if err != nil {
			return err
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$1::jsonb,
			description=CASE WHEN description=$2 THEN $3 ELSE description END,
			updated_at=now() WHERE key=$4 AND system`,
			string(schema), legacyVersionDiffToolDescription, builtin.Description(), builtin.Name()); err != nil {
			return err
		}
	}
	return s.m.pg.SetSetting(settingVersionDiffPaginationMigrated, "1")
}
