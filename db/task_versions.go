package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// 任务级源码版本（task_versions）。原始源码作为受保护基线不在此表，候选版本
// 每次上传一行，source_rel 指向 tasks/<taskID>/versions/<id>/source。
const (
	MaxTaskVersionLabelRunes  = 64
	MaxTaskVersionSourceRunes = 512
)

var (
	ErrTaskVersionNotFound     = errors.New("task version not found")
	ErrTaskVersionLabelTaken   = errors.New("version label already exists")
	ErrTaskVersionLabelInvalid = errors.New("版本名不合法")
	ErrTaskVersionInUse        = errors.New("版本正在被复核会话使用")
	ErrTaskVersionIDInvalid    = errors.New("版本 id 不合法")
	ErrTaskVersionBaseline     = errors.New("原始版本是任务基线，不能删除")
	taskVersionIDPattern       = regexp.MustCompile(`^ver_[0-9a-f]{16}$`)
)

// TaskVersion is one uploaded candidate source version of a task.
//
// SourceRel is deliberately never serialized to clients. InUse / SourceAvailable
// are derived by the read queries / server so the UI can disable a delete that
// would interrupt a running review or point at a missing tree.
type TaskVersion struct {
	ID               string     `json:"id"`
	TaskID           int64      `json:"-"`
	Label            string     `json:"label"`
	Digest           string     `json:"digest"`
	SourceRel        string     `json:"-"`
	UploadedFilename string     `json:"uploaded_filename"`
	FileCount        int64      `json:"file_count"`
	SizeBytes        int64      `json:"size_bytes"`
	CreatedBy        int64      `json:"uploaded_by,omitempty"`
	CreatedByName    string     `json:"uploaded_by_name"`
	CreatedAt        time.Time  `json:"created_at"`
	DeletedAt        *time.Time `json:"-"`
	DeletedBy        int64      `json:"-"`
	DeletedByName    string     `json:"-"`
	SourcePurged     bool       `json:"source_purged"`
	InUse            bool       `json:"in_use"`
	SourceAvailable  bool       `json:"source_available"`
	IsBaseline       bool       `json:"is_baseline,omitempty"`
}

// CreateTaskVersionInput is the already-extracted candidate to register.
type CreateTaskVersionInput struct {
	ID               string
	TaskID           int64
	Label            string
	Digest           string
	SourceRel        string
	UploadedFilename string
	FileCount        int64
	SizeBytes        int64
	CreatedBy        int64
	CreatedByName    string
}

// NormalizeTaskVersionLabel validates a user-supplied display label. Labels are
// display-only (never used as a filesystem path), but must still be predictable:
// non-empty, bounded, no control characters, and not colliding with the reserved
// name of the immutable baseline shown in the version picker.
func NormalizeTaskVersionLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if label == "" {
		return "", fmt.Errorf("%w：版本名不能为空", ErrTaskVersionLabelInvalid)
	}
	if !utf8.ValidString(label) {
		return "", fmt.Errorf("%w：版本名包含非法字符", ErrTaskVersionLabelInvalid)
	}
	if utf8.RuneCountInString(label) > MaxTaskVersionLabelRunes {
		return "", fmt.Errorf("%w：版本名不能超过 %d 个字符", ErrTaskVersionLabelInvalid, MaxTaskVersionLabelRunes)
	}
	for _, r := range label {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return "", fmt.Errorf("%w：版本名不能包含换行或控制字符", ErrTaskVersionLabelInvalid)
		}
	}
	switch strings.ToLower(label) {
	case "baseline", "original", "原始版本", "原版本", "基线版本":
		return "", fmt.Errorf("%w：%q 是保留名称，请换一个版本名", ErrTaskVersionLabelInvalid, label)
	}
	return label, nil
}

// ValidTaskVersionID reports whether id is an opaque server-generated version id.
func ValidTaskVersionID(id string) bool {
	return taskVersionIDPattern.MatchString(id)
}

// NewTaskVersionSourceRel is the canonical relative source directory for a
// version, rooted at the data directory. Kept in db so server and tests agree.
func NewTaskVersionSourceRel(taskID int64, versionID string) string {
	return fmt.Sprintf("tasks/%d/versions/%s/source", taskID, versionID)
}

const taskVersionSelect = `v.id, v.task_id, v.label, v.digest, v.source_rel,
	v.uploaded_filename, v.file_count, v.size_bytes, COALESCE(v.created_by, 0),
	v.created_by_name, v.created_at, v.source_purged,
	EXISTS(SELECT 1 FROM finding_retests r WHERE r.target_version_id=v.id AND r.status IN ('pending','running'))`

func scanTaskVersion(row interface{ Scan(...any) error }) (*TaskVersion, error) {
	v := &TaskVersion{}
	err := row.Scan(&v.ID, &v.TaskID, &v.Label, &v.Digest, &v.SourceRel,
		&v.UploadedFilename, &v.FileCount, &v.SizeBytes, &v.CreatedBy,
		&v.CreatedByName, &v.CreatedAt, &v.SourcePurged, &v.InUse)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return v, err
}

// CreateTaskVersion registers an already-extracted version. The caller must
// have moved the source tree into place before calling; on error it owns cleanup.
func (d *DB) CreateTaskVersion(ctx context.Context, in CreateTaskVersionInput) (*TaskVersion, error) {
	label, err := NormalizeTaskVersionLabel(in.Label)
	if err != nil {
		return nil, err
	}
	if !ValidTaskVersionID(in.ID) {
		return nil, ErrTaskVersionIDInvalid
	}
	if in.TaskID <= 0 {
		return nil, ErrTaskVersionNotFound
	}
	if strings.TrimSpace(in.SourceRel) == "" || len(in.SourceRel) > MaxTaskVersionSourceRunes {
		return nil, errors.New("版本源码路径不合法")
	}
	row := d.QueryRowContext(ctx, `WITH v AS (INSERT INTO task_versions
		(id, task_id, label, digest, source_rel, uploaded_filename, file_count, size_bytes, created_by, created_by_name)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,0),$10)
		RETURNING *)
		SELECT `+taskVersionSelect+` FROM v`,
		in.ID, in.TaskID, label, in.Digest, in.SourceRel, in.UploadedFilename,
		in.FileCount, in.SizeBytes, in.CreatedBy, strings.TrimSpace(in.CreatedByName))
	v, err := scanTaskVersion(row)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrTaskVersionLabelTaken
		}
		return nil, err
	}
	return v, nil
}

// ListTaskVersions returns active (not deleted) candidate versions, oldest first
// so the UI reads in upload order. Baseline is represented by the task itself.
func (d *DB) ListTaskVersions(ctx context.Context, taskID int64) ([]*TaskVersion, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+taskVersionSelect+`
		FROM task_versions v
		WHERE v.task_id=$1 AND v.deleted_at IS NULL
		ORDER BY v.created_at ASC, v.id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskVersion{}
	for rows.Next() {
		v, err := scanTaskVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetTaskVersion returns one active version scoped to its task, or nil.
func (d *DB) GetTaskVersion(ctx context.Context, taskID int64, versionID string) (*TaskVersion, error) {
	if !ValidTaskVersionID(versionID) {
		return nil, nil
	}
	return scanTaskVersion(d.QueryRowContext(ctx, `SELECT `+taskVersionSelect+`
		FROM task_versions v WHERE v.task_id=$1 AND v.id=$2 AND v.deleted_at IS NULL`, taskID, versionID))
}

// TaskVersionLabelTaken is a cheap preflight before extracting a large archive.
// The partial unique index remains the authoritative race-free guard.
func (d *DB) TaskVersionLabelTaken(ctx context.Context, taskID int64, rawLabel string) (bool, error) {
	label, err := NormalizeTaskVersionLabel(rawLabel)
	if err != nil {
		return false, err
	}
	var taken bool
	err = d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_versions
		WHERE task_id=$1 AND lower(label)=lower($2) AND deleted_at IS NULL)`, taskID, label).Scan(&taken)
	return taken, err
}

// PurgeTaskVersion marks a candidate version deleted while keeping the row as a
// tombstone for historical review records. The caller's detach callback runs
// inside the transaction and is expected to atomically move the source tree out
// of its canonical location (for example, to a same-volume trash path); the
// caller removes that detached tree only after this function commits.
//
// The row is locked FOR UPDATE before active references are checked:
//   - starting a version review takes FOR SHARE on the same row and inserts its
//     pending retest before committing, so this transaction waits for that
//     commit and then reads the reference in a fresh statement;
//   - an in-flight (pending/running) review blocks deletion with ErrTaskVersionInUse;
//   - completed reviews survive: their snapshot/label/digest are never removed,
//     and target_version_purged tells the UI the source itself is no longer on disk.
//
// The filesystem is not transactional: detach must be atomic/reversible, and
// if it returns an error the database rolls back with the canonical source
// still intact. If a later database step fails, the caller is responsible for
// moving the detached tree back.
func (d *DB) PurgeTaskVersion(ctx context.Context, taskID int64, versionID string, deletedBy int64, deletedByName string, detach func(v *TaskVersion) error) (*TaskVersion, error) {
	if !ValidTaskVersionID(versionID) {
		return nil, ErrTaskVersionNotFound
	}
	// Every statement below must see commits that landed while the row lock was
	// awaited. READ COMMITTED gives the post-lock InUse query a fresh snapshot;
	// putting EXISTS in the locking SELECT would evaluate it against the stale
	// snapshot taken before a concurrent review creator committed.
	tx, err := d.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var lockedID string
	err = tx.QueryRowContext(ctx, `SELECT v.id FROM task_versions v
		WHERE v.task_id=$1 AND v.id=$2 AND v.deleted_at IS NULL FOR UPDATE OF v`, taskID, versionID).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskVersionNotFound
	}
	if err != nil {
		return nil, err
	}
	// This is deliberately a separate statement after the row lock has been
	// acquired. A concurrent CreateFindingRetestForVersion holds FOR SHARE until
	// its pending retest is committed; once we get here that commit is visible.
	v, err := scanTaskVersion(tx.QueryRowContext(ctx, `SELECT `+taskVersionSelect+`
		FROM task_versions v WHERE v.task_id=$1 AND v.id=$2 AND v.deleted_at IS NULL`, taskID, versionID))
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, ErrTaskVersionNotFound
	}
	if v.InUse {
		return nil, ErrTaskVersionInUse
	}
	if detach != nil {
		if err := detach(v); err != nil {
			return nil, err
		}
	}
	var deletedAt time.Time
	if err := tx.QueryRowContext(ctx, `UPDATE task_versions SET
		deleted_at=now(), deleted_by=NULLIF($3,0), deleted_by_name=$4, source_purged=true
		WHERE id=$1 AND task_id=$2 RETURNING deleted_at`,
		versionID, taskID, deletedBy, strings.TrimSpace(deletedByName)).Scan(&deletedAt); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_retests SET target_version_purged=true WHERE target_version_id=$1`, versionID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	v.DeletedAt = &deletedAt
	v.SourcePurged = true
	v.InUse = false
	return v, nil
}
