package db

import (
	"database/sql"
	"errors"
	"time"
)

// Semgrep run states. These are what the UI shows and what the agent's INDEX.md block
// reflects; they are deliberately distinct so "never scanned" cannot be mistaken for
// "scanned and clean".
const (
	// ScanStatusRunning means a scan is in flight right now.
	ScanStatusRunning = "running"
	// ScanStatusOK means the scan finished and produced a lead set (possibly empty).
	ScanStatusOK = "ok"
	// ScanStatusFailed means the scan ran but died; leads may be stale or absent.
	ScanStatusFailed = "failed"
	// ScanStatusUnavailable means no semgrep executable was found on the host. This
	// is a configuration state, not an error, and must not fail a task.
	ScanStatusUnavailable = "unavailable"
	// ScanStatusSkipped means the task has no source tree (or it is a change-range
	// task), so there is nothing to scan.
	ScanStatusSkipped = "skipped"
)

// SemgrepRun is the last scan of one task. Only summary state lives here: the leads
// themselves stay in sourceref/index/leads.txt, so the DB and the file cannot disagree
// about what the agent was shown.
type SemgrepRun struct {
	TaskID     int64      `json:"task_id"`
	Engine     string     `json:"engine"`
	Status     string     `json:"status"`
	Leads      int        `json:"leads"`
	Total      int        `json:"total"`
	Files      int        `json:"files"`
	Errors     int        `json:"errors"`
	EngineVer  string     `json:"engine_version"`
	RulesHash  string     `json:"rules_hash"`
	Detail     string     `json:"detail,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// BeginSemgrepRun marks a scan as running. Written before the CLI is invoked so a
// crashed process leaves status=running behind instead of a stale "ok" that would make
// the lead set look current.
func (d *DB) BeginSemgrepRun(taskID int64, engine string) error {
	if taskID <= 0 {
		return nil
	}
	_, err := d.Exec(`
		INSERT INTO task_semgrep_runs (task_id, engine, status, started_at, updated_at)
		VALUES ($1, $2, $3, now(), now())
		ON CONFLICT (task_id) DO UPDATE SET
			engine=$2, status=$3, detail='', started_at=now(), finished_at=NULL, updated_at=now()`,
		taskID, engine, ScanStatusRunning)
	return err
}

// FinishSemgrepRun records the outcome. detail carries the human-readable reason for
// anything that is not "ok" — without it the UI can only say "failed", which is useless
// for deciding whether to install the binary, fix the config, or ignore it.
func (d *DB) FinishSemgrepRun(taskID int64, status string, leads, total, files, errs int, engineVer, rulesHash, detail string) error {
	if taskID <= 0 {
		return nil
	}
	// Truncate by RUNE, not by byte. These messages are Chinese, and cutting at a byte
	// offset lands mid-character most of the time — PostgreSQL then rejects the whole
	// UPDATE with "invalid byte sequence for encoding UTF8", so the scan's final state
	// never lands and the UI is stuck on "running".
	if r := []rune(detail); len(r) > 1000 {
		detail = string(r[:1000])
	}
	_, err := d.Exec(`
		UPDATE task_semgrep_runs SET
			status=$2, leads=$3, total=$4, files=$5, errors=$6,
			engine_version=$7, rules_hash=$8, detail=$9,
			finished_at=now(), updated_at=now()
		WHERE task_id=$1`,
		taskID, status, leads, total, files, errs, engineVer, rulesHash, detail)
	return err
}

// RecoverSemgrepRuns rewrites scans left in 'running' by a previous process.
//
// A scan is a goroutine in the platform process: a crash, a kill or a self-update restart
// destroys it without ever writing a terminal state. The row then says "running" forever,
// and that is not cosmetic — the UI reads 'running' as "in flight", disables 重新扫描 and
// keeps polling, so the task has no way back except an API call or an SQL update. Every
// other in-flight subsystem in this codebase is reset the same way on startup
// (RecoverFindingRetests, ResetRunningIntents, interrupted uploads).
func (d *DB) RecoverSemgrepRuns() error {
	_, err := d.Exec(`
		UPDATE task_semgrep_runs
		SET status=$1, detail=$2, finished_at=now()
		WHERE status=$3`,
		ScanStatusFailed, "服务重启，扫描已中断；可点「重新扫描」重跑", ScanStatusRunning)
	return err
}

// GetSemgrepRun returns the stored run, or (nil, nil) when the task has never been
// scanned.
func (d *DB) GetSemgrepRun(taskID int64) (*SemgrepRun, error) {
	if taskID <= 0 {
		return nil, nil
	}
	var r SemgrepRun
	err := d.QueryRow(`
		SELECT task_id, engine, status, leads, total, files, errors,
		       engine_version, rules_hash, detail, started_at, finished_at, updated_at
		FROM task_semgrep_runs WHERE task_id=$1`, taskID).Scan(
		&r.TaskID, &r.Engine, &r.Status, &r.Leads, &r.Total, &r.Files, &r.Errors,
		&r.EngineVer, &r.RulesHash, &r.Detail, &r.StartedAt, &r.FinishedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// SemgrepRunsFor returns run summaries for a batch of tasks, keyed by task id, so a task
// list could show a lead count in one query instead of N. It is NOT wired into any page
// yet — today only tests call it; the comment used to claim otherwise.
func (d *DB) SemgrepRunsFor(taskIDs []int64) (map[int64]SemgrepRun, error) {
	out := map[int64]SemgrepRun{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	rows, err := d.Query(`
		SELECT task_id, engine, status, leads, total, files, errors,
		       engine_version, rules_hash, detail, started_at, finished_at, updated_at
		FROM task_semgrep_runs WHERE task_id = ANY($1)`, taskIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r SemgrepRun
		if err := rows.Scan(&r.TaskID, &r.Engine, &r.Status, &r.Leads, &r.Total, &r.Files, &r.Errors,
			&r.EngineVer, &r.RulesHash, &r.Detail, &r.StartedAt, &r.FinishedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out[r.TaskID] = r
	}
	return out, rows.Err()
}
