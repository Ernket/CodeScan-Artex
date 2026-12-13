package db

import (
	"strings"
	"testing"
)

// newSemgrepTask inserts a bare task row so the FK on task_semgrep_runs.task_id can be
// satisfied. tasks.exploration_id is NOT NULL and UNIQUE, so each call makes its own
// exploration; the returned cleanup removes the task (and, by cascade, its run row).
func newSemgrepTask(t *testing.T, d *DB) (int64, func()) {
	t.Helper()
	expID, err := d.CreateExploration("test", "semgrep run 状态")
	if err != nil {
		t.Fatalf("create exploration: %v", err)
	}
	var taskID int64
	if err := d.QueryRow(`
		INSERT INTO tasks (name, description, goal, exploration_id)
		VALUES ('t', '', 'g', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
		t.Fatalf("create task: %v", err)
	}
	return taskID, func() {
		d.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	}
}

// TestSemgrepRunLifecycle covers the whole write path for 扫描线索: never-scanned reads
// as (nil,nil), Begin → running, Finish → terminal state with counters, and a second
// Begin clearing the previous run instead of leaving a stale "ok".
func TestSemgrepRunLifecycle(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	taskID, cleanup := newSemgrepTask(t, d)
	defer cleanup()

	run, err := d.GetSemgrepRun(taskID)
	if err != nil || run != nil {
		t.Fatalf("never-scanned task must read as (nil,nil), got %+v, %v", run, err)
	}

	if err := d.BeginSemgrepRun(taskID, "semgrep"); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	run, err = d.GetSemgrepRun(taskID)
	if err != nil {
		t.Fatalf("Get after Begin: %v", err)
	}
	if run == nil {
		t.Fatal("Begin must create the row (Finish is UPDATE-only and would be lost)")
	}
	if run.Status != ScanStatusRunning {
		t.Fatalf("status = %q, want running", run.Status)
	}
	if run.StartedAt == nil || run.FinishedAt != nil {
		t.Fatalf("running row must have started_at and no finished_at, got %+v", run)
	}

	if err := d.FinishSemgrepRun(taskID, ScanStatusOK, 12, 40, 7, 1, "1.90.0", "abcdef012345", ""); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	run, err = d.GetSemgrepRun(taskID)
	if err != nil {
		t.Fatalf("Get after Finish: %v", err)
	}
	if run.Status != ScanStatusOK || run.Leads != 12 || run.Total != 40 || run.Files != 7 || run.Errors != 1 ||
		run.EngineVer != "1.90.0" || run.RulesHash != "abcdef012345" {
		t.Fatalf("Finish did not persist counters: %+v", run)
	}
	if run.FinishedAt == nil {
		t.Fatal("terminal row must carry finished_at")
	}

	// Rescan: Begin must wipe the previous verdict, otherwise the UI shows "ok 12 条"
	// while a new scan is still running. Counters keep their old values on purpose —
	// they describe the last COMPLETED scan until this one finishes.
	if err := d.BeginSemgrepRun(taskID, "semgrep"); err != nil {
		t.Fatalf("Begin #2: %v", err)
	}
	run, _ = d.GetSemgrepRun(taskID)
	if run.Status != ScanStatusRunning || run.FinishedAt != nil || run.Detail != "" {
		t.Fatalf("second Begin must reset status/finished_at/detail: %+v", run)
	}
}

// TestSemgrepRunDetailTruncatesByRune guards the failure that made scans hang on
// "running": detail is Chinese, the old code cut it at a byte offset, PostgreSQL
// rejected the invalid UTF-8 with SQLSTATE 22021, and the UPDATE never landed.
func TestSemgrepRunDetailTruncatesByRune(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	taskID, cleanup := newSemgrepTask(t, d)
	defer cleanup()

	if err := d.BeginSemgrepRun(taskID, "semgrep"); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	long := strings.Repeat("扫描规则包解压失败；", 200) // 2000 runes, 6000+ bytes
	if err := d.FinishSemgrepRun(taskID, ScanStatusFailed, 0, 0, 0, 0, "", "", long); err != nil {
		t.Fatalf("Finish with long Chinese detail must not fail: %v", err)
	}
	run, err := d.GetSemgrepRun(taskID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if run.Status != ScanStatusFailed {
		t.Fatalf("terminal state lost, status = %q (the update did not land)", run.Status)
	}
	if n := len([]rune(run.Detail)); n != 1000 {
		t.Fatalf("detail runes = %d, want 1000", n)
	}
	if !strings.HasPrefix(run.Detail, "扫描规则包解压失败") {
		t.Fatalf("detail was mangled: %q…", []rune(run.Detail)[:8])
	}
}

// TestSemgrepRunBatchAndCascade covers the task-list query (one round trip for N tasks)
// and the ON DELETE CASCADE that keeps orphan rows out of the table.
func TestSemgrepRunBatchAndCascade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	a, cleanA := newSemgrepTask(t, d)
	b, cleanB := newSemgrepTask(t, d)
	defer cleanB()

	if err := d.BeginSemgrepRun(a, "semgrep"); err != nil {
		t.Fatalf("Begin a: %v", err)
	}
	if err := d.FinishSemgrepRun(a, ScanStatusSkipped, 0, 0, 0, 0, "", "", "区间模式没有完整源码树，跳过静态扫描"); err != nil {
		t.Fatalf("Finish a: %v", err)
	}
	if err := d.BeginSemgrepRun(b, "semgrep"); err != nil {
		t.Fatalf("Begin b: %v", err)
	}

	got, err := d.SemgrepRunsFor([]int64{a, b, 999999})
	if err != nil {
		t.Fatalf("SemgrepRunsFor: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 rows, got %d (%+v)", len(got), got)
	}
	if got[a].Status != ScanStatusSkipped || got[b].Status != ScanStatusRunning {
		t.Fatalf("statuses wrong: a=%q b=%q", got[a].Status, got[b].Status)
	}

	empty, err := d.SemgrepRunsFor(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty input must return an empty map without querying: %v %v", empty, err)
	}

	cleanA()
	if r, gerr := d.GetSemgrepRun(a); gerr != nil || r != nil {
		t.Fatalf("deleting the task must cascade the run row, got %+v %v", r, gerr)
	}
}

// TestRecoverSemgrepRuns covers the restart path. A scan is a goroutine, so a killed
// process leaves the row in 'running' forever, and the UI treats that as "in flight":
// it disables 重新扫描 and polls every 3s, so the task can never recover on its own.
//
// The counters are part of the assertion: Recover must only restate the status, because
// the previous scan's leads.txt is still on disk and still on screen.
func TestRecoverSemgrepRuns(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	taskID, cleanup := newSemgrepTask(t, d)
	defer cleanup()

	if err := d.BeginSemgrepRun(taskID, "semgrep"); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := d.FinishSemgrepRun(taskID, ScanStatusOK, 3, 5, 10, 0, "1.0.0", "deadbeef", ""); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	// 模拟「第二次扫描进行中进程被 kill」：Begin 会把行改回 running。
	if err := d.BeginSemgrepRun(taskID, "semgrep"); err != nil {
		t.Fatalf("Begin #2: %v", err)
	}

	if err := d.RecoverSemgrepRuns(); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	run, err := d.GetSemgrepRun(taskID)
	if err != nil || run == nil {
		t.Fatalf("Get after Recover: %+v %v", run, err)
	}
	if run.Status != ScanStatusFailed {
		t.Fatalf("status = %q, want failed", run.Status)
	}
	if run.FinishedAt == nil {
		t.Fatal("Recover must stamp finished_at, otherwise the row still looks in flight")
	}
	if run.Leads != 3 || run.Total != 5 {
		t.Fatalf("counters must describe the leads.txt still on disk, got leads=%d total=%d", run.Leads, run.Total)
	}

	// 扫描必须还能重新开始（Recover 不能把行变成不可写）。
	if err := d.BeginSemgrepRun(taskID, "semgrep"); err != nil {
		t.Fatalf("Begin after Recover: %v", err)
	}
	if again, _ := d.GetSemgrepRun(taskID); again == nil || again.Status != ScanStatusRunning {
		t.Fatalf("rescan after Recover did not take effect: %+v", again)
	}
}
