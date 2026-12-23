package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestSanitizeUploadFilenameTruncatesOnRuneBoundary(t *testing.T) {
	raw := strings.Repeat("源", 50) + ".zip"
	got := sanitizeUploadFilename(raw)
	if len(got) > 120 || !utf8.ValidString(got) || !strings.HasSuffix(strings.ToLower(got), ".zip") {
		t.Fatalf("multibyte filename truncated unsafely: len=%d valid=%v value=%q", len(got), utf8.ValidString(got), got)
	}
	ascii := sanitizeUploadFilename(strings.Repeat("a", 150) + ".zip")
	if len(ascii) > 120 || len(ascii) == 0 || !strings.HasSuffix(ascii, ".zip") {
		t.Fatalf("ascii filename truncation regressed: len=%d value=%q", len(ascii), ascii)
	}
}

func TestDiffSourceTreesPaginatesAllChangedFiles(t *testing.T) {
	base := t.TempDir()
	target := t.TempDir()
	writeVersionFiles(t, base, map[string]string{"same.txt": "unchanged"})
	targetFiles := map[string]string{"same.txt": "unchanged"}
	for i := 0; i < 205; i++ {
		targetFiles[fmt.Sprintf("changed/file-%03d.txt", i)] = fmt.Sprintf("target-%d", i)
	}
	writeVersionFiles(t, target, targetFiles)

	first, err := diffSourceTrees(base, target, 0, versionDiffPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	s1 := first["summary"].(map[string]any)
	if s1["changed_total"] != 205 || s1["returned"] != 200 || s1["offset"] != 0 || s1["has_more"] != true || s1["truncated"] != true || s1["next_offset"] != 200 {
		t.Fatalf("first page summary wrong: %#v", s1)
	}
	if hint, _ := first["hint"].(string); !strings.Contains(hint, "offset=200") || !strings.Contains(hint, "绝不能") {
		t.Fatalf("first page hint does not teach continuation: %q", hint)
	}
	firstFiles := first["files"].([]versionChangeFile)
	if len(firstFiles) != 200 {
		t.Fatalf("first page returned %d files", len(firstFiles))
	}

	second, err := diffSourceTrees(base, target, 200, versionDiffPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	s2 := second["summary"].(map[string]any)
	if s2["changed_total"] != 205 || s2["returned"] != 5 || s2["offset"] != 200 || s2["has_more"] != false || s2["truncated"] != false || s2["next_offset"] != 0 {
		t.Fatalf("second page summary wrong: %#v", s2)
	}
	secondFiles := second["files"].([]versionChangeFile)
	if len(secondFiles) != 5 {
		t.Fatalf("second page returned %d files", len(secondFiles))
	}
	seen := map[string]bool{}
	for _, f := range append(firstFiles, secondFiles...) {
		if seen[f.Path] {
			t.Fatalf("duplicate path across pages: %s", f.Path)
		}
		seen[f.Path] = true
	}
	if len(seen) != 205 {
		t.Fatalf("pagination lost files: got %d want 205", len(seen))
	}

	same, err := diffSourceTrees(base, base, 0, versionDiffPageLimit)
	if err != nil {
		t.Fatal(err)
	}
	ss := same["summary"].(map[string]any)
	if ss["changed_total"] != 0 || ss["has_more"] != false || len(same["files"].([]versionChangeFile)) != 0 {
		t.Fatalf("identical tree diff wrong: %#v", ss)
	}
}

func TestVersionRetestFinishUsesCurrentTriageState(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{"src/app.go": "package app\n\nfunc Login() {}\n"})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	ctx := context.Background()

	// Human marks the finding ignored while the review is running: the late fixed
	// conclusion must be retained for history but must not overwrite the decision.
	fidIgnored := env.addFinding(t, db.FindingConfirmed)
	r1, conv1 := env.startVersionReview(fidIgnored, v1.ID)
	if res := env.recordVersionVerdict(conv1.ID, db.VerdictFixed); res.IsError {
		t.Fatalf("record fixed: %s", toolResultText(res))
	}
	if _, _, _, err := env.pg.SetFindingStatusWithNotify(ctx, fidIgnored, db.FindingIgnored); err != nil {
		t.Fatal(err)
	}
	if err := env.pg.FinishFindingRetest(r1.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f1, _ := env.pg.GetFinding(fidIgnored)
	if f1.Status != db.FindingIgnored || f1.FixedVersionID != "" || f1.FixedVersionLabel != "" {
		t.Fatalf("late fixed verdict overwrote ignored triage: %+v", f1)
	}
	row1, _ := env.pg.FindingRetestForConversation(ctx, conv1.ID)
	if row1 == nil || row1.Verdict != db.VerdictFixed || !strings.Contains(row1.Error, "仅留存") || !strings.Contains(row1.Error, db.FindingIgnored) {
		t.Fatalf("unapplied fixed verdict was not retained with reason: %+v", row1)
	}

	// Human confirms an ignored finding while the review is running: that newer
	// decision must allow the verified fixed annotation to be applied.
	fidConfirmed := env.addFinding(t, db.FindingIgnored)
	r2, conv2 := env.startVersionReview(fidConfirmed, v1.ID)
	if res := env.recordVersionVerdict(conv2.ID, db.VerdictFixed); res.IsError {
		t.Fatalf("record fixed: %s", toolResultText(res))
	}
	if _, _, _, err := env.pg.SetFindingStatusWithNotify(ctx, fidConfirmed, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if err := env.pg.FinishFindingRetest(r2.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f2, _ := env.pg.GetFinding(fidConfirmed)
	if f2.Status != db.FindingFixed || f2.FixedVersionID != v1.ID || f2.FixedVersionLabel != v1.Label || f2.FixedVersionDigest != v1.Digest {
		t.Fatalf("current confirmed state was blocked by stale ignored snapshot: %+v", f2)
	}
	row2, _ := env.pg.FindingRetestForConversation(ctx, conv2.ID)
	if row2 == nil || row2.Error != "" {
		t.Fatalf("applied fixed verdict kept stale error: %+v", row2)
	}
}

func TestPurgeTaskVersionWaitsForConcurrentReviewCreation(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{"src/app.go": "package app\n\nfunc Login() {}\n"})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	fid := env.addFinding(t, db.FindingConfirmed)

	// Test-only delay inside the review-creation transaction after it has taken
	// FOR SHARE on the version row. This widens the otherwise tiny natural race
	// so the delete request deterministically overlaps the uncommitted insert.
	if _, err := env.pg.Exec(`CREATE OR REPLACE FUNCTION test_version_review_delay() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.8); RETURN NEW; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`CREATE TRIGGER test_version_review_delay_trg BEFORE INSERT ON finding_retests FOR EACH ROW EXECUTE FUNCTION test_version_review_delay()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = env.pg.Exec(`DROP TRIGGER IF EXISTS test_version_review_delay_trg ON finding_retests`)
		_, _ = env.pg.Exec(`DROP FUNCTION IF EXISTS test_version_review_delay()`)
	})

	type createOutcome struct {
		created bool
		err     error
	}
	createdCh := make(chan createOutcome, 1)
	go func() {
		_, _, created, err := env.pg.CreateFindingRetestForVersion(context.Background(), fid, "", v1.ID)
		createdCh <- createOutcome{created: created, err: err}
	}()
	sawSleep := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var sleeping int
		err := env.pg.QueryRow(`SELECT count(*) FROM pg_stat_activity
			WHERE datname=current_database() AND wait_event='PgSleep' AND query LIKE '%finding_retests%'`).Scan(&sleeping)
		if err == nil && sleeping > 0 {
			sawSleep = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sawSleep {
		t.Fatal("review creator never reached the delayed insert")
	}
	resp := env.deleteVersion(v1.ID, versionAdmin)
	var outcome createOutcome
	select {
	case outcome = <-createdCh:
	case <-time.After(5 * time.Second):
		t.Fatal("review creator did not finish")
	}
	if outcome.err != nil || !outcome.created {
		t.Fatalf("review creation failed: created=%v err=%v", outcome.created, outcome.err)
	}
	if resp.Code != http.StatusConflict || !strings.Contains(resp.Body.String(), "正在复核") {
		t.Fatalf("delete slipped past concurrent review creation: code=%d body=%s", resp.Code, resp.Body.String())
	}
	row, err := env.pg.GetTaskVersion(context.Background(), env.taskRow.ID, v1.ID)
	if err != nil || row == nil || row.SourcePurged {
		t.Fatalf("version was purged despite active review: row=%+v err=%v", row, err)
	}
	if _, err := os.Stat(env.versionSourcePath(v1.ID)); err != nil {
		t.Fatalf("source directory disappeared under active review: %v", err)
	}
	reviews, err := env.pg.ListFindingRetests(fid)
	if err != nil || len(reviews) != 1 || reviews[0].Status != "pending" || reviews[0].TargetVersionPurged {
		t.Fatalf("concurrent review row wrong: %+v err=%v", reviews, err)
	}
}

func TestVersionRetestRejectsChangedTargetBeforeApplyingVerdict(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"src/app.go": "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name = ?\", name) }\n",
	})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	fid := env.addFinding(t, db.FindingConfirmed)
	r, conv := env.startVersionReview(fid, v1.ID)
	if res := env.recordVersionVerdict(conv.ID, db.VerdictFixed); res.IsError {
		t.Fatalf("record fixed: %s", toolResultText(res))
	}

	// Simulate a changed snapshot after registration. The digest recorded at
	// upload time must prevent the changed tree from being used as fixed evidence.
	target := filepath.Join(env.versionSourcePath(v1.ID), "src", "app.go")
	if err := os.WriteFile(target, []byte("package app\n\nfunc Login() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"version_id":%q}`, v1.ID)
	if w := retestRequest(env.s.startFindingRetest, http.MethodPost, fid, body); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "完整性校验失败") {
		t.Fatalf("start on changed version code=%d body=%s", w.Code, w.Body.String())
	}
	if res := callRetestCoreTool(t, env.s, "get_finding_version_changes", conv.ID, `{}`); !res.IsError || !strings.Contains(toolResultText(res), "完整性校验失败") {
		t.Fatalf("diff tool accepted changed target: %+v", res.Content)
	}
	ctxOut := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_retest_context", conv.ID, `{}`))
	if _, exists := ctxOut["source_root"]; exists {
		t.Fatalf("context exposed changed target as readable: %#v", ctxOut)
	}
	targetInfo, _ := ctxOut["target_version"].(map[string]any)
	if targetInfo["source_available"] != false || !strings.Contains(fmt.Sprint(targetInfo["integrity_error"]), "不一致") {
		t.Fatalf("changed target flags wrong: %#v", targetInfo)
	}

	env.s.finishRetest(r.ID, "completed", "")
	row, err := env.pg.FindingRetestForConversation(context.Background(), conv.ID)
	if err != nil || row == nil || row.Status != "completed" || row.Verdict != db.VerdictFixed ||
		!strings.Contains(row.Error, "完整性校验失败") || !strings.Contains(row.Error, "未更新漏洞") {
		t.Fatalf("changed target verdict was not retained as unapplied: %+v err=%v", row, err)
	}
	f, err := env.pg.GetFinding(fid)
	if err != nil || f == nil || f.Status != db.FindingConfirmed || f.FixedVersionID != "" || f.FixedVersionLabel != "" || f.FixedVersionDigest != "" {
		t.Fatalf("changed target still updated triage: %+v err=%v", f, err)
	}
}

func TestTaskVersionMutationsRespectArchiveBarrier(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{"src/app.go": "package app\n"})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	release, admitted := env.s.beginTaskVersionMutation(env.task.ID)
	if !admitted {
		t.Fatal("version mutation was not admitted before archive")
	}
	if !env.s.beginTaskDelete(env.task.ID) {
		release()
		t.Fatal("could not install archive barrier")
	}
	defer env.s.abortTaskDelete(env.task.ID)

	if _, w := env.uploadVersion("while-archiving", map[string]string{"src/app.go": "package app\n"}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "归档或删除") {
		t.Fatalf("upload during archive code=%d body=%s", w.Code, w.Body.String())
	}
	if w := env.deleteVersion(v1.ID, versionAdmin); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "归档或删除") {
		t.Fatalf("delete during archive code=%d body=%s", w.Code, w.Body.String())
	}
	waitCtx, cancelWait := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancelWait()
	if err := env.s.waitTaskQuiescent(waitCtx, env.task.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("archive did not wait for admitted version mutation: %v", err)
	}
	release()
	doneCtx, cancelDone := context.WithTimeout(context.Background(), time.Second)
	defer cancelDone()
	if err := env.s.waitTaskQuiescent(doneCtx, env.task.ID); err != nil {
		t.Fatalf("archive did not resume after version mutation released: %v", err)
	}
}

func TestArchivedRunningVersionRetestRestoresStopped(t *testing.T) {
	env := newVersionTestEnv(t)
	if err := env.pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := env.pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"src/app.go": "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name = ?\", name) }\n",
	})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	fid := env.addFinding(t, db.FindingConfirmed)
	_, conv := env.startVersionReview(fid, v1.ID)
	if res := env.recordVersionVerdict(conv.ID, db.VerdictFixed); res.IsError {
		t.Fatalf("record fixed: %s", toolResultText(res))
	}
	tid := env.taskRow.ID
	if _, err := env.pg.Exec(`UPDATE tasks SET paused=true, status='paused' WHERE id=$1`, tid); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	queued, err := env.pg.QueueTaskArchive(tid)
	if err != nil {
		t.Fatalf("queue archive: %v", err)
	}
	job, err := env.pg.ClaimTaskArchiveJob(ctx)
	if err != nil || job == nil || job.ID != queued.ID {
		t.Fatalf("claim archive: job=%+v err=%v", job, err)
	}
	snapshot, err := env.pg.SnapshotTaskArchive(tid)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if err := env.pg.CompleteTaskArchive(job.ID, snapshot, "test-archive", strings.Repeat("0", 64), 1, 1); err != nil {
		t.Fatalf("complete archive: %v", err)
	}
	if _, err := env.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatalf("queue restore: %v", err)
	}
	if restoring, err := env.pg.ClaimTaskArchiveJob(ctx); err != nil || restoring == nil || restoring.ID != job.ID {
		t.Fatalf("claim restore: job=%+v err=%v", restoring, err)
	}
	if _, err := env.pg.RestoreTaskArchive(job.ID, snapshot, 0); err != nil {
		t.Fatalf("restore archive: %v", err)
	}

	rows, err := env.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "stopped" || rows[0].Verdict != db.VerdictFixed ||
		rows[0].FinishedAt == nil || !strings.Contains(rows[0].Error, "任务归档时复核尚未完成") {
		t.Fatalf("restored in-flight retest was not sealed as stopped: %+v err=%v", rows, err)
	}
	f, err := env.pg.GetFinding(fid)
	if err != nil || f == nil || f.Status != db.FindingConfirmed || f.FixedVersionLabel != "" {
		t.Fatalf("restored stopped retest changed triage: %+v err=%v", f, err)
	}
	v, err := env.pg.GetTaskVersion(ctx, tid, v1.ID)
	if err != nil || v == nil || v.InUse {
		t.Fatalf("restored version stayed in use: %+v err=%v", v, err)
	}
	next, nextConv, created, err := env.pg.CreateFindingRetestForVersion(ctx, fid, "", v1.ID)
	if err != nil || !created || next == nil || nextConv == nil {
		t.Fatalf("stopped restored retest still blocked a new review: created=%v next=%+v err=%v", created, next, err)
	}
	if err := env.pg.FinishFindingRetest(next.ID, "stopped", "test cleanup"); err != nil {
		t.Fatal(err)
	}
}
