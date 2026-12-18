package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func cloneDreamerArchiveSnapshot(snapshot *TaskArchiveSnapshot) *TaskArchiveSnapshot {
	clone := *snapshot
	clone.Tables = make(map[string]json.RawMessage, len(snapshot.Tables))
	for name, raw := range snapshot.Tables {
		clone.Tables[name] = append(json.RawMessage(nil), raw...)
	}
	clone.DataCounts = make(map[string]int64, len(snapshot.DataCounts))
	for name, count := range snapshot.DataCounts {
		clone.DataCounts[name] = count
	}
	return &clone
}

func TestDreamerArchiveRoundTripAndLateUsage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("dreamer archive fixture", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ctx := context.Background()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET passes_today=3,input_tokens=17,output_tokens=23,
cursor_id=9007199254740993,lease_token='expired-fixture',lease_until=now()-interval '1 hour' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_dreamer_activity(task_id,activity_id) VALUES ($1,9007199254740993)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_dreamer_batches(task_id,input_hash,payload,record_ids)
VALUES ($1,repeat('a',64),'{"proposals":[{"text":"preserved note"}]}',ARRAY[9007199254740995])`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v, %v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	dreamerTables := []string{"task_dreamer_state", "task_dreamer_activity", "task_dreamer_batches"}
	for _, table := range dreamerTables {
		if snapshot.DataCounts[table] != 1 || rawRowCount(snapshot.Tables[table]) != 1 {
			t.Fatalf("missing archive data for %s: count=%d raw=%s", table, snapshot.DataCounts[table], snapshot.Tables[table])
		}
	}
	if bytes.Contains(snapshot.Tables["task_dreamer_state"], []byte("expired-fixture")) {
		t.Fatal("archive retained a lease token")
	}
	// A usage/settings commit after the snapshot must reject compaction instead
	// of losing that newer value when the task row is overwritten with a stub.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET input_tokens=18 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/dreamer-stale.tar.zst", "abc", 100, 50); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("compacted a stale archive: %v", err)
	}
	snapshot, err = d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/dreamer-test.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if live, err := d.GetTask(task.ID); err != nil || live != nil {
		t.Fatalf("archived task must be hidden, got %+v, %v", live, err)
	}
	for _, table := range dreamerTables {
		var n int
		if err := d.QueryRow("SELECT count(*) FROM "+table+" WHERE task_id=$1", task.ID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s retained %d rows after compaction: %v", table, n, err)
		}
	}
	late := DreamerClaim{TaskID: task.ID, Token: "expired-fixture", InputTokens: 7, OutputTokens: 9}
	if err := d.FinishDreamerAttempt(ctx, late, "canceled"); err != nil {
		t.Fatalf("late usage after archive: %v", err)
	}
	if err := d.FinishDreamerAttempt(ctx, late, "commit_unknown"); err == nil {
		t.Fatal("an ambiguous commit charged usage a second time")
	}
	ready, err := d.GetTaskArchive(archive.ID)
	if err != nil || ready == nil || ready.State != ArchiveReady {
		t.Fatalf("ready archive = %+v, %v", ready, err)
	}
	if !bytes.Contains(ready.AggregateStats, []byte(`"dreamer_late_input": 7`)) ||
		!bytes.Contains(ready.AggregateStats, []byte(`"dreamer_late_output": 9`)) {
		t.Fatalf("late Dreamer usage missing from archive metadata: %s", ready.AggregateStats)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v, %v", claimed, err)
	}
	// Missing tables or counts inside the Dreamer group are corruption, not a
	// legacy archive; neither attempt may partially restore rows.
	for _, tc := range []struct {
		name      string
		dropTable bool
	}{
		{"missing activity table", true},
		{"missing activity count", false},
	} {
		bad := cloneDreamerArchiveSnapshot(snapshot)
		delete(bad.Tables, "task_dreamer_activity")
		if !tc.dropTable {
			bad.Tables["task_dreamer_activity"] = snapshot.Tables["task_dreamer_activity"]
			delete(bad.DataCounts, "task_dreamer_activity")
		}
		if _, err := d.RestoreTaskArchive(archive.ID, bad, 0); !errors.Is(err, ErrTaskArchiveFormatMismatch) {
			t.Fatalf("%s: got %v, want format mismatch", tc.name, err)
		}
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("restore Dreamer archive: %v", err)
	}
	live, err := d.GetTask(task.ID)
	if err != nil || live == nil {
		t.Fatalf("restored task = %+v, %v", live, err)
	}
	var restored int
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_state s
JOIN task_dreamer_activity a USING(task_id) JOIN task_dreamer_batches b USING(task_id)
WHERE s.task_id=$1 AND s.enabled AND s.passes_today=3 AND s.input_tokens=25 AND s.output_tokens=32
AND s.cursor_id=9007199254740993 AND a.activity_id=9007199254740993 AND s.lease_token='' AND s.lease_until IS NULL
AND b.payload->'proposals'->0->>'text'='preserved note' AND b.record_ids[1]=9007199254740995`, task.ID).Scan(&restored); err != nil || restored != 1 {
		var enabled bool
		var passes int
		var input, output, cursor int64
		var lease string
		var leaseLive bool
		var activities, batches int
		var payload string
		var recordIDs string
		_ = d.QueryRow(`SELECT enabled,passes_today,input_tokens,output_tokens,cursor_id,lease_token,lease_until IS NOT NULL FROM task_dreamer_state WHERE task_id=$1`, task.ID).
			Scan(&enabled, &passes, &input, &output, &cursor, &lease, &leaseLive)
		_ = d.QueryRow(`SELECT count(*) FROM task_dreamer_activity WHERE task_id=$1`, task.ID).Scan(&activities)
		_ = d.QueryRow(`SELECT count(*) FROM task_dreamer_batches WHERE task_id=$1`, task.ID).Scan(&batches)
		_ = d.QueryRow(`SELECT payload::text,record_ids::text FROM task_dreamer_batches WHERE task_id=$1 LIMIT 1`, task.ID).Scan(&payload, &recordIDs)
		t.Fatalf("restored Dreamer data mismatch: match=%d err=%v state={enabled=%v passes=%d input=%d output=%d cursor=%d lease=%q live=%v} activity=%d batches=%d payload=%s record_ids=%v",
			restored, err, enabled, passes, input, output, cursor, lease, leaseLive, activities, batches, payload, recordIDs)
	}
	state, err := d.DreamerSettings(ctx, task.ID)
	if err != nil || !state.Enabled || state.InputTokens != 25 || state.OutputTokens != 32 {
		t.Fatalf("restored settings/usage = %+v, %v", state, err)
	}
	rows, _, err := d.DreamerCandidates(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 || len(rows[0].RecordIDs) != 1 || rows[0].RecordIDs[0] != 9007199254740995 {
		t.Fatalf("restored candidate audit trail = %+v, %v", rows, err)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if item, err := d.GetTaskArchive(archive.ID); err != nil || item != nil {
		t.Fatalf("archive metadata must be consumed: %+v, %v", item, err)
	}
}
