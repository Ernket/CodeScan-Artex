package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestDreamerSchemaReplayPreservesState(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("schema replay fixture", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ctx := context.Background()
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"advice","text":"KEPT"}]}`, task.ID))
	if ok, err := d.SaveDreamerBatch(ctx, task.ID, strings.Repeat("a", 64), payload); err != nil || !ok {
		t.Fatal("save before schema replay", ok, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE task_dreamer_state SET cursor_id=17,passes_today=3,input_tokens=11,output_tokens=13 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO task_dreamer_activity(task_id,activity_id) VALUES ($1,17)`, task.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := d.ExecContext(ctx, schemaSQL); err != nil {
			t.Fatalf("replay schema #%d: %v", i+1, err)
		}
	}
	state, err := d.DreamerSettings(ctx, task.ID)
	if err != nil || !state.Enabled || state.Cursor != 17 || state.PassesToday != 3 || state.InputTokens != 11 || state.OutputTokens != 13 {
		t.Fatal("schema replay lost settings, progress or usage", state, err)
	}
	var activity int64
	if err := d.QueryRow(`SELECT activity_id FROM task_dreamer_activity WHERE task_id=$1`, task.ID).Scan(&activity); err != nil || activity != 17 {
		t.Fatal("schema replay lost processed activity", activity, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 || string(rows[0].Payload) != string(payload) {
		t.Fatal("schema replay lost the candidate", rows, err)
	}
}

func TestDreamerBatchIsolationPagingAndIdempotence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	first, err := d.CreateTask("memory fixture", "compare reports", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(first.ID) })
	second, err := d.CreateTask("other fixture", "compare records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(second.ID) })
	ctx := context.Background()
	payload := func(id int64, text string) json.RawMessage {
		if text == "" {
			return json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[]}`, id))
		}
		return json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"advice","text":%q}]}`, id, text))
	}
	save := func(id int64, hash, text string, want bool) {
		t.Helper()
		ok, err := d.SaveDreamerBatch(ctx, id, strings.Repeat(hash, 64), payload(id, text))
		if err != nil || ok != want {
			t.Fatalf("save: %v %v", ok, err)
		}
	}
	save(first.ID, "a", "ORIGINAL", true)
	save(first.ID, "a", "MUST_NOT_OVERWRITE", false)
	save(second.ID, "a", "OTHER_TASK", true)
	save(first.ID, "b", "NEWER", true)
	// An empty review stays in history but is skipped by the candidate page.
	save(first.ID, "c", "", true)
	page, more, err := d.DreamerBatches(ctx, first.ID, 0, 1)
	if err != nil || !more || len(page) != 1 || !strings.Contains(string(page[0].Payload), `"proposals":[]`) {
		t.Fatalf("first page: %+v %v %v", page, more, err)
	}
	page, more, err = d.DreamerBatches(ctx, first.ID, page[0].ID, 1)
	if err != nil || !more || len(page) != 1 || !strings.Contains(string(page[0].Payload), "NEWER") {
		t.Fatalf("second page: %+v %v %v", page, more, err)
	}
	page, more, err = d.DreamerBatches(ctx, first.ID, page[0].ID, 1)
	if err != nil || more || len(page) != 1 || !strings.Contains(string(page[0].Payload), "ORIGINAL") {
		t.Fatalf("third page: %+v %v %v", page, more, err)
	}
	if strings.Contains(string(page[0].Payload), "OTHER_TASK") || strings.Contains(string(page[0].Payload), "MUST_NOT_OVERWRITE") {
		t.Fatal("wrong task or replacement payload")
	}
	candidates, more, err := d.DreamerCandidates(ctx, first.ID, 0, 1)
	if err != nil || !more || len(candidates) != 1 || !strings.Contains(string(candidates[0].Payload), "NEWER") {
		t.Fatalf("candidate page included an empty review: %+v %v %v", candidates, more, err)
	}
	candidates, more, err = d.DreamerCandidates(ctx, first.ID, candidates[0].ID, 10)
	if err != nil || more || len(candidates) != 1 || !strings.Contains(string(candidates[0].Payload), "ORIGINAL") {
		t.Fatalf("candidate cursor did not skip the empty review: %+v %v %v", candidates, more, err)
	}
	if _, err := d.SaveDreamerBatch(ctx, first.ID, strings.Repeat("d", 64), payload(second.ID, "wrong identity")); err == nil {
		t.Fatal("cross-task envelope accepted")
	}
	if _, _, err := d.DreamerBatches(ctx, first.ID, 0, 21); err == nil {
		t.Fatal("unbounded page accepted")
	}
	if err := d.DeleteTask(first.ID); err != nil {
		t.Fatal(err)
	}
	page, _, err = d.DreamerBatches(ctx, first.ID, 0, 10)
	if err != nil || len(page) != 0 {
		t.Fatalf("delete left candidates: %+v %v", page, err)
	}
}
