package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Candidate batches are display artifacts until the background worker
// publishes and writes back ordinary graph nodes. Saving a batch directly must
// never change the graph or leak into the task tools' input.
func TestDreamerCandidatesDoNotEnterTaskInputs(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("memory display fixture", "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteTask(task.ID) }()
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)
	before, err := store.Nodes(100)
	if err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"candidate_fact","text":"DISPLAY_ONLY_MARKER"}]}`, task.ID))
	if ok, err := d.SaveDreamerBatch(context.Background(), task.ID, strings.Repeat("d", 64), payload); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if rows, _, err := d.DreamerBatches(context.Background(), task.ID, 0, 10); err != nil || len(rows) != 1 {
		t.Fatal("display artifact missing", err)
	}
	after, err := store.Nodes(100)
	if err != nil || len(before) != len(after) {
		t.Fatal("candidate changed the task graph", err)
	}
	for _, tc := range []struct {
		name string
		call actool.CoreTool
	}{
		{"list_facts", tools.listFacts()},
		{"graph_overview", tools.graphOverview()},
	} {
		result, err := tc.call.Call(context.Background(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatalf("%s call: %v", tc.name, err)
		}
		if result.IsError || strings.Contains(result.Flatten(), "DISPLAY_ONLY_MARKER") {
			t.Fatalf("%s contains display artifact or failed: %s", tc.name, result.Flatten())
		}
	}
}
