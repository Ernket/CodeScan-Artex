package db

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

func TestFindingHistoryRoundTrip(t *testing.T) {
	db := openUsageDB(t)
	defer db.Close()
	task, err := db.CreateTask("history audit", "review commits", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer db.DeleteTask(task.ID)
	sha := strings.Repeat("a", 40)
	point := sourcehistory.Location{SHA: sha, Path: "main.go", Line: 3}
	result, err := db.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "review", Summary: "missing policy check", Evidence: "main.go:3", Severity: "medium",
		HistoryImpact: &sourcehistory.Impact{RepoURL: "https://github.com/o/r", Observed: point, Versions: []sourcehistory.Version{{Tag: "v1", SHA: sha, Status: "affected", Evidence: &point}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.DeleteFinding(result.FindingID)
	got, err := db.GetFinding(result.FindingID)
	if err != nil || got == nil || got.HistoryImpact == nil || got.HistoryImpact.Observed != point {
		t.Fatalf("detail: %+v err=%v", got, err)
	}
	rows, err := db.ListFindingsForExport(FindingFilter{Scope: FindingScope{All: true}}, []int64{result.FindingID}, false)
	if err != nil || len(rows) != 1 || rows[0].HistoryImpact == nil || len(rows[0].HistoryImpact.Versions) != 1 || rows[0].HistoryImpact.Versions[0].Status != "affected" {
		t.Fatalf("export: %+v err=%v", rows, err)
	}
}
