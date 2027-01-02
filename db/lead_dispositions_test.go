package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestLeadDispositionStoreRoundTrip(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("lead dispositions", "ledger", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	if err := store.UpsertLeadDisposition(task.ID, LeadDisposition{
		LeadKey: "audit.java.sql-concat-taint@./src/A.java:10", Status: LeadDispositionConfirmed,
		Detail: "confirmed by source", FindingID: 42,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertLeadDisposition(task.ID, LeadDisposition{
		LeadKey: "audit.java.command-taint@src/B.java:20", Status: LeadDispositionRefuted,
		Detail: "PreparedStatement used",
	}); err != nil {
		t.Fatal(err)
	}
	// Upsert keeps finding_id when a later refuted/confirmed update omits it? It only
	// replaces status/detail and coalesces finding id.
	if err := store.UpsertLeadDisposition(task.ID, LeadDisposition{
		LeadKey: "audit.java.sql-concat-taint@src/A.java:10", Status: LeadDispositionConfirmed,
		Detail: "updated",
	}); err != nil {
		t.Fatal(err)
	}
	items, err := store.ListLeadDispositions(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("want 2 dispositions, got %d: %+v", len(items), items)
	}
	byKey := map[string]LeadDisposition{}
	for _, it := range items {
		byKey[it.LeadKey] = it
	}
	if got := byKey["audit.java.sql-concat-taint@src/A.java:10"]; got.Status != LeadDispositionConfirmed || got.Detail != "updated" || got.FindingID != 42 {
		t.Fatalf("normalized/updated disposition wrong: %+v", got)
	}
	if got := byKey["audit.java.command-taint@src/B.java:20"]; got.Status != LeadDispositionRefuted {
		t.Fatalf("refuted disposition wrong: %+v", got)
	}
	if n, err := d.CountLeadDispositions(task.ID); err != nil || n != 2 {
		t.Fatalf("count=%d err=%v", n, err)
	}
	if n, err := d.DeleteLeadDispositionsByTask(task.ID); err != nil || n != 2 {
		t.Fatalf("delete=%d err=%v", n, err)
	}
}

func TestRecordFindingDedupedBackfillsSourceFields(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("dedupe source merge", "merge", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	base := RecordFindingInput{
		TaskID: task.ID, VulnClass: "SQL注入", Severity: "high",
		Summary: "拼接 SQL", Evidence: "src/Dao.java:12", Worker: "w", DedupeKey: "same-src",
	}
	first, err := store.RecordFinding(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	withSource := base
	withSource.SourceRuleID = "audit.java.sql-concat-taint"
	withSource.SourceLead = "audit.java.sql-concat-taint@src/Dao.java:12"
	second, err := store.RecordFinding(context.Background(), withSource)
	if err != nil {
		t.Fatal(err)
	}
	if !second.Deduped || second.FindingID != first.FindingID {
		t.Fatalf("same key should dedupe: %+v", second)
	}
	f, err := d.GetFinding(first.FindingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %+v err=%v", f, err)
	}
	if f.SourceRuleID != withSource.SourceRuleID || f.SourceLead != withSource.SourceLead {
		t.Fatalf("dedupe hit did not backfill source fields: %+v", f)
	}
	var payload []byte
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, first.NodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), withSource.SourceRuleID) || !strings.Contains(string(payload), withSource.SourceLead) {
		t.Fatalf("node payload not backfilled: %s", payload)
	}
	// Existing non-empty source values must not be overwritten.
	third := base
	third.SourceRuleID = "audit.other.rule"
	third.SourceLead = "audit.other.rule@src/Dao.java:12"
	if _, err := store.RecordFinding(context.Background(), third); err != nil {
		t.Fatal(err)
	}
	f, _ = d.GetFinding(first.FindingID)
	if f.SourceRuleID != withSource.SourceRuleID || f.SourceLead != withSource.SourceLead {
		t.Fatalf("existing source fields overwritten: %+v", f)
	}
}

func TestRecordFindingRereportsAfterFalsePositive(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("rereport false positive", "rereport", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	in := RecordFindingInput{
		TaskID: task.ID, VulnClass: "越权", Severity: "high",
		Summary: "同位置重报", Evidence: "src/OrderController.java:57", Worker: "w", DedupeKey: "loc:src/OrderController.java:57:越权",
	}
	first, err := store.RecordFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(first.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	second, err := store.RecordFinding(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if second.Deduped || second.FindingID == first.FindingID {
		t.Fatalf("false_positive finding must allow re-report: first=%+v second=%+v", first, second)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("want old false_positive + new active finding, got %d rows", count)
	}
	old, _ := d.GetFinding(first.FindingID)
	if old == nil || old.Status != FindingFalsePositive {
		t.Fatalf("old finding history lost: %+v", old)
	}
}

func TestSplitLeadRefAndNormalizeLeadKey(t *testing.T) {
	// Pure parsing rules shared with agent.parseSourceLead: the first '@' is a
	// rule separator only when the prefix looks like a rule id AND the remainder
	// does not start with '@' (scoped paths such as src/@scope/a.js must stay
	// path:line references).
	splitCases := []struct {
		in      string
		rule    string
		rest    string
		hasRule bool
	}{
		{"audit.js.rule@src/@scope/a.ts:10", "audit.js.rule", "src/@scope/a.ts:10", true},
		{"rule@a.ts:10", "rule", "a.ts:10", true},
		{"src/@scope/a.js:10", "", "src/@scope/a.js:10", false},
		{"@scope/a.js:10", "", "@scope/a.js:10", false},
		{"src/a@b.ts:10", "", "src/a@b.ts:10", false},
		{"123@a.ts:10", "", "123@a.ts:10", false},
		{"audit.js.rule@./src/a.ts:10", "audit.js.rule", "./src/a.ts:10", true},
	}
	for _, c := range splitCases {
		rule, rest, ok := SplitLeadRef(c.in)
		if ok != c.hasRule || rule != c.rule || rest != c.rest {
			t.Errorf("SplitLeadRef(%q) = (%q,%q,%v), want (%q,%q,%v)", c.in, rule, rest, ok, c.rule, c.rest, c.hasRule)
		}
	}

	normCases := []struct{ in, want string }{
		{"audit.js.rule@src/@scope/a.ts:10", "audit.js.rule@src/@scope/a.ts:10"},
		{"src/@scope/a.js:10", "src/@scope/a.js:10"},
		{"rule@a.ts:10", "rule@a.ts:10"},
		{"audit.js.rule@./src/@scope/a.ts:10", "audit.js.rule@src/@scope/a.ts:10"},
		{"audit.js.rule@source/src/@scope/a.ts:10", "audit.js.rule@src/@scope/a.ts:10"},
		{"@scope/a.js:10", "@scope/a.js:10"},
		{"src/a@b.ts:10", "src/a@b.ts:10"},
		{"rule@src\\@scope\\a.ts:10", "rule@src/@scope/a.ts:10"},
		{"rule@a.ts:0", "rule@a.ts:0"},
		{"123@./a.ts:10", "123@./a.ts:10"},
	}
	for _, c := range normCases {
		if got := NormalizeLeadKey(c.in); got != c.want {
			t.Errorf("NormalizeLeadKey(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestFindingFilterQueryMatchesSourceFields(t *testing.T) {
	where, args := FindingFilter{Scope: FindingScope{All: true}, Query: "needle"}.where()
	if !strings.Contains(where, "f.source_lead") || !strings.Contains(where, "f.source_rule_id") {
		t.Fatalf("Query filter must search source_lead/source_rule_id, got: %s", where)
	}
	if len(args) != 1 || args[0] != "%needle%" {
		t.Fatalf("Query args wrong: %#v", args)
	}
	if got := strings.Count(where, "$1"); got != 7 {
		t.Fatalf("Query should reuse $1 across 7 ILIKE fields, got %d occurrences: %s", got, where)
	}
	// Existing wildcard escaping must still apply to the new fields too.
	where, args = FindingFilter{Scope: FindingScope{All: true}, Query: "50%_x"}.where()
	if len(args) != 1 || args[0] != `%50\%\_x%` {
		t.Fatalf("Query escaping changed: %#v", args)
	}
	if strings.Count(where, "$1") != 7 {
		t.Fatalf("escaped Query placeholders wrong: %s", where)
	}
}

func seedLeadDispositionFinding(t *testing.T, d *DB, task *Task, lead, dedupe string) (*RecordedFinding, *ExplorationStore) {
	t.Helper()
	store := d.Exploration(task.ExplorationID)
	rec, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "SQL注入", Severity: "high",
		Summary: "拼接 SQL", Evidence: "src/A.java:10", Worker: "w",
		SourceRuleID: "audit.java.sql-concat-taint", SourceLead: lead, DedupeKey: dedupe,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertLeadDisposition(task.ID, LeadDisposition{
		LeadKey: lead, Status: LeadDispositionConfirmed, Detail: "confirmed by source", FindingID: rec.FindingID,
	}); err != nil {
		t.Fatal(err)
	}
	return rec, store
}

func findLeadDisposition(t *testing.T, store *ExplorationStore, taskID int64, key string) LeadDisposition {
	t.Helper()
	items, err := store.ListLeadDispositions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.LeadKey == key {
			return it
		}
	}
	t.Fatalf("disposition %q not found in %+v", key, items)
	return LeadDisposition{}
}

func TestFindingInactiveStatusRefutesLeadDisposition(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("lead status sync", "sync", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	for i, status := range []string{FindingFalsePositive, FindingIgnored, FindingDuplicate} {
		lead := fmt.Sprintf("audit.java.sql-concat-taint@src/Status%d.java:10", i)
		rec, store := seedLeadDispositionFinding(t, d, task, lead, fmt.Sprintf("status-sync-%d", i))
		if i == 0 {
			// Production manual path (SetFindingStatusTx + notification).
			if _, found, _, err := d.SetFindingStatusWithNotify(context.Background(), rec.FindingID, status); err != nil || !found {
				t.Fatalf("SetFindingStatusWithNotify(%s): found=%v err=%v", status, found, err)
			}
		} else {
			// Raw setter path must be covered by the same trigger.
			if n, err := d.SetFindingStatus(rec.FindingID, status); err != nil || n != 1 {
				t.Fatalf("SetFindingStatus(%s): n=%d err=%v", status, n, err)
			}
		}
		got := findLeadDisposition(t, store, task.ID, lead)
		if got.Status != LeadDispositionRefuted || got.FindingID != rec.FindingID {
			t.Fatalf("status=%s: disposition not synced to refuted: %+v", status, got)
		}
		if !strings.Contains(got.Detail, status) || !strings.Contains(got.Detail, "refuted") {
			t.Fatalf("status=%s: detail should record reason: %q", status, got.Detail)
		}
	}
}

func TestAutomaticReviewRefutedRefutesLeadDisposition(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("auto review lead sync", "sync", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	lead := "audit.java.sql-concat-taint@src/Auto.java:10"
	rec, store := seedLeadDispositionFinding(t, d, task, lead, "auto-review-refuted")
	ctx := context.Background()
	r, c, created, err := d.CreateFindingReview(ctx, rec.FindingID, nil)
	if err != nil || !created || c == nil {
		t.Fatalf("CreateFindingReview: created=%v c=%v err=%v", created, c, err)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
	if ok, err := d.StartFindingRetest(ctx, r.ID); err != nil || !ok {
		t.Fatalf("StartFindingRetest: ok=%v err=%v", ok, err)
	}
	if err := d.RecordFindingReviewResult(ctx, c.ID, VerdictRefuted, "源码证伪", "回到源码核对调用链不可达", ""); err != nil {
		t.Fatalf("RecordFindingReviewResult: %v", err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatalf("FinishFindingRetest: %v", err)
	}
	f, err := d.GetFinding(rec.FindingID)
	if err != nil || f == nil || f.Status != FindingFalsePositive {
		t.Fatalf("auto review refuted should set false_positive: finding=%+v err=%v", f, err)
	}
	got := findLeadDisposition(t, store, task.ID, lead)
	if got.Status != LeadDispositionRefuted || !strings.Contains(got.Detail, "refuted") {
		t.Fatalf("auto review refuted did not sync disposition: %+v", got)
	}
}

func TestDeleteFindingDetachesLeadDisposition(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("delete finding lead sync", "sync", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	leadConfirmed := "audit.java.sql-concat-taint@src/DelA.java:10"
	rec, store := seedLeadDispositionFinding(t, d, task, leadConfirmed, "delete-detach-a")
	leadRefuted := "audit.java.command-taint@src/DelB.java:20"
	if err := store.UpsertLeadDisposition(task.ID, LeadDisposition{
		LeadKey: leadRefuted, Status: LeadDispositionRefuted, Detail: "not reachable", FindingID: rec.FindingID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFinding(rec.FindingID); err != nil {
		t.Fatal(err)
	}
	gotConfirmed := findLeadDisposition(t, store, task.ID, leadConfirmed)
	if gotConfirmed.FindingID != 0 || gotConfirmed.Status != LeadDispositionRefuted {
		t.Fatalf("deleted finding must detach and downgrade confirmed disposition: %+v", gotConfirmed)
	}
	if !strings.Contains(gotConfirmed.Detail, "已删除") || !strings.Contains(gotConfirmed.Detail, "refuted") {
		t.Fatalf("deleted finding detail should record reason: %q", gotConfirmed.Detail)
	}
	gotRefuted := findLeadDisposition(t, store, task.ID, leadRefuted)
	if gotRefuted.FindingID != 0 || gotRefuted.Status != LeadDispositionRefuted || gotRefuted.Detail != "not reachable" {
		t.Fatalf("refuted disposition should only be detached: %+v", gotRefuted)
	}
}

func TestClearLeadDispositionFinding(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("clear finding link", "sync", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	lead := "audit.java.sql-concat-taint@src/Clear.java:10"
	rec, store := seedLeadDispositionFinding(t, d, task, lead, "clear-finding-link")
	n, err := store.ClearLeadDispositionFinding(task.ID, lead)
	if err != nil || n != 1 {
		t.Fatalf("ClearLeadDispositionFinding: n=%d err=%v", n, err)
	}
	got := findLeadDisposition(t, store, task.ID, lead)
	if got.FindingID != 0 || got.Status != LeadDispositionConfirmed || got.Detail != "confirmed by source" {
		t.Fatalf("clear must only null finding_id (unlike upsert COALESCE): %+v (finding %d)", got, rec.FindingID)
	}
}

func TestListFactsQMatchesDetailAndEvidence(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("fact q filter", "q", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	if _, err := store.AddNode(KindFact, map[string]any{
		"summary": "普通摘要", "detail": "detail-needle-xyz", "evidence": "evidence-needle-abc",
	}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"detail-needle", "evidence-needle"} {
		nodes, _, total, err := store.ListByKindPageWithSources(KindFact, 0, 10, q)
		if err != nil {
			t.Fatal(err)
		}
		if total != 1 || len(nodes) != 1 {
			t.Fatalf("q=%q: want 1 fact, got total=%d nodes=%d", q, total, len(nodes))
		}
	}
	// Findings can be filtered by source_lead/source_rule_id and q across fields.
	fstore := d.Exploration(task.ExplorationID)
	rec, err := fstore.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "SQL注入", Name: "拼接 SQL", Severity: "high",
		Summary: "summary-only", Evidence: "src/Q.java:5", Worker: "w",
		SourceRuleID: "audit.java.sql-concat-taint", SourceLead: "audit.java.sql-concat-taint@src/Q.java:5",
		DedupeKey: "q-filter-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rec
	nodes, _, total, err := fstore.ListByKindPageWithSourcesFiltered(KindFinding, 0, 10, NodeQueryFilter{
		Exact: map[string]string{"source_lead": "audit.java.sql-concat-taint@src/Q.java:5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(nodes) != 1 {
		t.Fatalf("source_lead exact filter: total=%d nodes=%d", total, len(nodes))
	}
	nodes, _, total, err = fstore.ListByKindPageWithSourcesFiltered(KindFinding, 0, 10, NodeQueryFilter{
		Q: "sql-concat", QFields: []string{"source_rule_id"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(nodes) != 1 {
		t.Fatalf("q source_rule_id filter: total=%d nodes=%d", total, len(nodes))
	}
}

func TestSetFindingStatusSyncsNodePayloadAndState(t *testing.T) {
	d := openUsageDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("status sync", "sync", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	rec, err := store.RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, VulnClass: "XSS", Severity: "medium", Summary: "s", Evidence: "src/A.java:1", Worker: "w", DedupeKey: "sync-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	readNode := func() (string, map[string]any) {
		t.Helper()
		var state string
		var payload []byte
		if err := d.QueryRow(`SELECT state, payload FROM exploration_nodes WHERE id=$1`, rec.NodeID).Scan(&state, &payload); err != nil {
			t.Fatal(err)
		}
		var p map[string]any
		_ = json.Unmarshal(payload, &p)
		return state, p
	}
	if _, err := d.SetFindingStatus(rec.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	state, p := readNode()
	if state != "dismissed" || p["status"] != FindingFalsePositive {
		t.Fatalf("false_positive did not sync node: state=%q payload=%v", state, p)
	}
	if _, err := d.SetFindingStatus(rec.FindingID, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	state, p = readNode()
	if state != "confirmed" || p["status"] != FindingConfirmed {
		t.Fatalf("confirmed did not sync node: state=%q payload=%v", state, p)
	}
	// SetFindingStatusTx (notification path) must sync too.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, rec.FindingID, FindingIgnored); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	state, p = readNode()
	if state != "dismissed" || p["status"] != FindingIgnored {
		t.Fatalf("SetFindingStatusTx did not sync node: state=%q payload=%v", state, p)
	}
}
