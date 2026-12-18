package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func stopDreamerTestServer(t *testing.T, s *Server, cancel context.CancelFunc) {
	t.Helper()
	cancel()
	if s == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		if s.dreamer != nil {
			s.dreamer.wg.Wait()
		}
		s.archiveWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("Dreamer/archive workers did not stop after context cancellation")
	}
}

type dreamerFixtureProvider struct {
	llm.Provider
	complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (p dreamerFixtureProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.complete(ctx, req)
}

func dreamerFixture(t *testing.T) (*Server, *Task, *db.LLMProfile) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	t.Cleanup(func() {
		stopDreamerTestServer(t, s, cancel)
		_ = m.Close()
	})
	p := &db.LLMProfile{Name: "Dreamer fixture", Format: "openai", BaseURL: "https://models.example/v1", Model: "fixture-model", APIKey: "fixture-key"}
	p.ID, err = m.pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteProfile(p.ID) })
	task, err := m.CreateTask("memory fixture", "review records", &p.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	return s, task, p
}

func TestDreamerWorkerStartupContext(t *testing.T) {
	for _, canceledAtStart := range []bool{true, false} {
		t.Run(fmt.Sprintf("canceled_at_start=%t", canceledAtStart), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if canceledAtStart {
				cancel()
			}
			replacement, stopReplacement := context.WithCancel(context.Background())
			defer stopReplacement()
			s := &Server{ctx: ctx}
			s.startDreamer()
			// Other fixtures may replace their service context. The worker must
			// still be tied to the context captured when it was started.
			s.ctx = replacement
			cancel()
			done := make(chan struct{})
			go func() {
				s.dreamer.wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("Dreamer did not stop with its startup context")
			}
		})
	}
}

// The real target provider path is exercised against a loopback HTTP fixture.
// No external model, target or credential is involved.
func TestDreamerProviderRequestAndPublication(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["max_tokens"] != float64(4096) || body["stream"] == true || body["tools"] != nil {
			t.Errorf("unexpected request limits: %v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"fixture","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"{\"proposals\":[]}"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":13}}`)
	}))
	defer upstream.Close()
	profile.BaseURL, profile.Streaming, profile.MaxTokens = upstream.URL+"/v1", false, 99999
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	s.runDreamerPass(ctx, task, *claim, nil)
	if calls.Load() != 1 {
		t.Fatalf("expected exactly one stored-profile completion, got %d", calls.Load())
	}
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("real provider did not persist display result", batches, err)
	}
	state, err := s.m.pg.DreamerSettings(ctx, id)
	if err != nil || state.InputTokens != 11 || state.OutputTokens != 13 || state.Cursor == 0 || state.LastError != "" {
		t.Fatalf("ledger/cursor after real completion: %+v, %v", state, err)
	}
	// The empty review remains in history but is excluded from candidate pages.
	candidates, _, err := s.m.pg.DreamerCandidates(ctx, id, 0, 10)
	if err != nil || len(candidates) != 0 {
		t.Fatalf("empty review appeared as candidate: %+v, %v", candidates, err)
	}
}

func TestDreamerBackgroundPublishesOnlyCurrentResults(t *testing.T) {
	for _, mode := range []string{"success", "provider failure", "disable and reenable", "cancel and resume", "model change", "completed", "engine pause"} {
		t.Run(mode, func(t *testing.T) {
			s, task, profile := dreamerFixture(t)
			id := mustTaskID(t, task.ID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
				t.Fatal(err)
			}
			claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
			if err != nil || claim == nil {
				t.Fatal(claim, err)
			}
			started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
			provider := dreamerFixtureProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if len(req.Tools) != 0 || req.MaxTokens != 4096 {
					t.Error("unexpected tools or budget")
				}
				close(started)
				<-release
				usage := llm.Usage{InputTokens: 11, OutputTokens: 13}
				if mode == "provider failure" {
					return llm.Message{}, "", usage, errors.New("fixture failure")
				}
				body := fmt.Sprintf(`{"proposals":[{"kind":"candidate_fact","text":"The record notes three omissions.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]}]}`, record)
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", usage, nil
			}}
			go func() {
				defer close(finished)
				s.runDreamerPass(s.engine.execContextFor(ctx, task.ID), task, *claim, provider)
			}()
			select {
			case <-started:
			case <-finished:
				t.Fatal("pass ended without calling fixture provider")
			case <-time.After(5 * time.Second):
				t.Fatal("provider did not start")
			}
			switch mode {
			case "disable and reenable":
				_ = s.m.pg.SetDreamerEnabled(context.Background(), id, false)
				_ = s.m.pg.SetDreamerEnabled(context.Background(), id, true)
			case "cancel and resume":
				cancel()
				_ = s.m.pg.SetPaused(id, true)
				_ = s.m.pg.SetPaused(id, false)
			case "model change":
				profile.Model = "changed-fixture"
				if _, err := s.m.pg.SaveProfile(profile); err != nil {
					t.Fatal(err)
				}
			case "completed":
				if err := s.m.SetTaskStatus(task.ID, "done"); err != nil {
					t.Fatal(err)
				}
			case "engine pause":
				s.engine.Pause(task.ID, context.Canceled)
			}
			close(release)
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Fatal("pass did not stop")
			}
			batches, _, err := s.m.pg.DreamerBatches(context.Background(), id, 0, 10)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "success" {
				want = 1
			}
			if len(batches) != want {
				t.Fatalf("%s published %d batches", mode, len(batches))
			}
			state, err := s.m.pg.DreamerSettings(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if (mode == "success" && state.Cursor != record) || (mode != "success" && state.Cursor != 0) {
				t.Fatalf("wrong checkpoint: %+v", state)
			}
			if state.InputTokens != 11 || state.OutputTokens != 13 {
				t.Fatalf("failed/canceled usage lost: %+v", state)
			}
		})
	}
}

func TestDreamerSourceProjection(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	for range 25 {
		if _, err := task.Store.AppendActivity(db.Activity{Kind: "thinking", Summary: "HIDDEN_REASONING", Detail: "HIDDEN_REASONING"}); err != nil {
			t.Fatal(err)
		}
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Detail: "3 records omitted; password=fixture-private-value", Summary: "record summary"})
	if err != nil {
		t.Fatal(err)
	}
	// Code is omitted and a credential-shaped key/value is masked before any
	// model request or display persistence.
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#2", Detail: "Result: ```http\nAuthorization: Bearer supersecrettoken123\n```\nnext steps"}); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AppendActivity(db.Activity{Kind: "result", Worker: "dreamer", Detail: "SELF_OUTPUT"}); err != nil {
		t.Fatal(err)
	}
	fact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": strings.Repeat("record ", 50), "confidence": "observed", "source": "target_response", "provenance": "unverified", "provenance_note": "No independent evidence"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(context.Background(), task)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snapshot)
	for _, forbidden := range []string{"fixture-private-value", "supersecrettoken123", "HIDDEN_REASONING", "SELF_OUTPUT"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("unsafe projection leaked %q: %s", forbidden, raw)
		}
	}
	if len(snapshot.Sources) == 0 || snapshot.Sources[0].ID != record || len(processed) != 2 || processed[0] != record || !strings.Contains(snapshot.Sources[0].Text, "[redacted]") {
		t.Fatalf("source projection incomplete: %+v processed=%v", snapshot, processed)
	}
	sawOmittedCode := false
	for _, source := range snapshot.Sources {
		if source.Kind == "activity" && strings.Contains(source.Text, "code block omitted") {
			sawOmittedCode = true
		}
	}
	if !sawOmittedCode {
		t.Fatal("fenced code block was not omitted from projected activity")
	}
	found := false
	for _, source := range snapshot.Sources {
		if source.Kind == "fact" && source.ID == fact {
			found = strings.HasSuffix(source.Text, "\nconfidence=observed\nsource=target_response\nprovenance=unverified\nprovenance_note=No independent evidence")
		}
	}
	if !found {
		t.Fatal("truncated fact lost its confidence qualifier")
	}
}

func TestDreamerLateActivityCommitAndModelFence(t *testing.T) {
	s, task, profile := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var late int64
	if err := tx.QueryRow(`INSERT INTO activity(exploration_id,kind,summary) VALUES($1,'tool_result','late record') RETURNING id`, task.ExpID).Scan(&late); err != nil {
		t.Fatal(err)
	}
	early, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Summary: "first committed record"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	_, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != early || late >= early {
		t.Fatal(processed, late, early, err)
	}
	claim.ActivityIDs = processed
	if ok, err := s.m.pg.PublishDreamerPass(ctx, *claim, early, "", nil, nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	snapshot, processed, err := s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != late || len(snapshot.Sources) == 0 || snapshot.Sources[0].ID != late || snapshot.Sources[0].Text != "late record" {
		t.Fatal("late commit was skipped", snapshot, processed, err)
	}
	if _, err := s.m.pg.Exec(`UPDATE task_dreamer_state SET next_at=now() WHERE task_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	claim, err = s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	claim.ActivityIDs = processed
	claim.Model, claim.ModelRevision, err = s.m.pg.DreamerModel(ctx, id)
	if err != nil || claim.Model == nil {
		t.Fatal(err)
	}
	profile.Model = "replacement-model"
	if _, err := s.m.pg.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.m.pg.PublishDreamerPass(ctx, *claim, late, "", nil, nil); err != nil || ok {
		t.Fatal("changed model published", ok, err)
	}
	_, processed, err = s.dreamerSnapshot(ctx, task)
	if err != nil || len(processed) != 1 || processed[0] != late {
		t.Fatal("rejected publication consumed source", processed, err)
	}
}

func TestDreamerBlockedReadsHonorDeadline(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	for _, table := range []string{"tasks", "llm_profiles"} {
		t.Run(table, func(t *testing.T) {
			tx, err := s.m.pg.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec("LOCK TABLE " + table + " IN ACCESS EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, _, err := s.m.pg.DreamerModel(ctx, id)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || ctx.Err() == nil {
					t.Fatal("blocked read ignored deadline", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("blocked read did not stop")
			}
		})
	}
}

func TestDreamerBackgroundWritesBackCandidates(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	id := mustTaskID(t, task.ID)
	ctx := context.Background()
	if err := s.m.pg.SetDreamerEnabled(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	factA, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "first recorded fact"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	factB, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "second recorded fact"}, 0, "confirmed", "worker#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	record, err := task.Store.AppendActivity(db.Activity{Kind: "tool_result", Worker: "worker#1", Summary: "3 records omitted"})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := s.m.pg.ClaimDreamerPass(ctx, id)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	body := fmt.Sprintf(`{"proposals":[
{"kind":"candidate_fact","text":"Recovered: three records omitted.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]},
{"kind":"relation","text":"The first fact supersedes the second.","relation":"supersedes","from_fact_id":%d,"to_fact_id":%d,"evidence":[{"kind":"fact","id":%d,"quote":"first recorded fact"},{"kind":"fact","id":%d,"quote":"second recorded fact"}]},
{"kind":"advice","text":"No record covers the omitted details.","evidence":[{"kind":"activity","id":%d,"quote":"3 records omitted"}]}
]}`, record, factA, factB, factA, factB, record)
	provider := dreamerFixtureProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(body)}}, "end_turn", llm.Usage{InputTokens: 11, OutputTokens: 13}, nil
	}}
	s.runDreamerPass(ctx, task, *claim, provider)
	batches, _, err := s.m.pg.DreamerBatches(ctx, id, 0, 10)
	if err != nil || len(batches) != 1 {
		t.Fatal("candidate batch", batches, err)
	}
	// candidate_fact and relation are recorded as facts; advice opens an intent.
	var factCount int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer'`, task.ExpID).Scan(&factCount); err != nil || factCount != 2 {
		t.Fatalf("fact writebacks: %d %v", factCount, err)
	}
	var relation, from, to, evidence, confidence, source, provenance string
	err = s.m.pg.QueryRow(`SELECT payload->>'relation',payload->>'from_fact_id',payload->>'to_fact_id',payload->>'evidence',payload->>'confidence',payload->>'source',payload->>'provenance'
FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer' AND payload->>'relation' IS NOT NULL`, task.ExpID).Scan(&relation, &from, &to, &evidence, &confidence, &source, &provenance)
	if err != nil || relation != "supersedes" || from != fmt.Sprint(factA) || to != fmt.Sprint(factB) ||
		!strings.Contains(evidence, "first recorded fact") || confidence != "inferred" || source != "inference" || provenance != "unverified" {
		t.Fatalf("relation fact: %q %q %q %q %q %q %q %v", relation, from, to, evidence, confidence, source, provenance, err)
	}
	var intent int64
	var state, summary string
	err = s.m.pg.QueryRow(`SELECT id,state,payload->>'summary' FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='dreamer'`, task.ExpID).Scan(&intent, &state, &summary)
	if err != nil || state != "open" || summary != "No record covers the omitted details." {
		t.Fatalf("advice intent: %d %q %q %v", intent, state, summary, err)
	}
	origin, err := s.m.pg.Exploration(task.ExpID).OriginFactID()
	if err != nil || origin == 0 {
		t.Fatal(origin, err)
	}
	var src int64
	if err := s.m.pg.QueryRow(`SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND rel='derived_from' AND dst_id=$2`, task.ExpID, intent).Scan(&src); err != nil || src != origin {
		t.Fatalf("intent lineage: %d %d %v", src, origin, err)
	}
	// Published facts carry the original state plus unverified provenance;
	// the broadcast/graph UI uses lib/dreamer.isUnverifiedFact to label them.
	var rawState, rawProvenance string
	if err := s.m.pg.QueryRow(`SELECT state,payload->>'provenance' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer' ORDER BY id LIMIT 1`, task.ExpID).Scan(&rawState, &rawProvenance); err != nil || rawState != "confirmed" || rawProvenance != "unverified" {
		t.Fatalf("unverified fact raw state/provenance: %q %q %v", rawState, rawProvenance, err)
	}
}
