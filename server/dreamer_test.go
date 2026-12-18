package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDreamerCandidatesReadOnlyRoute(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	defer stopDreamerTestServer(t, s, cancel)
	task, err := m.CreateTask("memory fixture", "compare records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	numericID := mustTaskID(t, task.ID)
	defer m.pg.DeleteTask(numericID)
	other, err := m.CreateTask("other fixture", "compare other records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(mustTaskID(t, other.ID))
	body := json.RawMessage(fmt.Sprintf(`{"task_id":%s,"status":"candidate","origin":"dreamer","sources":[{"task_id":%s,"kind":"activity","id":9007199254740993,"origin":"worker#1","recorded_at":"2026-01-02T03:04:05Z","text":"Original <script>fixture</script> text"}],"proposals":[{"kind":"candidate_fact","text":"Recorded observation","evidence":[{"kind":"activity","id":9007199254740993,"quote":"fixture"}]}]}`, task.ID, task.ID))
	if _, err := m.pg.SaveDreamerBatch(ctx, numericID, strings.Repeat("a", 64), body); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_dreamer_batches SET record_ids=ARRAY[9007199254740995] WHERE task_id=$1`, numericID); err != nil {
		t.Fatal(err)
	}
	empty := json.RawMessage(fmt.Sprintf(`{"task_id":%s,"status":"candidate","origin":"dreamer","proposals":[]}`, task.ID))
	for i := range 11 {
		if _, err := m.pg.SaveDreamerBatch(ctx, numericID, fmt.Sprintf("%064x", i), empty); err != nil {
			t.Fatal(err)
		}
	}
	token := testAdminToken(t, s)
	h := s.Handler()
	request := func(method, id, suffix string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/tasks/"+id+"/dreamer/candidates"+suffix, nil)
		if auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", task.ID, "", false); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", w.Code)
	}
	w := request("GET", task.ID, "", true)
	if w.Code != 200 {
		t.Fatalf("read: %d %s", w.Code, w.Body)
	}
	var page struct {
		Items []dreamerBatchDTO `json:"items"`
		Next  string            `json:"next_before"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || len(page.Items[0].Proposals) != 1 || !strings.Contains(w.Body.String(), `"record_id":"9007199254740995"`) || page.Next != "" {
		t.Fatalf("empty attempts hid a candidate or its record ID: %s", w.Body)
	}
	if len(page.Items[0].Sources) != 1 || page.Items[0].Sources[0].ID != "9007199254740993" || page.Items[0].Sources[0].RecordedAt != "2026-01-02T03:04:05Z" || page.Items[0].Sources[0].Text != "Original <script>fixture</script> text" {
		t.Fatalf("wrong source: %+v", page)
	}
	if w := request("GET", other.ID, "", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("cross-task page: %d %s", w.Code, w.Body)
	}
	for _, tc := range []struct {
		method, id, suffix string
		status             int
	}{{"POST", task.ID, "", 405}, {"GET", "bad", "", 400}, {"GET", "999999999", "", 404}, {"GET", task.ID, "?before=-1", 400}, {"GET", task.ID, "?before=bad", 400}} {
		if w := request(tc.method, tc.id, tc.suffix, true); w.Code != tc.status {
			t.Errorf("%+v: %d %s", tc, w.Code, w.Body)
		}
	}
}

func TestDreamerSettingsRoute(t *testing.T) {
	s, task, _ := dreamerFixture(t)
	token := testAdminToken(t, s)
	handler := s.Handler()
	check := func(method, body string, status int, want string) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/tasks/"+task.ID+"/dreamer/settings", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s %s: got %d %s, want %d %q", method, body, w.Code, w.Body, status, want)
		}
	}
	check("GET", "", 200, `"enabled":false`)
	check("GET", "", 200, `"revision":"0"`)
	for _, body := range []string{
		`{}`, `{"enabled":true}`, `{"enabled":"true","revision":"0"}`, `{"enabled":true,"revision":"-1"}`,
		`{"enabled":true,"revision":"0","extra":1}`, `{"enabled":true,"revision":"0"} {}`,
	} {
		check("PUT", body, 400, "")
	}
	check("PUT", `{"enabled":true,"revision":"1"}`, 409, "")
	check("PUT", `{"enabled":true,"revision":"0"}`, 200, `"enabled":true`)

	state, err := s.m.pg.DreamerSettings(t.Context(), mustTaskID(t, task.ID))
	if err != nil || !state.Enabled {
		t.Fatal("enable was not persisted", state, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.dreamer.mu.Lock()
	s.dreamer.taskID, s.dreamer.revision, s.dreamer.cancel = task.ID, state.Revision, cancel
	s.dreamer.mu.Unlock()

	// An identical retry is idempotent and must not cancel the current lease.
	check("PUT", `{"enabled":true,"revision":"0"}`, 200, `"enabled":true`)
	if ctx.Err() != nil {
		t.Fatal("retry canceled the current pass")
	}
	check("PUT", `{"enabled":false,"revision":"1"}`, 200, `"enabled":false`)
	if ctx.Err() == nil {
		t.Fatal("disable did not cancel the current pass")
	}
	check("PUT", `{"enabled":true,"revision":"0"}`, 409, "")
	check("GET", "", 200, `"enabled":false`)
	check("PUT", `{"enabled":true,"revision":"2"}`, 200, `"enabled":true`)
}
