package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// versionTestEnv is a real PostgreSQL-backed server with one task whose baseline
// source exists on disk. It is intentionally small (no engine/planner) but shares
// the production retester seeding, tools and handlers.
type versionTestEnv struct {
	t        *testing.T
	s        *Server
	pg       *db.DB
	dataDir  string
	task     *Task
	taskRow  *db.Task
	findings []int64
}

func writeVersionFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func zipVersionFiles(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newVersionTestEnv(t *testing.T) *versionTestEnv {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{pg: pg, dir: dataDir, tasks: map[string]*Task{}}
	s := &Server{
		ctx:      ctx,
		m:        m,
		engine:   NewEngine(m),
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
	}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	taskRow, err := pg.CreateTaskWithOptions("版本测试任务", "验证版本修复核验", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rel := fmt.Sprintf("tasks/%d/source", taskRow.ID)
	baseline := filepath.Join(dataDir, "tasks", strconv.FormatInt(taskRow.ID, 10), "source")
	writeVersionFiles(t, baseline, map[string]string{
		"src/app.go":    "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name='\" + name + \"'\") }\n",
		"src/legacy.go": "package app\n\nfunc Legacy() {}\n",
	})
	if err := pg.SetTaskSourcePath(taskRow.ID, rel); err != nil {
		t.Fatal(err)
	}
	reloaded, err := pg.GetTask(taskRow.ID)
	if err != nil || reloaded == nil {
		t.Fatalf("reload task: %+v err=%v", reloaded, err)
	}
	live := taskFromPG(reloaded, pg.Exploration(reloaded.ExplorationID), nil)
	s.m.tasks[live.ID] = live
	env := &versionTestEnv{t: t, s: s, pg: pg, dataDir: dataDir, task: live, taskRow: reloaded}

	oldAugment, oldResolve, oldPrompt := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride
	agent.ToolAugment = func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return s.findingRetestTools(), agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	agent.PromptOverride = func(string) (string, bool) { return agent.RetesterDefaultPrompt, true }
	t.Cleanup(func() {
		cancel()
		waitRetestIdle(t, s)
		agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = oldAugment, oldResolve, oldPrompt
		for _, fid := range env.findings {
			if conv, err := pg.Query(`SELECT conversation_id FROM finding_retests WHERE finding_id=$1`, fid); err == nil {
				conv.Close()
			}
			_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
			_, _ = pg.DeleteFinding(fid)
		}
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskRow.ID)
		pg.Close()
	})
	return env
}

func (e *versionTestEnv) addFinding(t *testing.T, status string) int64 {
	t.Helper()
	fid, err := e.pg.AddFinding(e.taskRow.ID, 0, "SQL注入", "登录接口 SQL 注入", "high", "username 拼接查询", "src/app.go:4 query(...)", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.findings = append(e.findings, fid)
	if status != "" && status != db.FindingPending {
		if _, err := e.pg.SetFindingStatus(fid, status); err != nil {
			t.Fatal(err)
		}
	}
	return fid
}

var versionAdmin = &db.User{ID: 1, Username: "admin", DisplayName: "管理员", IsAdmin: true}

func multipartVersion(t *testing.T, label, filename string, zipBytes []byte) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if label != "" {
		if err := mw.WriteField("label", label); err != nil {
			t.Fatal(err)
		}
	}
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(zipBytes); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &body, mw.FormDataContentType()
}

func versionHandlerRequest(handler http.HandlerFunc, method, id, versionID, contentType string, body io.Reader, u *db.User) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", body)
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	r.SetPathValue("id", id)
	if versionID != "" {
		r.SetPathValue("versionID", versionID)
	}
	if u != nil {
		r = r.WithContext(context.WithValue(r.Context(), authCtxKey{}, u))
	}
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

func (e *versionTestEnv) uploadVersion(label string, files map[string]string) (*db.TaskVersion, *httptest.ResponseRecorder) {
	e.t.Helper()
	body, ctype := multipartVersion(e.t, label, "fixed.zip", zipVersionFiles(e.t, files))
	w := versionHandlerRequest(e.s.uploadTaskVersion, http.MethodPost, e.task.ID, "", ctype, body, versionAdmin)
	if w.Code != http.StatusCreated {
		return nil, w
	}
	var out struct {
		Version db.TaskVersion `json:"version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		e.t.Fatalf("decode upload response: %v body=%s", err, w.Body.String())
	}
	return &out.Version, w
}

func (e *versionTestEnv) listVersions() (db.TaskVersion, []db.TaskVersion, int, string) {
	e.t.Helper()
	w := versionHandlerRequest(e.s.listTaskVersions, http.MethodGet, e.task.ID, "", "", nil, versionAdmin)
	var out struct {
		Baseline db.TaskVersion   `json:"baseline"`
		Versions []db.TaskVersion `json:"versions"`
	}
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("decode list response: %v body=%s", err, w.Body.String())
		}
	}
	return out.Baseline, out.Versions, w.Code, w.Body.String()
}

func (e *versionTestEnv) deleteVersion(versionID string, u *db.User) *httptest.ResponseRecorder {
	return versionHandlerRequest(e.s.deleteTaskVersion, http.MethodDelete, e.task.ID, versionID, "", nil, u)
}

func (e *versionTestEnv) baselinePath() string {
	return filepath.Join(e.dataDir, "tasks", e.task.ID, "source")
}

func (e *versionTestEnv) versionSourcePath(versionID string) string {
	return filepath.Join(e.dataDir, "tasks", e.task.ID, "versions", versionID, "source")
}

func TestTaskVersionsUploadIsolationListAndDelete(t *testing.T) {
	env := newVersionTestEnv(t)
	baselineBefore, err := os.ReadFile(filepath.Join(env.baselinePath(), "src/app.go"))
	if err != nil {
		t.Fatal(err)
	}

	// Baseline is always listed first as protected.
	base, versions, code, body := env.listVersions()
	if code != http.StatusOK || !base.IsBaseline || base.ID != "baseline" || !base.SourceAvailable || len(versions) != 0 {
		t.Fatalf("initial list code=%d body=%s", code, body)
	}

	fixedFiles := map[string]string{
		"src/app.go":  "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name = ?\", name) }\n",
		"src/auth.go": "package app\n\nfunc Authorize(name string) bool { return name != \"\" }\n",
	}
	v1, w := env.uploadVersion("v1.2-fix", fixedFiles)
	if v1 == nil {
		t.Fatalf("upload v1 failed: %d %s", w.Code, w.Body.String())
	}
	if !db.ValidTaskVersionID(v1.ID) || v1.Label != "v1.2-fix" || v1.FileCount != 2 || v1.SizeBytes <= 0 || len(v1.Digest) != 64 {
		t.Fatalf("unexpected version metadata: %+v", v1)
	}
	if !v1.SourceAvailable || v1.InUse || v1.UploadedFilename != "fixed.zip" || v1.CreatedByName != "管理员" || v1.CreatedBy != versionAdmin.ID {
		t.Fatalf("unexpected version flags/attribution: %+v", v1)
	}
	// Baseline bytes must be untouched; candidate has its own data and no auto index.
	baselineAfter, _ := os.ReadFile(filepath.Join(env.baselinePath(), "src/app.go"))
	if string(baselineBefore) != string(baselineAfter) {
		t.Fatal("uploading a version modified the baseline source")
	}
	if _, err := os.Stat(filepath.Join(env.baselinePath(), "src/auth.go")); !os.IsNotExist(err) {
		t.Fatalf("candidate-only file leaked into baseline: %v", err)
	}
	candidateApp, err := os.ReadFile(filepath.Join(env.versionSourcePath(v1.ID), "src/app.go"))
	if err != nil || !strings.Contains(string(candidateApp), "name = ?") {
		t.Fatalf("candidate source not written correctly: %v %q", err, candidateApp)
	}
	if _, err := os.Stat(filepath.Join(env.versionSourcePath(v1.ID), "src/legacy.go")); !os.IsNotExist(err) {
		t.Fatalf("full archive unexpectedly inherited baseline-only file: %v", err)
	}
	for _, derived := range []string{"sourceref", "deps"} {
		if _, err := os.Stat(filepath.Join(filepath.Dir(env.versionSourcePath(v1.ID)), derived)); !os.IsNotExist(err) {
			t.Fatalf("version upload must not auto-build %s", derived)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(env.versionSourcePath(v1.ID)), "upload.zip")); !os.IsNotExist(err) {
		t.Fatal("temporary zip was not cleaned after extraction")
	}

	// Same source content under another label gets the same tree digest; different content differs.
	vSame, w := env.uploadVersion("v1.2-fix-copy", fixedFiles)
	if vSame == nil {
		t.Fatalf("upload copy failed: %d %s", w.Code, w.Body.String())
	}
	if vSame.Digest != v1.Digest {
		t.Fatalf("identical sources produced different digests: %s vs %s", vSame.Digest, v1.Digest)
	}
	v2, w := env.uploadVersion("v1.3", map[string]string{
		"src/app.go":    "package app\n\nfunc Login() {}\n",
		"src/legacy.go": "package app\n\nfunc Legacy() {}\n",
	})
	if v2 == nil {
		t.Fatalf("upload v2 failed: %d %s", w.Code, w.Body.String())
	}
	if v2.Digest == v1.Digest {
		t.Fatal("different source content produced identical digest")
	}

	// Duplicate labels are rejected case-insensitively and leave no partial directory.
	dupBody, ctype := multipartVersion(t, "V1.2-FIX", "other.zip", zipVersionFiles(t, map[string]string{"x.txt": "x"}))
	dup := versionHandlerRequest(env.s.uploadTaskVersion, http.MethodPost, env.task.ID, "", ctype, dupBody, versionAdmin)
	if dup.Code != http.StatusConflict || !strings.Contains(dup.Body.String(), "已存在") {
		t.Fatalf("duplicate label code=%d body=%s", dup.Code, dup.Body.String())
	}
	entries, _ := os.ReadDir(filepath.Join(env.dataDir, "tasks", env.task.ID, "versions"))
	if len(entries) != 3 {
		t.Fatalf("failed duplicate upload left directory behind: %v", entries)
	}

	_, versions, code, body = env.listVersions()
	if code != http.StatusOK || len(versions) != 3 {
		t.Fatalf("list after uploads code=%d body=%s", code, body)
	}
	seen := map[string]bool{}
	for _, v := range versions {
		seen[v.ID] = true
		if !v.SourceAvailable || v.InUse {
			t.Fatalf("active version flags invalid: %+v", v)
		}
	}
	if !seen[v1.ID] || !seen[v2.ID] || !seen[vSame.ID] {
		t.Fatalf("listed versions missing: %+v", versions)
	}

	// Baseline and invalid ids are never deletable.
	if w := env.deleteVersion("baseline", versionAdmin); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "基线") {
		t.Fatalf("delete baseline code=%d body=%s", w.Code, w.Body.String())
	}
	if w := env.deleteVersion("../baseline", versionAdmin); w.Code != http.StatusNotFound {
		t.Fatalf("delete traversal id code=%d body=%s", w.Code, w.Body.String())
	}
	// Delete one candidate: its directory is gone, baseline/other versions remain, tombstones retained in DB.
	if w := env.deleteVersion(v1.ID, versionAdmin); w.Code != http.StatusOK {
		t.Fatalf("delete v1 code=%d body=%s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(env.dataDir, "tasks", env.task.ID, "versions", v1.ID)); !os.IsNotExist(err) {
		t.Fatalf("deleted version directory still exists: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(env.baselinePath(), "src/app.go")); err != nil || string(data) != string(baselineBefore) {
		t.Fatalf("baseline changed after deleting candidate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.versionSourcePath(v2.ID), "src/app.go")); err != nil {
		t.Fatalf("deleting v1 removed unrelated version v2: %v", err)
	}
	var tombstone int
	if err := env.pg.QueryRow(`SELECT count(*) FROM task_versions WHERE id=$1 AND deleted_at IS NOT NULL AND source_purged`, v1.ID).Scan(&tombstone); err != nil || tombstone != 1 {
		t.Fatalf("deleted version tombstone missing: count=%d err=%v", tombstone, err)
	}
	_, versions, _, _ = env.listVersions()
	if len(versions) != 2 {
		t.Fatalf("deleted version still listed: %+v", versions)
	}
	if w := env.deleteVersion(v1.ID, versionAdmin); w.Code != http.StatusNotFound {
		t.Fatalf("second delete should be 404, got %d %s", w.Code, w.Body.String())
	}
	if w := env.deleteVersion(vSame.ID, versionAdmin); w.Code != http.StatusOK {
		t.Fatalf("delete same failed: %d %s", w.Code, w.Body.String())
	}
}

func TestTaskVersionValidationAndPermissions(t *testing.T) {
	env := newVersionTestEnv(t)
	for _, label := range []string{"", "   ", "baseline", "原始版本", "a\nb", strings.Repeat("长", 65)} {
		if _, err := db.NormalizeTaskVersionLabel(label); err == nil {
			t.Fatalf("invalid label %q accepted", label)
		}
	}
	if got, err := db.NormalizeTaskVersionLabel("  v2.0-hotfix  "); err != nil || got != "v2.0-hotfix" {
		t.Fatalf("valid label rejected: %q %v", got, err)
	}
	zipBytes := zipVersionFiles(t, map[string]string{"src/app.go": "package app\n"})
	for _, tc := range []struct {
		name, label, filename string
		raw                   []byte
		want                  int
	}{
		{"empty label", "", "a.zip", zipBytes, 400},
		{"reserved label", "baseline", "a.zip", zipBytes, 400},
		{"too long", strings.Repeat("x", 65), "a.zip", zipBytes, 400},
		{"non zip name", "ok-name", "a.txt", zipBytes, 400},
		{"not zip content", "ok-name", "a.zip", []byte("not a zip"), 400},
	} {
		body, ctype := multipartVersion(t, tc.label, tc.filename, tc.raw)
		w := versionHandlerRequest(env.s.uploadTaskVersion, http.MethodPost, env.task.ID, "", ctype, body, versionAdmin)
		if w.Code != tc.want {
			t.Fatalf("%s: code=%d want=%d body=%s", tc.name, w.Code, tc.want, w.Body.String())
		}
	}
	// No failed request may leave a version row or directory behind.
	_, versions, _, _ := env.listVersions()
	entries, _ := os.ReadDir(filepath.Join(env.dataDir, "tasks", env.task.ID, "versions"))
	if len(versions) != 0 || len(entries) != 0 {
		t.Fatalf("failed uploads left state: versions=%d dirs=%d", len(versions), len(entries))
	}
	// Missing file field with a valid label is a bad request.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("label", "only-label")
	_ = mw.Close()
	if w := versionHandlerRequest(env.s.uploadTaskVersion, http.MethodPost, env.task.ID, "", mw.FormDataContentType(), &body, versionAdmin); w.Code != http.StatusBadRequest {
		t.Fatalf("missing file code=%d %s", w.Code, w.Body.String())
	}

	// Department visitor can read the version library but cannot upload/delete.
	deptID := int64(424242)
	env.task.DepartmentID = &deptID
	visitor := &db.User{ID: 2, Username: "visitor", DisplayName: "访客", Departments: []db.UserDepartment{{DepartmentID: deptID, Role: db.DeptRoleVisitor}}}
	if w := versionHandlerRequest(env.s.listTaskVersions, http.MethodGet, env.task.ID, "", "", nil, visitor); w.Code != http.StatusOK {
		t.Fatalf("visitor list code=%d body=%s", w.Code, w.Body.String())
	}
	visitorBody, visitorType := multipartVersion(t, "visitor-try", "a.zip", zipBytes)
	if w := versionHandlerRequest(env.s.uploadTaskVersion, http.MethodPost, env.task.ID, "", visitorType, visitorBody, visitor); w.Code != http.StatusForbidden {
		t.Fatalf("visitor upload code=%d body=%s", w.Code, w.Body.String())
	}
	v, w := env.uploadVersion("admin-v1", map[string]string{"src/app.go": "package app\n"})
	if v == nil {
		t.Fatalf("admin upload failed: %d %s", w.Code, w.Body.String())
	}
	if w := env.deleteVersion(v.ID, visitor); w.Code != http.StatusForbidden {
		t.Fatalf("visitor delete code=%d body=%s", w.Code, w.Body.String())
	}
	// A user from outside the department gets the same 404 as a missing task.
	outsider := &db.User{ID: 3, Username: "outsider", Departments: []db.UserDepartment{{DepartmentID: 777, Role: db.DeptRoleOwner}}}
	if w := versionHandlerRequest(env.s.listTaskVersions, http.MethodGet, env.task.ID, "", "", nil, outsider); w.Code != http.StatusNotFound {
		t.Fatalf("outsider list code=%d body=%s", w.Code, w.Body.String())
	}
	// Unauthenticated requests are rejected before touching storage.
	if w := versionHandlerRequest(env.s.listTaskVersions, http.MethodGet, env.task.ID, "", "", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous list code=%d body=%s", w.Code, w.Body.String())
	}
}

func callRetestCoreTool(t *testing.T, s *Server, toolName string, convID int64, input string) actool.Result {
	t.Helper()
	var tool actool.CoreTool
	for _, candidate := range s.findingRetestTools() {
		if candidate.Name() == toolName {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatalf("retest tool %s not found", toolName)
	}
	res, err := tool.Call(intercept.WithConvID(t.Context(), convID), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("call %s: %v", toolName, err)
	}
	return res
}

func toolResultText(res actool.Result) string {
	var b strings.Builder
	for _, block := range res.Content {
		b.WriteString(block.Text)
	}
	return b.String()
}

func toolResultMap(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatalf("tool returned error: %s", toolResultText(res))
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(toolResultText(res)), &out); err != nil {
		t.Fatalf("decode tool result: %v raw=%s", err, toolResultText(res))
	}
	return out
}

func (e *versionTestEnv) startVersionReview(fid int64, versionID string) (*db.FindingRetest, *db.Conversation) {
	e.t.Helper()
	r, conv, created, err := e.pg.CreateFindingRetestForVersion(e.t.Context(), fid, "", versionID)
	if err != nil || r == nil || conv == nil || !created {
		e.t.Fatalf("create version retest: r=%+v conv=%+v created=%v err=%v", r, conv, created, err)
	}
	started, err := e.pg.StartFindingRetest(e.t.Context(), r.ID)
	if err != nil || !started {
		e.t.Fatalf("start version retest: started=%v err=%v", started, err)
	}
	return r, conv
}

func (e *versionTestEnv) recordVersionVerdict(convID int64, verdict string) actool.Result {
	e.t.Helper()
	payload := fmt.Sprintf(`{"verdict":%q,"summary":"版本核验摘要 %s","evidence":"目标版本 src/app.go:3 核对结果 %s"}`, verdict, verdict, verdict)
	return callRetestCoreTool(e.t, e.s, "record_finding_retest_result", convID, payload)
}

func TestVersionRetestContextAndDiffBoundToConversation(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"src/app.go":  "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name = ?\", name) }\n",
		"src/auth.go": "package app\n\nfunc Authorize(name string) bool { return name != \"\" }\n",
	})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	fid := env.addFinding(t, db.FindingConfirmed)
	baselineAbs := filepath.Join(env.dataDir, "tasks", env.task.ID, "source")
	candidateAbs := env.versionSourcePath(v1.ID)

	r, conv := env.startVersionReview(fid, v1.ID)
	ctxOut := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_retest_context", conv.ID, `{}`))
	if ctxOut["review_mode"] != "version_fix" || ctxOut["source_root"] != candidateAbs || ctxOut["baseline_source_root"] != baselineAbs {
		t.Fatalf("version context roots wrong: %#v", ctxOut)
	}
	if _, leaked := ctxOut["source_index"]; leaked {
		t.Fatal("version context must not present the baseline source_index as the candidate map")
	}
	target, _ := ctxOut["target_version"].(map[string]any)
	if target["id"] != v1.ID || target["label"] != "v1.2-fix" || target["digest"] != v1.Digest || target["source_available"] != true {
		t.Fatalf("target_version context wrong: %#v", target)
	}
	retestOut, _ := ctxOut["retest"].(map[string]any)
	if retestOut["target_version_label"] != "v1.2-fix" || retestOut["target_version_digest"] != v1.Digest || retestOut["automatic"] != false {
		t.Fatalf("retest payload missing target snapshot: %#v", retestOut)
	}

	diff := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_version_changes", conv.ID, `{}`))
	summary, _ := diff["summary"].(map[string]any)
	if summary["added"] != float64(1) || summary["modified"] != float64(1) || summary["deleted"] != float64(1) || summary["changed_total"] != float64(3) || summary["truncated"] != false {
		t.Fatalf("diff summary wrong: %#v", summary)
	}
	if summary["returned"] != float64(3) || summary["has_more"] != false || summary["next_offset"] != float64(0) {
		t.Fatalf("full diff page metadata wrong: %#v", summary)
	}
	if diff["target_source_root"] != candidateAbs || diff["base_source_root"] != baselineAbs || diff["mode"] != "version_fix" {
		t.Fatalf("diff roots wrong: %#v", diff)
	}
	gotStatus := map[string]string{}
	files, _ := diff["files"].([]any)
	for _, raw := range files {
		item, _ := raw.(map[string]any)
		gotStatus[fmt.Sprint(item["path"])] = fmt.Sprint(item["status"])
	}
	wantStatus := map[string]string{"src/app.go": "modified", "src/auth.go": "added", "src/legacy.go": "deleted"}
	if len(files) != len(wantStatus) {
		t.Fatalf("diff files=%#v", files)
	}
	for path, want := range wantStatus {
		if gotStatus[path] != want {
			t.Fatalf("diff path %s status=%q want=%q (all=%v)", path, gotStatus[path], want, gotStatus)
		}
	}
	// A truncated page must be explicit and resumable; omitted files are not unchanged.
	page1 := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_version_changes", conv.ID, `{"offset":1,"limit":1}`))
	page1Summary, _ := page1["summary"].(map[string]any)
	if page1Summary["changed_total"] != float64(3) || page1Summary["returned"] != float64(1) || page1Summary["offset"] != float64(1) || page1Summary["limit"] != float64(1) || page1Summary["truncated"] != true || page1Summary["has_more"] != true || page1Summary["next_offset"] != float64(2) {
		t.Fatalf("paged diff summary wrong: %#v", page1Summary)
	}
	if hint, _ := page1["hint"].(string); !strings.Contains(hint, "绝不能把未出现在当前页的文件当成未修改") {
		t.Fatalf("truncated page hint is misleading: %q", hint)
	}
	page1Files, _ := page1["files"].([]any)
	if len(page1Files) != 1 {
		t.Fatalf("page1 files=%#v", page1Files)
	}
	if item, _ := page1Files[0].(map[string]any); item["path"] != "src/auth.go" || item["status"] != "added" {
		t.Fatalf("page1 item wrong: %#v", item)
	}
	page2 := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_version_changes", conv.ID, `{"offset":2,"limit":1}`))
	page2Summary, _ := page2["summary"].(map[string]any)
	if page2Summary["returned"] != float64(1) || page2Summary["truncated"] != false || page2Summary["has_more"] != false || page2Summary["next_offset"] != float64(0) {
		t.Fatalf("last diff page summary wrong: %#v", page2Summary)
	}
	page2Files, _ := page2["files"].([]any)
	if len(page2Files) != 1 {
		t.Fatalf("page2 files=%#v", page2Files)
	}
	if item, _ := page2Files[0].(map[string]any); item["path"] != "src/legacy.go" || item["status"] != "deleted" {
		t.Fatalf("page2 item wrong: %#v", item)
	}
	if res := callRetestCoreTool(t, env.s, "get_finding_version_changes", conv.ID, `{"offset":-1}`); !res.IsError || !strings.Contains(toolResultText(res), "offset") {
		t.Fatalf("negative offset accepted: %+v", res.Content)
	}
	if res := callRetestCoreTool(t, env.s, "get_finding_version_changes", conv.ID, `{"limit":201}`); !res.IsError || !strings.Contains(toolResultText(res), "limit") {
		t.Fatalf("oversized diff page accepted: %+v", res.Content)
	}

	// Wrong vocabulary for version mode is rejected at the write boundary.
	for _, bad := range []string{"confirmed", "refuted", "reproduced"} {
		res := env.recordVersionVerdict(conv.ID, bad)
		if !res.IsError || !strings.Contains(toolResultText(res), "版本修复核验") {
			t.Fatalf("version retest accepted baseline verdict %q: %+v", bad, res.Content)
		}
	}
	if res := callRetestCoreTool(t, env.s, "record_finding_retest_result", conv.ID, `{"verdict":"inconclusive","summary":"s","evidence":"e","severity":"low"}`); !res.IsError || !strings.Contains(toolResultText(res), "不修改漏洞等级") {
		t.Fatalf("version retest accepted severity: %+v", res.Content)
	}
	// Nothing was written by rejected calls and the active review still blocks deletion.
	row, _ := env.pg.FindingRetestForConversation(t.Context(), conv.ID)
	if row == nil || row.Verdict != "" || row.Status != "running" {
		t.Fatalf("rejected verdict mutated row: %+v", row)
	}
	if w := env.deleteVersion(v1.ID, versionAdmin); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "正在复核") {
		t.Fatalf("delete in-use version code=%d body=%s", w.Code, w.Body.String())
	}
	if err := env.pg.FinishFindingRetest(r.ID, "stopped", "test"); err != nil {
		t.Fatal(err)
	}

	// Baseline mode keeps the original context contract, rejects version-only verdicts,
	// and does not expose version diff tooling.
	baseRetest, baseConv, created, err := env.pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil || !created {
		t.Fatalf("create baseline retest: %+v %v %v", baseRetest, created, err)
	}
	if ok, err := env.pg.StartFindingRetest(t.Context(), baseRetest.ID); err != nil || !ok {
		t.Fatalf("start baseline retest: %v %v", ok, err)
	}
	baseCtx := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_retest_context", baseConv.ID, `{}`))
	if baseCtx["source_root"] != baselineAbs {
		t.Fatalf("baseline source_root changed: %#v", baseCtx)
	}
	if _, exists := baseCtx["review_mode"]; exists {
		t.Fatalf("baseline context unexpectedly switched mode: %#v", baseCtx)
	}
	if _, exists := baseCtx["target_version"]; exists {
		t.Fatalf("baseline context unexpectedly carries target version: %#v", baseCtx)
	}
	if res := callRetestCoreTool(t, env.s, "get_finding_version_changes", baseConv.ID, `{}`); !res.IsError || !strings.Contains(toolResultText(res), "没有目标版本") {
		t.Fatalf("baseline conversation could read version diff: %+v", res.Content)
	}
	for _, bad := range []string{"fixed", "still_vulnerable", "partial"} {
		if res := env.recordVersionVerdict(baseConv.ID, bad); !res.IsError {
			t.Fatalf("baseline retest accepted version verdict %q", bad)
		}
	}
	if res := callRetestCoreTool(t, env.s, "record_finding_retest_result", baseConv.ID, `{"verdict":"confirmed","summary":"漏洞成立","evidence":"src/app.go:3 拼接查询"}`); res.IsError {
		t.Fatalf("baseline confirmed rejected: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(baseRetest.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f, _ := env.pg.GetFinding(fid)
	if f.Status != db.FindingConfirmed || f.FixedVersionLabel != "" || f.FixedVersionID != "" {
		t.Fatalf("baseline triage/fixed annotation wrong: %+v", f)
	}
	rows, _ := env.pg.ListFindingRetests(fid)
	if len(rows) != 2 {
		t.Fatalf("want baseline+version history, got %d", len(rows))
	}
	for _, row := range rows {
		if row.ID == baseRetest.ID && (row.TargetVersionID != "" || row.TargetVersionLabel != "" || row.TargetVersionDigest != "") {
			t.Fatalf("baseline row got version fields: %+v", row)
		}
		if row.ID == r.ID && (row.TargetVersionLabel != "v1.2-fix" || row.Verdict != "") {
			t.Fatalf("stopped version review lost target metadata: %+v", row)
		}
	}
}

func TestVersionRetestVerdictsTriageAndRegression(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"src/app.go":  "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name = ?\", name) }\n",
		"src/auth.go": "package app\n\nfunc Authorize(name string) bool { return name != \"\" }\n",
	})
	if v1 == nil {
		t.Fatalf("upload v1: %d %s", w.Code, w.Body.String())
	}
	v2, w := env.uploadVersion("v1.3-regression", map[string]string{
		"src/app.go": "package app\n\nfunc Login() {}\n",
	})
	if v2 == nil {
		t.Fatalf("upload v2: %d %s", w.Code, w.Body.String())
	}

	// fixed: real vulnerability at baseline -> triage fixed + version annotation.
	fid := env.addFinding(t, db.FindingConfirmed)
	r, conv := env.startVersionReview(fid, v1.ID)
	res := env.recordVersionVerdict(conv.ID, db.VerdictFixed)
	out := toolResultMap(t, res)
	if out["saved"] != true || out["verdict"] != "fixed" || out["mode"] != "version_fix" || out["target_version_label"] != "v1.2-fix" {
		t.Fatalf("fixed tool result: %#v", out)
	}
	// The verdict is staged while running; finalization alone applies triage.
	if before, _ := env.pg.GetFinding(fid); before.Status != db.FindingConfirmed || before.FixedVersionLabel != "" {
		t.Fatalf("triage changed before review was sealed: %+v", before)
	}
	if err := env.pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f, err := env.pg.GetFinding(fid)
	if err != nil {
		t.Fatal(err)
	}
	if f.Status != db.FindingFixed || f.FixedVersionID != v1.ID || f.FixedVersionLabel != "v1.2-fix" || f.FixedVersionDigest != v1.Digest {
		t.Fatalf("fixed did not annotate target version: %+v", f)
	}
	if f.Evidence != "src/app.go:4 query(...)" || f.Report != "" || f.Summary != "username 拼接查询" || f.Severity != db.SeverityHigh {
		t.Fatalf("version review mutated original report/evidence/severity: %+v", f)
	}
	// List scan, detail scan and DTO conversion all carry the annotation.
	items, total, err := env.pg.ListFindingsPage(db.FindingFilter{Scope: db.FindingScope{All: true}}, 1, 200)
	if err != nil || total == 0 {
		t.Fatalf("list findings: total=%d err=%v", total, err)
	}
	var listed *db.DBFinding
	for _, item := range items {
		if item.ID == fid {
			listed = item
		}
	}
	if listed == nil || listed.Status != db.FindingFixed || listed.FixedVersionLabel != "v1.2-fix" || listed.FixedVersionDigest != v1.Digest || listed.FixedVersionID != v1.ID {
		t.Fatalf("finding list scan lost annotation: %+v", listed)
	}
	dto := findingFromDB(listed, nil)
	if dto.Status != db.FindingFixed || dto.FixedVersionLabel != "v1.2-fix" || dto.FixedVersionID != v1.ID || dto.FixedVersionDigest != v1.Digest {
		t.Fatalf("finding DTO lost annotation: %+v", dto)
	}
	history, err := env.pg.ListTaskFindingRetests(env.taskRow.ID, 100)
	if err != nil || len(history) != 1 {
		t.Fatalf("task retest history: %+v err=%v", history, err)
	}
	h := history[0]
	if h.TargetVersionID != v1.ID || h.TargetVersionLabel != "v1.2-fix" || h.TargetVersionDigest != v1.Digest || h.TargetVersionPurged || h.Verdict != db.VerdictFixed || h.FindingID != fid {
		t.Fatalf("task history projection wrong: %+v", h)
	}

	// inconclusive on a newer version leaves the previous fixed@v1.2 annotation untouched.
	r2, conv2 := env.startVersionReview(fid, v2.ID)
	if res := env.recordVersionVerdict(conv2.ID, db.VerdictInconclusive); res.IsError {
		t.Fatalf("inconclusive rejected: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(r2.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f, _ = env.pg.GetFinding(fid)
	if f.Status != db.FindingFixed || f.FixedVersionLabel != "v1.2-fix" || f.FixedVersionID != v1.ID {
		t.Fatalf("inconclusive changed triage/annotation: %+v", f)
	}

	// Regression: still_vulnerable on v1.3 reopens to confirmed and clears fixed@v1.2.
	r3, conv3 := env.startVersionReview(fid, v2.ID)
	if res := env.recordVersionVerdict(conv3.ID, db.VerdictStillVulnerable); res.IsError {
		t.Fatalf("still_vulnerable rejected: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(r3.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	f, _ = env.pg.GetFinding(fid)
	if f.Status != db.FindingConfirmed || f.FixedVersionID != "" || f.FixedVersionLabel != "" || f.FixedVersionDigest != "" {
		t.Fatalf("still_vulnerable did not reopen/clear annotation: %+v", f)
	}
	// History remains intact: earlier fixed@v1.2 and later still_vulnerable@v1.3 coexist.
	rows, _ := env.pg.ListFindingRetests(fid)
	if len(rows) != 3 {
		t.Fatalf("history len=%d", len(rows))
	}
	verdicts := map[string]string{}
	for _, row := range rows {
		verdicts[row.TargetVersionLabel+"|"+row.Verdict] = row.Status
	}
	if verdicts["v1.2-fix|fixed"] != "completed" || verdicts["v1.3-regression|still_vulnerable"] != "completed" || verdicts["v1.3-regression|inconclusive"] != "completed" {
		t.Fatalf("version history not preserved: %v", verdicts)
	}

	// partial never becomes fixed: a pending finding becomes confirmed, annotation stays empty.
	fidPartial := env.addFinding(t, db.FindingPending)
	rp, convp := env.startVersionReview(fidPartial, v2.ID)
	if res := env.recordVersionVerdict(convp.ID, db.VerdictPartial); res.IsError {
		t.Fatalf("partial rejected: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(rp.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	fp, _ := env.pg.GetFinding(fidPartial)
	if fp.Status != db.FindingConfirmed || fp.FixedVersionLabel != "" || fp.FixedVersionID != "" {
		t.Fatalf("partial triage wrong: %+v", fp)
	}
	// partial also clears a previous version's fixed annotation.
	if n, err := env.pg.SetFindingStatus(fidPartial, db.FindingFixed); err != nil || n != 1 {
		t.Fatalf("manual fixed setup: n=%d err=%v", n, err)
	}
	rp2, convp2 := env.startVersionReview(fidPartial, v2.ID)
	if res := env.recordVersionVerdict(convp2.ID, db.VerdictPartial); res.IsError {
		t.Fatalf("partial (second) rejected: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(rp2.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if fp, _ = env.pg.GetFinding(fidPartial); fp.Status != db.FindingConfirmed || fp.FixedVersionLabel != "" {
		t.Fatalf("partial did not clear fixed: %+v", fp)
	}

	// inconclusive from an open state preserves that state.
	fidOpen := env.addFinding(t, db.FindingInProgress)
	ri, convi := env.startVersionReview(fidOpen, v2.ID)
	if res := env.recordVersionVerdict(convi.ID, db.VerdictInconclusive); res.IsError {
		t.Fatalf("inconclusive rejected: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(ri.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	if fo, _ := env.pg.GetFinding(fidOpen); fo.Status != db.FindingInProgress || fo.FixedVersionLabel != "" {
		t.Fatalf("inconclusive changed open state: %+v", fo)
	}

	// A baseline-false-positive finding cannot be "fixed" by absence in a new version.
	for _, original := range []string{db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate} {
		fidNonFix := env.addFinding(t, original)
		rn, convn := env.startVersionReview(fidNonFix, v1.ID)
		if res := env.recordVersionVerdict(convn.ID, db.VerdictFixed); res.IsError {
			t.Fatalf("recording conclusion for %s should be retained, got error: %s", original, toolResultText(res))
		}
		if err := env.pg.FinishFindingRetest(rn.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		fn, _ := env.pg.GetFinding(fidNonFix)
		if fn.Status != original || fn.FixedVersionID != "" || fn.FixedVersionLabel != "" {
			t.Fatalf("original %s was overwritten as fixed: %+v", original, fn)
		}
		row, _ := env.pg.FindingRetestForConversation(t.Context(), convn.ID)
		if row.Verdict != db.VerdictFixed || !strings.Contains(row.Error, "仅留存") {
			t.Fatalf("original %s did not retain explanatory conclusion: %+v", original, row)
		}
	}

	// sealed verdict cannot be overwritten.
	if res := env.recordVersionVerdict(convp.ID, db.VerdictFixed); !res.IsError {
		t.Fatal("second verdict overwrote sealed version result")
	}
	// Manual triage away from fixed clears the version annotation through the same DB path used by PATCH.
	if from, found, _, err := env.pg.SetFindingStatusWithNotify(t.Context(), fid, db.FindingInProgress); err != nil || !found || from != db.FindingConfirmed {
		t.Fatalf("manual status update: from=%q found=%v err=%v", from, found, err)
	}
	// fid was already confirmed after regression with empty annotation; verify manual fixed then manual away.
	if _, _, _, err := env.pg.SetFindingStatusWithNotify(t.Context(), fid, db.FindingFixed); err != nil {
		t.Fatal(err)
	}
	if manual, _ := env.pg.GetFinding(fid); manual.Status != db.FindingFixed || manual.FixedVersionLabel != "" || manual.FixedVersionID != "" {
		t.Fatalf("manual fixed must not fabricate version annotation: %+v", manual)
	}
}

func TestVersionRetestHTTPConversationPurgeAndHistory(t *testing.T) {
	env := newVersionTestEnv(t)
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"src/app.go":  "package app\n\nfunc Login(name string) { query(\"SELECT * FROM users WHERE name = ?\", name) }\n",
		"src/auth.go": "package app\n\nfunc Authorize(name string) bool { return name != \"\" }\n",
	})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	fid := env.addFinding(t, db.FindingConfirmed)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var snapshots []string
	setRetestProvider(env.s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		n := calls.Add(1)
		serialized, _ := json.Marshal(req.Messages)
		snapshots = append(snapshots, string(serialized))
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
		}
		name, input := "get_finding_retest_context", `{}`
		switch {
		case n == 1:
			// first turn: read context
		case n == 2:
			name = "get_finding_version_changes"
		case n == 3:
			name, input = "record_finding_retest_result", `{"verdict":"fixed","summary":"v1.2-fix 中登录接口已参数化，SQL 注入不再成立","evidence":"目标版本 src/app.go:3 使用 ? 占位参数，username 不再拼接进 SQL；锚定的登录入口已不存在可控注入路径。"}`
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("版本修复核验结论已保存")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: strconv.Itoa(int(n)), Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})

	body := fmt.Sprintf(`{"notes":"重点核对登录入口","version_id":%q}`, v1.ID)
	started := retestRequest(env.s.startFindingRetest, http.MethodPost, fid, body)
	if started.Code != http.StatusAccepted {
		t.Fatalf("start versioned retest code=%d body=%s", started.Code, started.Body.String())
	}
	var startOut struct {
		Retest  db.FindingRetest `json:"retest"`
		Created bool             `json:"created"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &startOut); err != nil {
		t.Fatal(err)
	}
	if !startOut.Created || startOut.Retest.TargetVersionID != v1.ID || startOut.Retest.TargetVersionLabel != "v1.2-fix" || startOut.Retest.TargetVersionDigest != v1.Digest || startOut.Retest.Automatic {
		t.Fatalf("start response wrong: %+v", startOut)
	}
	initial, _ := env.pg.FindingRetestForConversation(t.Context(), *startOut.Retest.ConversationID)
	if initial == nil || initial.Snapshot == nil {
		t.Fatal("versioned retest has no snapshot")
	}
	var snapshot map[string]any
	if err := json.Unmarshal(initial.Snapshot, &snapshot); err != nil {
		t.Fatal(err)
	}
	targetSnap, _ := snapshot["target_version"].(map[string]any)
	if targetSnap["id"] != v1.ID || targetSnap["label"] != "v1.2-fix" || targetSnap["digest"] != v1.Digest {
		t.Fatalf("snapshot missing target version: %#v", snapshot)
	}
	// Active review is visible to the task session list with its target label.
	if history := taskHistoryBody(env, t, env.taskRow.ID); !strings.Contains(history, "v1.2-fix") {
		t.Fatalf("task history while running missing target label: %s", history)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("provider was not invoked")
	}
	// While running: deleting the target is refused; a duplicate start returns the existing run.
	if w := env.deleteVersion(v1.ID, versionAdmin); w.Code != http.StatusConflict {
		t.Fatalf("delete active target code=%d body=%s", w.Code, w.Body.String())
	}
	dup := retestRequest(env.s.startFindingRetest, http.MethodPost, fid, `{}`)
	if dup.Code != http.StatusOK || !strings.Contains(dup.Body.String(), `"created":false`) {
		t.Fatalf("duplicate while running code=%d body=%s", dup.Code, dup.Body.String())
	}
	close(release)
	waitRetestIdle(t, env.s)

	if calls.Load() != 4 {
		rdebug, _ := env.pg.FindingRetestForConversation(context.Background(), *startOut.Retest.ConversationID)
		t.Fatalf("expected 4 provider calls, got %d status=%s error=%s", calls.Load(), rdebug.Status, rdebug.Error)
	}
	joined := strings.Join(snapshots, "\n")
	for _, needle := range []string{"版本修复核验", "重点核对登录入口", "review_mode", "version_fix", v1.ID, "target_version_label", "v1.2-fix"} {
		if !strings.Contains(joined, needle) && !strings.Contains(strings.ReplaceAll(joined, `\"`, `"`), needle) {
			t.Fatalf("conversation never observed %q", needle)
		}
	}
	// n=3 request contains the tool result of get_finding_version_changes.
	if len(snapshots) < 3 || !strings.Contains(strings.ReplaceAll(snapshots[2], `\"`, `"`), "changed_total") {
		t.Fatalf("diff tool result did not reach model: %v", snapshots)
	}
	rows, _ := env.pg.ListFindingRetests(fid)
	if len(rows) != 1 || rows[0].Status != "completed" || rows[0].Verdict != db.VerdictFixed || rows[0].TargetVersionLabel != "v1.2-fix" || rows[0].Summary == "" || rows[0].Evidence == "" {
		t.Fatalf("versioned conversation did not seal result: %+v", rows)
	}
	f, _ := env.pg.GetFinding(fid)
	if f.Status != db.FindingFixed || f.FixedVersionLabel != "v1.2-fix" || f.FixedVersionID != v1.ID || f.FixedVersionDigest != v1.Digest {
		t.Fatalf("versioned conversation did not mark fixed: %+v", f)
	}

	// Completed review no longer blocks deletion. Purging source keeps history/label and triage.
	if w := env.deleteVersion(v1.ID, versionAdmin); w.Code != http.StatusOK {
		t.Fatalf("delete completed version code=%d body=%s", w.Code, w.Body.String())
	}
	rows, _ = env.pg.ListFindingRetests(fid)
	if len(rows) != 1 || !rows[0].TargetVersionPurged || rows[0].TargetVersionID != v1.ID || rows[0].TargetVersionLabel != "v1.2-fix" || rows[0].Verdict != db.VerdictFixed {
		t.Fatalf("history lost after purge: %+v", rows[0])
	}
	f, _ = env.pg.GetFinding(fid)
	if f.Status != db.FindingFixed || f.FixedVersionLabel != "v1.2-fix" || f.FixedVersionDigest != v1.Digest {
		t.Fatalf("purging source erased finding annotation: %+v", f)
	}
	// Follow-up context still opens and honestly reports unavailable source; diff tool refuses.
	follow := toolResultMap(t, callRetestCoreTool(t, env.s, "get_finding_retest_context", *rows[0].ConversationID, `{}`))
	if _, hasRoot := follow["source_root"]; hasRoot {
		t.Fatalf("purged version still exposes source_root: %#v", follow)
	}
	followTarget, _ := follow["target_version"].(map[string]any)
	if followTarget["source_available"] != false || followTarget["source_purged"] != true {
		t.Fatalf("purged target flags wrong: %#v", followTarget)
	}
	if res := callRetestCoreTool(t, env.s, "get_finding_version_changes", *rows[0].ConversationID, `{}`); !res.IsError || !strings.Contains(toolResultText(res), "源码已清理") {
		t.Fatalf("diff tool should refuse purged version: %+v", res.Content)
	}
	// A deleted version cannot be chosen for a new review.
	if w := retestRequest(env.s.startFindingRetest, http.MethodPost, fid, body); w.Code != http.StatusNotFound {
		t.Fatalf("start on purged version code=%d body=%s", w.Code, w.Body.String())
	}
	// Unknown and malformed version ids are rejected without creating a row.
	for _, bad := range []string{`{"version_id":"ver_ffffffffffffffff"}`, `{"version_id":"../../etc/passwd"}`} {
		if w := retestRequest(env.s.startFindingRetest, http.MethodPost, fid, bad); w.Code != http.StatusNotFound {
			t.Fatalf("invalid version id %s code=%d body=%s", bad, w.Code, w.Body.String())
		}
	}
}

func taskHistoryBody(env *versionTestEnv, t *testing.T, taskID int64) string {
	t.Helper()
	w := versionHandlerRequest(env.s.listTaskFindingRetests, http.MethodGet, strconv.FormatInt(taskID, 10), "", "", nil, versionAdmin)
	if w.Code != http.StatusOK {
		t.Fatalf("task history code=%d body=%s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

func TestVersionReviewMigrationsAndToolSchema(t *testing.T) {
	env := newVersionTestEnv(t)
	// 1) Old DB constraint only knows baseline + legacy verdicts. Reopening must widen it.
	if _, err := env.pg.Exec(`ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_verdict_check`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_verdict_check CHECK (verdict IN ('','confirmed','refuted','inconclusive','reproduced','fixed'))`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key='finding_retests_version_verdicts_v1'`); err != nil {
		t.Fatal(err)
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("reopen db for migration: %v", err)
	}
	_ = reopened.Close()
	var def string
	if err := env.pg.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='finding_retests_verdict_check'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	for _, verdict := range []string{"still_vulnerable", "partial", "fixed", "confirmed", "reproduced"} {
		if !strings.Contains(def, "'"+verdict+"'") {
			t.Fatalf("constraint after migration missing %s: %s", verdict, def)
		}
	}
	// 2) Old persisted tool schema/description (already seeded once) gets upgraded without losing other fields.
	const toolKey = "record_finding_retest_result"
	const oldDesc = "为当前复核会话保存唯一结论；原漏洞证据与报告正文保持不变。会话成功结束且结论为 confirmed 时（旧系统描述）。"
	if _, err := env.pg.Exec(`UPDATE tools SET
		schema=jsonb_set(schema, ARRAY['properties','verdict','enum'], '["confirmed","refuted","inconclusive"]'::jsonb, true),
		description=$1 WHERE key=$2 AND system`, oldDesc, toolKey); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key='retester.version_review_tools_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateRetesterVersionTools(); err != nil {
		t.Fatalf("migrate version tools: %v", err)
	}
	row, err := env.pg.GetTool(toolKey)
	if err != nil || row == nil {
		t.Fatalf("get migrated tool: %+v %v", row, err)
	}
	var schema struct {
		Properties map[string]struct {
			Enum []string `json:"enum"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(row.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	gotEnum := strings.Join(schema.Properties["verdict"].Enum, ",")
	wantEnum := "confirmed,refuted,inconclusive,fixed,still_vulnerable,partial"
	if gotEnum != wantEnum {
		t.Fatalf("migrated verdict enum=%q want=%q", gotEnum, wantEnum)
	}
	if !strings.Contains(row.Description, "版本修复核验") || strings.Contains(row.Description, "旧系统描述") {
		t.Fatalf("system tool description was not upgraded: %.120q", row.Description)
	}
	if got := row.Agents; len(got) == 0 || !strings.Contains(strings.Join(got, ","), db.FindingRetestAgentKey) {
		t.Fatalf("tool migration dropped retester binding: %v", got)
	}
	if fresh, _ := env.pg.GetTool("get_finding_version_changes"); fresh == nil || !fresh.Enabled || !strings.Contains(strings.Join(fresh.Agents, ","), db.FindingRetestAgentKey) {
		t.Fatalf("new version diff tool not seeded/bound: %+v", fresh)
	}
	// Existing installs already seeded the no-argument diff tool. The pagination
	// migration must replace its persisted schema/description without losing the
	// retester binding, while a user-edited description stays untouched.
	const diffTool = "get_finding_version_changes"
	if _, err := env.pg.Exec(`UPDATE tools SET schema='{"type":"object","properties":{}}'::jsonb, description=$1 WHERE key=$2 AND system`,
		legacyVersionDiffToolDescription, diffTool); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingVersionDiffPaginationMigrated); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateVersionDiffPaginationTool(); err != nil {
		t.Fatalf("migrate version diff pagination: %v", err)
	}
	migratedDiff, err := env.pg.GetTool(diffTool)
	if err != nil || migratedDiff == nil {
		t.Fatalf("get migrated diff tool: %+v %v", migratedDiff, err)
	}
	var diffSchema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(migratedDiff.Schema, &diffSchema); err != nil {
		t.Fatal(err)
	}
	if _, ok := diffSchema.Properties["offset"]; !ok {
		t.Fatalf("migrated diff tool schema lacks offset: %s", migratedDiff.Schema)
	}
	if _, ok := diffSchema.Properties["limit"]; !ok || !strings.Contains(migratedDiff.Description, "next_offset") || !strings.Contains(strings.Join(migratedDiff.Agents, ","), db.FindingRetestAgentKey) {
		t.Fatalf("migrated diff tool mismatch: %+v", migratedDiff)
	}
	const customDiffDesc = "用户自定义的版本差异工具说明"
	if _, err := env.pg.Exec(`UPDATE tools SET description=$1 WHERE key=$2 AND system`, customDiffDesc, diffTool); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingVersionDiffPaginationMigrated); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateVersionDiffPaginationTool(); err != nil {
		t.Fatal(err)
	}
	if kept, _ := env.pg.GetTool(diffTool); kept == nil || kept.Description != customDiffDesc {
		t.Fatalf("diff pagination migration overwrote custom description: %+v", kept)
	}
	// 3) Prompt migration upgrades only unedited system prompts and never user edits.
	a, err := env.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil {
		t.Fatalf("retester missing: %v", err)
	}
	t.Cleanup(func() {
		_, _ = env.pg.SavePrompt(a.ID, agent.RetesterDefaultPrompt, "test restore", "system")
	})
	if _, err := env.pg.SavePrompt(a.ID, "旧版静态复核系统提示词", "simulate old system prompt", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key='retester.versions_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateRetesterPromptVersions(); err != nil {
		t.Fatal(err)
	}
	if got, _ := env.pg.CurrentPrompt(a.ID); got != agent.RetesterDefaultPrompt {
		t.Fatalf("system-owned prompt was not upgraded to v3: %.80q", got)
	}
	if _, err := env.pg.SavePrompt(a.ID, "旧版 v3：未提及差异分页", "simulate previous system prompt", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingRetesterDiffPaginationPromptMigrated); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateRetesterPromptDiffPagination(); err != nil {
		t.Fatal(err)
	}
	if got, _ := env.pg.CurrentPrompt(a.ID); got != agent.RetesterDefaultPrompt {
		t.Fatalf("system-owned prompt was not upgraded with diff pagination contract: %.80q", got)
	}
	const custom = "我自己的复核提示词（不包含版本说明）"
	if _, err := env.pg.SavePrompt(a.ID, custom, "user edit", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key='retester.versions_v1'`); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateRetesterPromptVersions(); err != nil {
		t.Fatal(err)
	}
	if got, _ := env.pg.CurrentPrompt(a.ID); got != custom {
		t.Fatalf("prompt migration overwrote user-edited prompt: %q", got)
	}
	if _, err := env.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingRetesterDiffPaginationPromptMigrated); err != nil {
		t.Fatal(err)
	}
	if err := env.s.migrateRetesterPromptDiffPagination(); err != nil {
		t.Fatal(err)
	}
	if got, _ := env.pg.CurrentPrompt(a.ID); got != custom {
		t.Fatalf("diff pagination prompt migration overwrote user-edited prompt: %q", got)
	}
}

// The task archive/restore snapshot enumerates task-owned tables explicitly.
// Version rows and findings.fixed_version_id must travel together, otherwise a
// restored "fixed at version X" finding either loses its annotation or violates
// the FK. The archive package moves tasks/<id>/ (including versions/) as files;
// this test covers the PostgreSQL half of the round trip at the DB boundary.
func TestTaskVersionArchiveRoundTripPreservesVersionAnnotation(t *testing.T) {
	env := newVersionTestEnv(t)
	// These accounting tables are optional at schema level and normally created by
	// NewManager; the lightweight fixture initializes them before snapshotting.
	if err := env.pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := env.pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	v1, w := env.uploadVersion("v1.2-fix", map[string]string{
		"src/app.go": "package app\n\nfunc Login() {}\n",
	})
	if v1 == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body.String())
	}
	fid := env.addFinding(t, db.FindingConfirmed)
	r, conv := env.startVersionReview(fid, v1.ID)
	if res := env.recordVersionVerdict(conv.ID, db.VerdictFixed); res.IsError {
		t.Fatalf("record fixed: %s", toolResultText(res))
	}
	if err := env.pg.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	// Add a second, already-purged version tombstone: it must round-trip too, so
	// historical labels and source_purged remain accurate.
	v2, w := env.uploadVersion("v1.1-old", map[string]string{"src/app.go": "package app\n// old\n"})
	if v2 == nil {
		t.Fatalf("upload old: %d %s", w.Code, w.Body.String())
	}
	if w := env.deleteVersion(v2.ID, versionAdmin); w.Code != http.StatusOK {
		t.Fatalf("delete old: %d %s", w.Code, w.Body.String())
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
	if err != nil || job == nil || job.ID != queued.ID || job.State != db.Archiving {
		t.Fatalf("claim archive: job=%+v err=%v", job, err)
	}
	snapshot, err := env.pg.SnapshotTaskArchive(tid)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snapshot.FormatVersion != db.TaskArchiveFormatVersion || snapshot.FormatVersion < 4 {
		t.Fatalf("archive format version=%d", snapshot.FormatVersion)
	}
	var versionRows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["task_versions"], &versionRows); err != nil {
		t.Fatalf("snapshot lacks task_versions: %v raw=%s", err, snapshot.Tables["task_versions"])
	}
	if len(versionRows) != 2 || snapshot.DataCounts["task_versions"] != 2 {
		t.Fatalf("snapshot task_versions rows=%d count=%d", len(versionRows), snapshot.DataCounts["task_versions"])
	}
	// Review history belongs to the archived finding and must travel with it.
	var reviewRows []map[string]any
	if err := json.Unmarshal(snapshot.Tables["finding_retests"], &reviewRows); err != nil {
		t.Fatalf("snapshot lacks finding_retests: %v raw=%s", err, snapshot.Tables["finding_retests"])
	}
	if len(reviewRows) != 1 || snapshot.DataCounts["finding_retests"] != 1 {
		t.Fatalf("snapshot finding_retests rows=%d count=%d", len(reviewRows), snapshot.DataCounts["finding_retests"])
	}
	// Simulate the archive worker's verified package metadata; DB completion is
	// the transaction that moves task-owned rows into the package boundary.
	if err := env.pg.CompleteTaskArchive(job.ID, snapshot, "test-archive", strings.Repeat("0", 64), 1, 1); err != nil {
		t.Fatalf("complete archive: %v", err)
	}
	if hot, _ := env.pg.GetFinding(fid); hot != nil {
		t.Fatal("archived finding still in hot tables")
	}
	var hotVersions int
	if err := env.pg.QueryRow(`SELECT count(*) FROM task_versions WHERE task_id=$1`, tid).Scan(&hotVersions); err != nil || hotVersions != 0 {
		t.Fatalf("archived task still owns hot version rows: %d %v", hotVersions, err)
	}
	var hotRetests int
	if err := env.pg.QueryRow(`SELECT count(*) FROM finding_retests WHERE finding_id=$1`, fid).Scan(&hotRetests); err != nil || hotRetests != 0 {
		t.Fatalf("archived task still owns hot review rows: %d %v", hotRetests, err)
	}
	if _, err := env.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatalf("queue restore: %v", err)
	}
	restoring, err := env.pg.ClaimTaskArchiveJob(ctx)
	if err != nil || restoring == nil || restoring.ID != job.ID || restoring.State != db.Restoring {
		t.Fatalf("claim restore: job=%+v err=%v", restoring, err)
	}
	if _, err := env.pg.RestoreTaskArchive(job.ID, snapshot, 0); err != nil {
		t.Fatalf("restore archive: %v", err)
	}
	restored, err := env.pg.GetFinding(fid)
	if err != nil || restored == nil {
		t.Fatalf("restored finding missing: %+v err=%v", restored, err)
	}
	if restored.Status != db.FindingFixed || restored.FixedVersionID != v1.ID || restored.FixedVersionLabel != "v1.2-fix" || restored.FixedVersionDigest != v1.Digest {
		t.Fatalf("fixed@version annotation lost across archive: %+v", restored)
	}
	restoredReviews, err := env.pg.ListFindingRetests(fid)
	if err != nil || len(restoredReviews) != 1 {
		t.Fatalf("version review history lost across archive: rows=%+v err=%v", restoredReviews, err)
	}
	rr := restoredReviews[0]
	if rr.ID != r.ID || rr.Status != "completed" || rr.Verdict != db.VerdictFixed || rr.TargetVersionID != v1.ID || rr.TargetVersionLabel != "v1.2-fix" || rr.TargetVersionDigest != v1.Digest || rr.ConversationID == nil || *rr.ConversationID != conv.ID || rr.Summary == "" || rr.Evidence == "" {
		t.Fatalf("restored version review metadata mismatch: %+v", rr)
	}
	active, err := env.pg.GetTaskVersion(ctx, tid, v1.ID)
	if err != nil || active == nil || active.Label != "v1.2-fix" || active.SourcePurged {
		t.Fatalf("active version not restored: %+v err=%v", active, err)
	}
	var tombstoneCount int
	if err := env.pg.QueryRow(`SELECT count(*) FROM task_versions WHERE id=$1 AND task_id=$2 AND deleted_at IS NOT NULL AND source_purged`, v2.ID, tid).Scan(&tombstoneCount); err != nil || tombstoneCount != 1 {
		t.Fatalf("purged version tombstone not restored: count=%d err=%v", tombstoneCount, err)
	}
	// The candidate directory is still present for the live task after a DB-level
	// restore (the server worker installs the archived files alongside this call).
	if _, err := os.Stat(filepath.Join(env.versionSourcePath(v1.ID), "src/app.go")); err != nil {
		t.Fatalf("restored active version source missing: %v", err)
	}
}
