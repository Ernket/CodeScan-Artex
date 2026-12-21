package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sidequestion"
)

// 权限回归测试：覆盖 F1–F8 修复后的真实授权边界。
// 非数据库测试可直接运行；数据库测试在未配置 ARTEX_PG_DSN 时按仓库惯例跳过。

func permRegServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	dataDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, dataDir, dataDir, dataDir)
	return s, s.Handler()
}

func permRegDept(t *testing.T, m *Manager, name string) *db.Department {
	t.Helper()
	d, err := m.pg.Departments().CreateDepartment(name, "")
	if err != nil {
		t.Fatalf("CreateDepartment: %v", err)
	}
	return d
}

func permRegUser(t *testing.T, m *Manager, name string, deptID int64, role string) *db.User {
	t.Helper()
	var ms []db.DepartmentMembership
	if deptID > 0 {
		ms = []db.DepartmentMembership{{DepartmentID: deptID, Role: role}}
	}
	u, err := m.pg.Users().CreateUser(name, "", "x", false, ms)
	if err != nil {
		t.Fatalf("CreateUser %s: %v", name, err)
	}
	return u
}

func permRegToken(t *testing.T, s *Server, u *db.User) string {
	t.Helper()
	tok, err := signJWT(s.jwtKey, u)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	return tok
}

func permRegDo(t *testing.T, h http.Handler, tok, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body == nil {
		rd = bytes.NewReader(nil)
	} else if raw, ok := body.([]byte); ok {
		rd = bytes.NewReader(raw)
	} else {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func permRegMultipart(t *testing.T, h http.Handler, tok, path, filename, content string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte(content))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func permRegUpload(t *testing.T, s *Server, owner *db.User, tag string) string {
	t.Helper()
	uploadID := fmt.Sprintf("perm-%s-%d", tag, time.Now().UnixNano())
	srcDir := filepath.Join(s.m.dir, uploadDirName, uploadID, "source")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.TaskUploads().CreateTaskUpload(db.NewTaskUpload{
		ID: uploadID, Filename: tag + ".zip", SourcePath: srcDir, FileCount: 1, TotalBytes: 24,
		CreatedBy: &owner.ID, Origin: "upload", State: db.UploadStateReady,
	}); err != nil {
		t.Fatalf("CreateTaskUpload: %v", err)
	}
	return uploadID
}

// 路由层对话写守卫：纯访客对所有会话写方法一律 403；正常 owner 放行到 handler。
func TestPermissionGuardBlocksVisitorConversationWrites(t *testing.T) {
	depA := int64(1)
	task := &Task{ID: "7", DepartmentID: &depA}
	s := &Server{m: &Manager{tasks: map[string]*Task{"7": task}}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := s.guardAdminAreas(s.guardTaskAccess(next))
	visitor := &db.User{
		ID: 4, Username: "perm-visitor", Enabled: true,
		Departments: []db.UserDepartment{{DepartmentID: depA, Role: db.DeptRoleVisitor}},
	}
	owner := &db.User{
		ID: 5, Username: "perm-owner", Enabled: true,
		Departments: []db.UserDepartment{{DepartmentID: depA, Role: db.DeptRoleOwner}},
	}
	writes := []struct{ method, path string }{
		{"POST", "/api/chat"},
		{"POST", "/api/conversations"},
		{"PATCH", "/api/conversations/1"},
		{"PATCH", "/api/conversations/1/profile"},
		{"DELETE", "/api/conversations/1"},
		{"POST", "/api/conversations/delete/batch"},
		{"POST", "/api/conversations/1/stop"},
		{"POST", "/api/conversations/1/messages"},
		{"POST", "/api/conversations/1/side-questions"},
		{"DELETE", "/api/conversations/1/side-questions"},
	}
	for _, tc := range writes {
		if w := callAs(t, visitor, h.ServeHTTP, tc.method, tc.path, "{}"); w.Code != http.StatusForbidden {
			t.Errorf("visitor %s %s = %d, want 403 (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		if w := callAs(t, owner, h.ServeHTTP, tc.method, tc.path, "{}"); w.Code != http.StatusOK {
			t.Errorf("owner %s %s = %d, want guard pass 200 (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

// F1: 上传按 scope 分流鉴权，拒绝时不得创建目录；合法 owner 的上传保持可用。
func TestPermissionChatUploadEnforced(t *testing.T) {
	s, h := permRegServer(t)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := permRegDept(t, s.m, "perm-f1-a-"+stamp)
	deptB := permRegDept(t, s.m, "perm-f1-b-"+stamp)
	ownerA := permRegUser(t, s.m, "perm-f1-ownera-"+stamp, deptA.ID, db.DeptRoleOwner)
	ownerB := permRegUser(t, s.m, "perm-f1-ownerb-"+stamp, deptB.ID, db.DeptRoleOwner)
	visitorA := permRegUser(t, s.m, "perm-f1-visitora-"+stamp, deptA.ID, db.DeptRoleVisitor)
	victim, err := s.m.CreateTaskWithOptions("perm-f1-victim", "goal", db.TaskCreateOptions{DepartmentID: &deptA.ID, CreatedBy: &ownerA.ID})
	if err != nil {
		t.Fatal(err)
	}
	tokVisitorA := permRegToken(t, s, visitorA)
	tokOwnerA := permRegToken(t, s, ownerA)
	tokOwnerB := permRegToken(t, s, ownerB)

	// 基线：同一访客的普通任务写仍被任务守卫 403。
	if rec := permRegDo(t, h, tokVisitorA, http.MethodPost, "/api/tasks/"+victim.ID+"/control", map[string]string{"action": "pause"}); rec.Code != http.StatusForbidden {
		t.Fatalf("baseline visitor task control = %d, want 403", rec.Code)
	}
	denied := []struct {
		name, tok, scope, id string
		want                 int
	}{
		{"visitor-task", tokVisitorA, "task", victim.ID, http.StatusForbidden},
		{"foreign-owner-task", tokOwnerB, "task", victim.ID, http.StatusNotFound},
		{"visitor-session", tokVisitorA, "session", "conv-1", http.StatusForbidden},
		{"visitor-staging", tokVisitorA, "staging", "perm-draft", http.StatusForbidden},
	}
	for _, tc := range denied {
		rec := permRegMultipart(t, h, tc.tok, "/api/chat/upload?scope="+tc.scope+"&id="+tc.id, "denied.txt", "must-not-land")
		if rec.Code != tc.want {
			t.Errorf("%s: got %d want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
	}
	for _, rel := range []string{
		filepath.Join("tasks", victim.ID, "uploads", "denied.txt"),
		filepath.Join("sessions", "conv-1", "uploads", "denied.txt"),
		filepath.Join("drafts", "perm-draft", "uploads", "denied.txt"),
	} {
		if _, err := os.Stat(filepath.Join(s.m.dir, rel)); !os.IsNotExist(err) {
			t.Errorf("denied upload created %s (err=%v)", rel, err)
		}
	}

	// 合法路径：部门 owner 向本部门任务 / 自己可用的会话 / 建任务暂存上传均放行。
	if rec := permRegMultipart(t, h, tokOwnerA, "/api/chat/upload?scope=task&id="+victim.ID, "allowed-task.txt", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("owner task upload = %d %s", rec.Code, rec.Body.String())
	}
	conv, err := s.m.pg.CreateConversation("mainagent", "perm-f1-conv-"+stamp, nil)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := fmt.Sprintf("conv-%d", conv.ID)
	if rec := permRegMultipart(t, h, tokOwnerA, "/api/chat/upload?scope=session&id="+sessionID, "allowed-session.txt", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("owner session upload = %d %s", rec.Code, rec.Body.String())
	}
	if rec := permRegMultipart(t, h, tokOwnerA, "/api/chat/upload?scope=session&id=conv-99999999", "missing.txt", "no"); rec.Code != http.StatusNotFound {
		t.Errorf("missing conversation upload = %d, want 404", rec.Code)
	}
	draftID := "perm-draft-ok-" + stamp
	if rec := permRegMultipart(t, h, tokOwnerA, "/api/chat/upload?scope=staging&id="+draftID, "allowed-staging.txt", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("owner staging upload = %d %s", rec.Code, rec.Body.String())
	}
	for _, rel := range []string{
		filepath.Join("tasks", victim.ID, "uploads", "allowed-task.txt"),
		filepath.Join("sessions", sessionID, "uploads", "allowed-session.txt"),
		filepath.Join("drafts", draftID, "uploads", "allowed-staging.txt"),
	} {
		if _, err := os.Stat(filepath.Join(s.m.dir, rel)); err != nil {
			t.Errorf("allowed upload missing %s: %v", rel, err)
		}
	}
}

// F2: 来源任务必须可见；跨部门 source_task_ids 被拒且不创建子任务，同部门合法继承仍可用。
func TestPermissionSourceInheritanceRequiresVisibility(t *testing.T) {
	s, h := permRegServer(t)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := permRegDept(t, s.m, "perm-f2-a-"+stamp)
	deptB := permRegDept(t, s.m, "perm-f2-b-"+stamp)
	ownerA := permRegUser(t, s.m, "perm-f2-ownera-"+stamp, deptA.ID, db.DeptRoleOwner)
	ownerB := permRegUser(t, s.m, "perm-f2-ownerb-"+stamp, deptB.ID, db.DeptRoleOwner)
	victim, err := s.m.CreateTaskWithOptions("perm-f2-victim-"+stamp, "goal", db.TaskCreateOptions{DepartmentID: &deptA.ID, CreatedBy: &ownerA.ID})
	if err != nil {
		t.Fatal(err)
	}
	tokOwnerA := permRegToken(t, s, ownerA)
	tokOwnerB := permRegToken(t, s, ownerB)
	before := len(s.m.List())
	uploadB := permRegUpload(t, s, ownerB, "b")
	rec := permRegDo(t, h, tokOwnerB, http.MethodPost, "/api/tasks", map[string]any{
		"description": "foreign source child", "goal": "goal", "upload_id": uploadB, "source_task_ids": []string{victim.ID},
	})
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "VICTIM") {
		t.Fatalf("cross-dept source_task_ids = %d %s, want 400 not-exist", rec.Code, rec.Body.String())
	}
	if after := len(s.m.List()); after != before {
		t.Fatalf("rejected source inheritance still created task: %d -> %d", before, after)
	}
	// 合法：部门 A 的 owner 可以继承本部门自己可见的来源任务。
	uploadA := permRegUpload(t, s, ownerA, "a")
	rec = permRegDo(t, h, tokOwnerA, http.MethodPost, "/api/tasks", map[string]any{
		"description": "same-dept source child", "goal": "goal", "upload_id": uploadA, "source_task_ids": []string{victim.ID},
	})
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"source_task_ids":["`+victim.ID+`"]`) {
		t.Fatalf("same-dept source inheritance should succeed: %d %s", rec.Code, rec.Body.String())
	}
	// Agent 工具 spawn_task 同样按当前运行任务的所属账号校验来源任务可见性。
	currentB, err := s.m.CreateTaskWithOptions("perm-f2-agent-current-"+stamp, "goal", db.TaskCreateOptions{DepartmentID: &deptB.ID, CreatedBy: &ownerB.ID})
	if err != nil {
		t.Fatal(err)
	}
	currentBNum, _ := parseTaskID(currentB.ID)
	beforeAgent := len(s.m.List())
	result, err := s.toolSpawnTask().Call(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: currentBNum}),
		json.RawMessage(fmt.Sprintf(`{"description":"agent foreign source","goal":"goal","source_task_ids":["%s"]}`, victim.ID)), nil)
	if err != nil || !strings.Contains(result.Flatten(), "不存在") {
		t.Fatalf("spawn_task foreign source = %v err=%v, want not-exist rejection", result, err)
	}
	if afterAgent := len(s.m.List()); afterAgent != beforeAgent {
		t.Fatalf("spawn_task foreign source still created task: %d -> %d", beforeAgent, afterAgent)
	}
}

// F3: finding 搜索与引用快照按可见范围收敛；资产/企业目录的共享读不受影响。
func TestPermissionFindingMentionsScoped(t *testing.T) {
	s, h := permRegServer(t)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := permRegDept(t, s.m, "perm-f3-a-"+stamp)
	deptB := permRegDept(t, s.m, "perm-f3-b-"+stamp)
	ownerA := permRegUser(t, s.m, "perm-f3-ownera-"+stamp, deptA.ID, db.DeptRoleOwner)
	ownerB := permRegUser(t, s.m, "perm-f3-ownerb-"+stamp, deptB.ID, db.DeptRoleOwner)
	visitorB := permRegUser(t, s.m, "perm-f3-visitorb-"+stamp, deptB.ID, db.DeptRoleVisitor)
	victim, err := s.m.CreateTaskWithOptions("perm-f3-victim", "goal", db.TaskCreateOptions{DepartmentID: &deptA.ID, CreatedBy: &ownerA.ID})
	if err != nil {
		t.Fatal(err)
	}
	victimNum, _ := parseTaskID(victim.ID)
	secretName := "PERM-SECRET-FINDING-" + stamp
	secretReport := "PERM-SECRET-REPORT-" + stamp
	if _, err := victim.Store.AddNode(db.KindFinding, map[string]any{
		"name": secretName, "vulnclass": "perm", "severity": db.SeverityHigh, "summary": "perm secret summary",
	}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	fid, err := s.m.pg.AddFinding(victimNum, 0, "perm", secretName, db.SeverityHigh, "perm secret summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, secretReport, fid); err != nil {
		t.Fatal(err)
	}
	tokVisitorB := permRegToken(t, s, visitorB)
	tokOwnerA := permRegToken(t, s, ownerA)
	tokOwnerB := permRegToken(t, s, ownerB)
	// 部门 B 访客/owner 的 finding 搜索不得看到部门 A 记录。
	for _, tok := range []string{tokVisitorB, tokOwnerB} {
		rec := permRegDo(t, h, tok, http.MethodGet, "/api/chat/mentions?kind=finding&q="+secretName, nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secretName) {
			t.Fatalf("foreign finding leaked via mentions: %d %s", rec.Code, rec.Body.String())
		}
	}
	// 部门 A owner 仍可正常搜索到。
	if rec := permRegDo(t, h, tokOwnerA, http.MethodGet, "/api/chat/mentions?kind=finding&q="+secretName, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), secretName) {
		t.Fatalf("same-dept owner mention search failed: %d %s", rec.Code, rec.Body.String())
	}
	scopeB := db.FindingScope{DepartmentIDs: []int64{deptB.ID}, UserID: ownerB.ID}
	if _, err := composeChatMentionMessage(s.m.pg, fmt.Sprintf("@[漏洞#%d 引用]", fid), scopeB); err == nil {
		t.Fatal("foreign finding snapshot was accepted under department B scope")
	}
	msg, err := composeChatMentionMessage(s.m.pg, fmt.Sprintf("@[漏洞#%d 引用]", fid), db.FindingScope{All: true})
	if err != nil || !strings.Contains(msg, secretReport) {
		t.Fatalf("admin scope mention snapshot failed: err=%v msg=%s", err, msg)
	}
}

// F4: 纯访客所有会话写操作 403 且不落库；owner 仍可正常使用会话。
func TestPermissionConversationWritesRequireChatRole(t *testing.T) {
	s, h := permRegServer(t)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := permRegDept(t, s.m, "perm-f4-a-"+stamp)
	deptB := permRegDept(t, s.m, "perm-f4-b-"+stamp)
	_ = deptA
	ownerB := permRegUser(t, s.m, "perm-f4-ownerb-"+stamp, deptB.ID, db.DeptRoleOwner)
	visitorB := permRegUser(t, s.m, "perm-f4-visitorb-"+stamp, deptB.ID, db.DeptRoleVisitor)
	tokVisitor := permRegToken(t, s, visitorB)
	tokOwner := permRegToken(t, s, ownerB)
	conv, err := s.m.pg.CreateConversation("mainagent", "perm-victim-conv", nil)
	if err != nil {
		t.Fatal(err)
	}
	beforeCount, err := s.m.pg.ListConversations()
	if err != nil {
		t.Fatal(err)
	}
	writes := []struct {
		name, method, path string
		body               any
	}{
		{"create", http.MethodPost, "/api/conversations", map[string]any{"agent_key": "mainagent", "title": "visitor-created"}},
		{"rename", http.MethodPatch, fmt.Sprintf("/api/conversations/%d", conv.ID), map[string]any{"title": "hacked", "pinned": true}},
		{"profile", http.MethodPatch, fmt.Sprintf("/api/conversations/%d/profile", conv.ID), map[string]any{"llm_profile_id": nil}},
		{"stop", http.MethodPost, fmt.Sprintf("/api/conversations/%d/stop", conv.ID), nil},
		{"side-create", http.MethodPost, fmt.Sprintf("/api/conversations/%d/side-questions", conv.ID), map[string]any{"question": "q", "client_request_id": "perm-c1"}},
		{"side-clear", http.MethodDelete, fmt.Sprintf("/api/conversations/%d/side-questions", conv.ID), nil},
		{"batch-delete", http.MethodPost, "/api/conversations/delete/batch", map[string]any{"ids": []int64{conv.ID}}},
		{"delete", http.MethodDelete, fmt.Sprintf("/api/conversations/%d", conv.ID), nil},
		{"messages", http.MethodPost, fmt.Sprintf("/api/conversations/%d/messages", conv.ID), map[string]any{"message": "hi"}},
	}
	for _, tc := range writes {
		rec := permRegDo(t, h, tokVisitor, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("visitor %s %s %s = %d, want 403 (%s)", tc.name, tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	afterCount, _ := s.m.pg.ListConversations()
	got, _ := s.m.pg.GetConversation(conv.ID)
	if len(afterCount) != len(beforeCount) || got == nil || got.Title != "perm-victim-conv" || got.Pinned {
		t.Fatalf("visitor write mutated conversations: before=%d after=%d conv=%+v", len(beforeCount), len(afterCount), got)
	}
	// owner 仍可创建/改名/删除会话；旁问 POST 到达业务前置条件（无快照 409）而不是 403。
	rec := permRegDo(t, h, tokOwner, http.MethodPost, "/api/conversations", map[string]any{"agent_key": "mainagent", "title": "owner-created"})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner create conversation = %d %s", rec.Code, rec.Body.String())
	}
	var created db.Conversation
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if rec := permRegDo(t, h, tokOwner, http.MethodPatch, fmt.Sprintf("/api/conversations/%d", conv.ID), map[string]any{"title": "owner-renamed"}); rec.Code != http.StatusOK {
		t.Fatalf("owner rename conversation = %d %s", rec.Code, rec.Body.String())
	}
	if rec := permRegDo(t, h, tokOwner, http.MethodPost, fmt.Sprintf("/api/conversations/%d/side-questions", conv.ID), map[string]any{"question": "owner q", "client_request_id": "perm-c2"}); rec.Code != http.StatusConflict {
		t.Fatalf("owner side-question without snapshot = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	if rec := permRegDo(t, h, tokOwner, http.MethodDelete, fmt.Sprintf("/api/conversations/%d", created.ID), nil); rec.Code != http.StatusOK {
		t.Fatalf("owner delete conversation = %d %s", rec.Code, rec.Body.String())
	}
}

// F5 + F6: 主会话新建需要任务写权限；全局旁问事件/取消按父任务可见性与写权限收敛。
func TestPermissionMainSessionAndSideQuestionAuthz(t *testing.T) {
	s, h := permRegServer(t)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := permRegDept(t, s.m, "perm-f56-a-"+stamp)
	deptB := permRegDept(t, s.m, "perm-f56-b-"+stamp)
	ownerA := permRegUser(t, s.m, "perm-f56-ownera-"+stamp, deptA.ID, db.DeptRoleOwner)
	ownerB := permRegUser(t, s.m, "perm-f56-ownerb-"+stamp, deptB.ID, db.DeptRoleOwner)
	visitorA := permRegUser(t, s.m, "perm-f56-visitora-"+stamp, deptA.ID, db.DeptRoleVisitor)
	visitorB := permRegUser(t, s.m, "perm-f56-visitorb-"+stamp, deptB.ID, db.DeptRoleVisitor)
	victim, err := s.m.CreateTaskWithOptions("perm-f56-victim", "goal", db.TaskCreateOptions{DepartmentID: &deptA.ID, CreatedBy: &ownerA.ID})
	if err != nil {
		t.Fatal(err)
	}
	tokOwnerA, tokOwnerB := permRegToken(t, s, ownerA), permRegToken(t, s, ownerB)
	tokVisitorA, tokVisitorB := permRegToken(t, s, visitorA), permRegToken(t, s, visitorB)

	// F5: 只读访客 403 且分段不变；owner 200 且分段递增。
	if rec := permRegDo(t, h, tokVisitorA, http.MethodPost, "/api/exploration/main-session/new?task="+victim.ID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("visitor new main session = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	if seg, _ := victim.Store.CurrentMainSeg(); seg != 0 {
		t.Fatalf("visitor mutated main segment to %d", seg)
	}
	if rec := permRegDo(t, h, tokOwnerA, http.MethodPost, "/api/exploration/main-session/new?task="+victim.ID, nil); rec.Code != http.StatusOK {
		t.Fatalf("owner new main session = %d (%s)", rec.Code, rec.Body.String())
	}
	if seg, _ := victim.Store.CurrentMainSeg(); seg != 1 {
		t.Fatalf("owner main session segment = %d, want 1", seg)
	}

	// F6: 构造部门 A 任务的已完成旁问请求。
	victimNum, _ := parseTaskID(victim.ID)
	sessionKey := fmt.Sprintf("task-%d-exp-%d-main", victimNum, victim.ExpID)
	if _, err := s.m.pg.Exec(`INSERT INTO side_question_sessions(session_key,task_id,exploration_id,run_id,version,snapshot) VALUES($1,$2,$3,1,1,'{}'::jsonb)`, sessionKey, victimNum, victim.ExpID); err != nil {
		t.Fatalf("insert side session: %v", err)
	}
	reqID := "perm-side-events-" + stamp
	if _, err := s.m.pg.Exec(`INSERT INTO side_question_requests(id,session_key,generation,client_id,question,answer,status,model,snapshot_at) VALUES($1,$2,0,'perm-c1','PERM-SECRET-Q','PERM-SECRET-A','completed','{}'::jsonb,now())`, reqID, sessionKey); err != nil {
		t.Fatalf("insert side request: %v", err)
	}
	for _, tok := range []string{tokOwnerB, tokVisitorB} {
		if rec := permRegDo(t, h, tok, http.MethodGet, "/api/side-questions/"+reqID+"/events", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("foreign side events = %d, want 404 (%s)", rec.Code, rec.Body.String())
		}
	}
	if rec := permRegDo(t, h, tokVisitorA, http.MethodGet, "/api/side-questions/"+reqID+"/events", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PERM-SECRET-A") {
		t.Fatalf("same-dept visitor read side events = %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := permRegDo(t, h, tokVisitorA, http.MethodPost, "/api/side-questions/"+reqID+"/cancel", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("same-dept visitor cancel side = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	// 运行中请求：ownerA 可取消，且 run 的 cancel 句柄被调用。
	cancelID := "perm-side-cancel-" + stamp
	if _, err := s.m.pg.Exec(`INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at) VALUES($1,$2,0,'perm-c2','running q','running','{}'::jsonb,now())`, cancelID, sessionKey); err != nil {
		t.Fatalf("insert running side request: %v", err)
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	s.side.mu.Lock()
	s.side.runs[cancelID] = sideRun{
		key: sessionKey, parent: sidequestion.Parent{TaskID: victimNum, ExplorationID: victim.ExpID},
		cancel: runCancel, done: make(chan struct{}),
	}
	s.side.mu.Unlock()
	if rec := permRegDo(t, h, tokOwnerA, http.MethodPost, "/api/side-questions/"+cancelID+"/cancel", nil); rec.Code != http.StatusOK || runCtx.Err() == nil {
		t.Fatalf("owner cancel side = %d err=%v (%s)", rec.Code, runCtx.Err(), rec.Body.String())
	}
}

// F7 + F8: 活动流与 token/usage 聚合只覆盖当前账号可见任务；管理员保持全局视图。
func TestPermissionRecentActivityAndUsageScoped(t *testing.T) {
	s, h := permRegServer(t)
	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	deptA := permRegDept(t, s.m, "perm-f78-a-"+stamp)
	deptB := permRegDept(t, s.m, "perm-f78-b-"+stamp)
	ownerA := permRegUser(t, s.m, "perm-f78-ownera-"+stamp, deptA.ID, db.DeptRoleOwner)
	ownerB := permRegUser(t, s.m, "perm-f78-ownerb-"+stamp, deptB.ID, db.DeptRoleOwner)
	visitorB := permRegUser(t, s.m, "perm-f78-visitorb-"+stamp, deptB.ID, db.DeptRoleVisitor)
	taskA, err := s.m.CreateTaskWithOptions("PERM-SECRET-TASK-A-"+stamp, "goal", db.TaskCreateOptions{DepartmentID: &deptA.ID, CreatedBy: &ownerA.ID})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := s.m.CreateTaskWithOptions("PERM-VISIBLE-TASK-B-"+stamp, "goal", db.TaskCreateOptions{DepartmentID: &deptB.ID, CreatedBy: &ownerB.ID})
	if err != nil {
		t.Fatal(err)
	}
	actA, err := taskA.Store.AppendActivity(db.Activity{Worker: "worker", Kind: "tool_use", Tool: "Bash", Summary: "PERM-SECRET-ACTIVITY-A-" + stamp})
	if err != nil {
		t.Fatal(err)
	}
	actB, err := taskB.Store.AppendActivity(db.Activity{Worker: "worker", Kind: "tool_use", Tool: "Bash", Summary: "PERM-VISIBLE-ACTIVITY-B-" + stamp})
	if err != nil {
		t.Fatal(err)
	}
	_ = actA
	_ = actB
	tokVisitorB, tokOwnerA, tokOwnerB := permRegToken(t, s, visitorB), permRegToken(t, s, ownerA), permRegToken(t, s, ownerB)
	tokAdmin := testAdminToken(t, s)

	// F7 活动流：部门 B 访客/owner 只见 B；部门 A owner 只见 A；管理员都见。
	for _, tok := range []string{tokVisitorB, tokOwnerB} {
		rec := permRegDo(t, h, tok, http.MethodGet, "/api/exploration/activity/recent?limit=100", nil)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "PERM-SECRET-ACTIVITY-A-"+stamp) || strings.Contains(rec.Body.String(), "PERM-SECRET-TASK-A-"+stamp) {
			t.Fatalf("recent activity leaked deptA to deptB: %d %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "PERM-VISIBLE-ACTIVITY-B-"+stamp) {
			t.Fatalf("recent activity omitted own dept B activity: %s", rec.Body.String())
		}
	}
	if rec := permRegDo(t, h, tokOwnerA, http.MethodGet, "/api/exploration/activity/recent?limit=100", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PERM-SECRET-ACTIVITY-A-"+stamp) || strings.Contains(rec.Body.String(), "PERM-VISIBLE-ACTIVITY-B-"+stamp) {
		t.Fatalf("deptA recent activity scope wrong: %d %s", rec.Code, rec.Body.String())
	}
	if rec := permRegDo(t, h, tokAdmin, http.MethodGet, "/api/exploration/activity/recent?limit=100", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PERM-SECRET-ACTIVITY-A-"+stamp) || !strings.Contains(rec.Body.String(), "PERM-VISIBLE-ACTIVITY-B-"+stamp) {
		t.Fatalf("admin recent activity should include both tasks: %d %s", rec.Code, rec.Body.String())
	}

	// F8 token daily：给两个任务各写一条 result 活动并放到不同日期，普通账号只汇总可见任务。
	inA, outA, inB, outB := 9001, 1, 101, 2
	resA, err := taskA.Store.AppendActivity(db.Activity{Worker: "worker", Kind: "result", Summary: "result A", InputTokens: &inA, OutputTokens: &outA})
	if err != nil {
		t.Fatal(err)
	}
	resB, err := taskB.Store.AppendActivity(db.Activity{Worker: "worker", Kind: "result", Summary: "result B", InputTokens: &inB, OutputTokens: &outB})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE activity SET created_at=now()-interval '2 days' WHERE id=$1`, resA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE activity SET created_at=now()-interval '1 day' WHERE id=$1`, resB); err != nil {
		t.Fatal(err)
	}
	sumDailyTokens := func(body []byte) int {
		var buckets []db.DailyTokenBucket
		if err := json.Unmarshal(body, &buckets); err != nil {
			t.Fatalf("decode token daily: %v %s", err, string(body))
		}
		total := 0
		for _, b := range buckets {
			total += b.InputTokens
		}
		return total
	}
	for _, tok := range []string{tokVisitorB, tokOwnerB} {
		rec := permRegDo(t, h, tok, http.MethodGet, "/api/tokens/daily?days=30", nil)
		if rec.Code != http.StatusOK || sumDailyTokens(rec.Body.Bytes()) != 101 {
			t.Fatalf("deptB token daily should only sum visible task (101): %d %s", rec.Code, rec.Body.String())
		}
	}
	if rec := permRegDo(t, h, tokOwnerA, http.MethodGet, "/api/tokens/daily?days=30", nil); rec.Code != http.StatusOK || sumDailyTokens(rec.Body.Bytes()) != 9001 {
		t.Fatalf("deptA token daily should only sum visible task (9001): %d %s", rec.Code, rec.Body.String())
	}
	if rec := permRegDo(t, h, tokAdmin, http.MethodGet, "/api/tokens/daily?days=30", nil); rec.Code != http.StatusOK || sumDailyTokens(rec.Body.Bytes()) != 9102 {
		t.Fatalf("admin token daily should sum both tasks (9102): %d %s", rec.Code, rec.Body.String())
	}

	// F8 usage：按 profile 聚合同样按任务可见范围收敛。
	if err := s.m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: taskA.ID, ExplorationID: taskA.ExpID, Worker: "worker", Model: "m-a", ProfileName: "PERM-PROFILE-SECRET-A-" + stamp, InputTokens: 7001, OutputTokens: 10, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.InsertLLMUsage(&db.LLMUsage{TaskID: taskB.ID, ExplorationID: taskB.ExpID, Worker: "worker", Model: "m-b", ProfileName: "PERM-PROFILE-VISIBLE-B-" + stamp, InputTokens: 303, OutputTokens: 5, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	rec := permRegDo(t, h, tokVisitorB, http.MethodGet, "/api/tokens/usage?days=30", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "PERM-PROFILE-SECRET-A-"+stamp) || !strings.Contains(rec.Body.String(), "PERM-PROFILE-VISIBLE-B-"+stamp) {
		t.Fatalf("usage scope leaked/omitted profile for deptB: %d %s", rec.Code, rec.Body.String())
	}
	rec = permRegDo(t, h, tokAdmin, http.MethodGet, "/api/tokens/usage?days=30", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PERM-PROFILE-SECRET-A-"+stamp) || !strings.Contains(rec.Body.String(), "PERM-PROFILE-VISIBLE-B-"+stamp) {
		t.Fatalf("admin usage should include both profiles: %d %s", rec.Code, rec.Body.String())
	}
}
