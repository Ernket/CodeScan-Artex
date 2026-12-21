package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/crypto/bcrypt"
)

func TestMCPControlledIssueTypes(t *testing.T) {
	// An IDOR report that never uses the literal word “越权” must still be tagged.
	tags := db.ClassifyIssueTypes("IDOR", "订单详情可读取他人订单", "接口通过遍历订单编号读取其他用户的数据。")
	if !containsString(tags, db.IssueAccessIDOR) {
		t.Fatalf("IDOR title/summary should yield object-level authorization tag, got %v", tags)
	}
	// “未鉴权” is the common Chinese wording for missing authentication.
	tags = db.ClassifyIssueTypes("访问控制", "报表导出接口未鉴权", "无需登录即可下载数据。")
	if !containsString(tags, db.IssueAuthMissing) {
		t.Fatalf("未鉴权 should yield authentication.missing, got %v", tags)
	}
	// Explicit controlled tags win over lexical inference and are normalized.
	tags, origin := db.ResolveFindingIssueTypes([]string{"bogus", db.IssueAuthMissing}, "XSS", "跨站脚本", "回显")
	if origin != db.IssueOriginAIAudit || len(tags) != 1 || tags[0] != db.IssueAuthMissing {
		t.Fatalf("explicit tags tags=%v origin=%q", tags, origin)
	}
	// Unknown labels never silently become public.
	code, _ := db.NormalizeRequiredAccess("可能是管理员")
	if code != db.AccessUnknown {
		t.Fatalf("ambiguous permission mapped to %q, want unknown", code)
	}
	if code, _ := db.NormalizeRequiredAccess("管理员权限"); code != db.AccessAdmin {
		t.Fatalf("管理员权限 mapped to %q", code)
	}
}

func TestMCPQueryInterpretation(t *testing.T) {
	for _, q := range []string{"越权、未授权", "越权 未授权", "所有越权漏洞和未授权访问"} {
		terms := mcpInterpretQuery(q)
		var got []string
		for _, term := range terms {
			if term.Bridge != nil {
				got = append(got, term.Bridge.Key)
			}
		}
		if !containsString(got, "privilege_escalation") || !containsString(got, "unauthorized_access") {
			t.Fatalf("query %q interpreted as %v, want both controlled concepts", q, got)
		}
	}
	terms := mcpInterpretQuery("log4j 44228")
	if len(terms) != 2 || !terms[0].Free || terms[0].Text != "log4j" {
		t.Fatalf("plain keywords should remain free text, got %+v", terms)
	}
}

func TestMCPRateWindow(t *testing.T) {
	s := &Server{}
	for i := 0; i < mcpCallsPerMinute; i++ {
		if !s.mcpAllowCall(7) {
			t.Fatalf("call %d denied before limit", i+1)
		}
	}
	if s.mcpAllowCall(7) {
		t.Fatal("call above per-minute limit was allowed")
	}
	if !s.mcpAllowCall(8) {
		t.Fatal("rate limit must be isolated per token")
	}
}

func TestMCPInferredPacketLabelsAndBounds(t *testing.T) {
	packet := &db.FindingPacket{
		FindingID: 1, AssetID: 987654, Source: db.RetestPacketSourceManual,
		RawRequest:  strings.Repeat("A", mcpPacketRequestMaxRunes+10),
		RawResponse: strings.Repeat("B", mcpPacketResponseMaxRunes+10),
		Validation:  db.PacketValidation{Valid: true, Warnings: []string{"模拟警告"}},
		Revision:    2,
	}
	view := mcpInferredPacketView(packet, map[int64]*db.MCPEndpoint{})
	if view["is_evidence"] != false || view["evidence_status"] != "ai_inferred_not_captured" || view["origin"] != "ai_inferred_manually_revised" {
		t.Fatalf("manual revision must remain explicitly non-evidence simulation: %v", view)
	}
	if view["raw_request_truncated"] != true || view["raw_response_truncated"] != true {
		t.Fatalf("oversized packet fields must be visibly truncated: %v", view)
	}
	if got := len([]rune(view["raw_request"].(string))); got != mcpPacketRequestMaxRunes+1 {
		t.Fatalf("request truncated length=%d, want cap plus ellipsis", got)
	}
	if got := len([]rune(view["raw_response"].(string))); got != mcpPacketResponseMaxRunes+1 {
		t.Fatalf("response truncated length=%d, want cap plus ellipsis", got)
	}
	target := view["target"].(map[string]any)
	if target["association"] != "asset_not_linked_to_project_or_missing" || target["endpoint"] != nil {
		t.Fatalf("unlinked asset must not reveal endpoint metadata: %v", target)
	}
	validation := view["validation"].(map[string]any)
	if validation["valid"] != true || validation["scope"] != "format_and_consistency_only" {
		t.Fatalf("valid reflects only static checks and must be labelled as such: %v", validation)
	}
	// A valid flag on a simulated packet never makes it evidence.
	if view["is_evidence"] != false {
		t.Fatal("validation.valid must not upgrade simulated packet to evidence")
	}
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func mcpTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is not configured; database-backed MCP tests skipped")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open isolated test database: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func mcpTestUser(t *testing.T, pg *db.DB, prefix string, admin bool, memberships []db.DepartmentMembership) *db.User {
	t.Helper()
	name := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u, err := pg.Users().CreateUser(name, prefix, string(hash), admin, memberships)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func mcpTestProject(t *testing.T, pg *db.DB, name string, deptID, userID int64) *db.Task {
	t.Helper()
	task, err := pg.CreateTaskWithOptions(name, "只用于 MCP 自动化测试的审计目标", db.TaskCreateOptions{
		Name: name, DepartmentID: &deptID, CreatedBy: &userID, PlanHeartbeatSeconds: 300,
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task
}

func mcpTestRequest(t *testing.T, s *Server, user *db.User, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req = req.WithContext(context.WithValue(req.Context(), authCtxKey{}, user))
	rec := httptest.NewRecorder()
	switch {
	case method == http.MethodPost && path == "/api/mcp-access/tokens":
		s.createMCPAccessToken(rec, req)
	case method == http.MethodPost && strings.HasPrefix(path, "/api/mcp-access/tokens/"):
		req.SetPathValue("id", strings.Split(path, "/")[4])
		s.revokeMCPAccessToken(rec, req)
	case method == http.MethodGet && strings.HasPrefix(path, "/api/mcp-access"):
		s.getMCPAccess(rec, req)
	case method == http.MethodPut && path == "/api/mcp-access/settings":
		s.setMCPAccessEnabled(rec, req)
	default:
		t.Fatalf("unexpected test request %s %s", method, path)
	}
	return rec
}

func mcpTestRPC(t *testing.T, s *Server, token string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.mcpEndpoint()(rec, req)
	return rec
}

type mcpTestRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  struct {
		Tools             []map[string]any `json:"tools"`
		StructuredContent json.RawMessage  `json:"structuredContent"`
		IsError           bool             `json:"isError"`
		Content           []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
	Error *mcpRPCError `json:"error"`
}

func decodeMCPTestResponse(t *testing.T, rec *httptest.ResponseRecorder) mcpTestRPCResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("MCP HTTP status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp mcpTestRPCResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode MCP response %q: %v", rec.Body.String(), err)
	}
	return resp
}

func mcpTestToolCall(t *testing.T, s *Server, token, tool string, args any) (mcpTestRPCResponse, map[string]any) {
	t.Helper()
	resp := decodeMCPTestResponse(t, mcpTestRPC(t, s, token, map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	}))
	if resp.Error != nil {
		t.Fatalf("%s returned JSON-RPC error %+v", tool, resp.Error)
	}
	if resp.Result.IsError {
		msg := ""
		if len(resp.Result.Content) > 0 {
			msg = resp.Result.Content[0].Text
		}
		t.Fatalf("%s returned tool error %s", tool, msg)
	}
	var data map[string]any
	if err := json.Unmarshal(resp.Result.StructuredContent, &data); err != nil {
		t.Fatalf("decode %s structuredContent: %v", tool, err)
	}
	return resp, data
}

// TestMCPReadOnlyWorkflow exercises the real schema and SQL against the isolated
// server test database: token auth, visibility intersection, semantic search,
// keyword-only fallback, and project-scoped access assessments.
func TestMCPReadOnlyWorkflow(t *testing.T) {
	pg := mcpTestDB(t)
	// The test database is isolated per package and may be reused across runs.
	_ = pg.SetSetting(mcpSettingEnabled, "false")
	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("mcp-test-signing-key")}

	deptA, err := pg.Departments().CreateDepartment(fmt.Sprintf("MCP 安全部 %d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	deptB, err := pg.Departments().CreateDepartment(fmt.Sprintf("MCP 其他部 %d", time.Now().UnixNano()), "")
	if err != nil {
		t.Fatal(err)
	}
	owner := mcpTestUser(t, pg, "mcp_owner", false, []db.DepartmentMembership{{DepartmentID: deptA.ID, Role: db.DeptRoleOwner}})
	visitor := mcpTestUser(t, pg, "mcp_visitor", false, []db.DepartmentMembership{{DepartmentID: deptA.ID, Role: db.DeptRoleVisitor}})
	outsider := mcpTestUser(t, pg, "mcp_outsider", false, []db.DepartmentMembership{{DepartmentID: deptB.ID, Role: db.DeptRoleOwner}})
	admin := mcpTestUser(t, pg, "mcp_admin", true, nil)
	marker := strconv.FormatInt(time.Now().UnixNano(), 10)
	projectA := mcpTestProject(t, pg, "支付审计_"+marker, deptA.ID, owner.ID)
	projectB := mcpTestProject(t, pg, "其他审计_"+marker, deptB.ID, outsider.ID)
	taskA := projectA.ID
	taskB := projectB.ID

	// Raw token is generated through the real creation handler and shown once.
	rec := mcpTestRequest(t, s, owner, http.MethodPost, "/api/mcp-access/tokens", map[string]any{"name": "IDE 测试", "expires_in_days": 7, "project_ids": []int64{taskA}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token status=%d body=%s", rec.Code, rec.Body.String())
	}
	var issued struct {
		Token string         `json:"token"`
		Item  map[string]any `json:"item"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(issued.Token, "artex_mcp_") || len(issued.Token) < 40 {
		t.Fatalf("unexpected token shape: %q", issued.Token)
	}
	token := issued.Token
	var storedHash string
	if err := pg.QueryRow(`SELECT token_hash FROM mcp_tokens WHERE id=$1`, int64(issued.Item["id"].(float64))).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != hashMCPToken(token) || storedHash == token || strings.Contains(storedHash, token) {
		t.Fatal("database must store only the digest, never plaintext")
	}
	listRec := mcpTestRequest(t, s, owner, http.MethodGet, "/api/mcp-access", nil)
	if listRec.Code != http.StatusOK || strings.Contains(listRec.Body.String(), token) || strings.Contains(listRec.Body.String(), storedHash) {
		t.Fatalf("token listing leaked plaintext/hash or failed: status=%d", listRec.Code)
	}

	// Default closed; JWT/cookie/query are not accepted by /mcp.
	if got := mcpTestRPC(t, s, token, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}); got.Code != http.StatusNotFound {
		t.Fatalf("disabled MCP returned %d, want 404", got.Code)
	}
	if rec := mcpTestRequest(t, s, admin, http.MethodPut, "/api/mcp-access/settings", map[string]any{"enabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("admin enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := mcpTestRPC(t, s, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}); got.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer returned %d, want 401", got.Code)
	}
	if got := mcpTestRPC(t, s, issued.Token+"x", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}); got.Code != http.StatusUnauthorized {
		t.Fatalf("modified bearer returned %d, want 401", got.Code)
	}
	initReq := httptest.NewRequest(http.MethodPost, "/mcp?token="+token, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	initRec := httptest.NewRecorder()
	s.mcpEndpoint()(initRec, initReq)
	if initRec.Code != http.StatusUnauthorized {
		t.Fatalf("query-string token returned %d, want 401", initRec.Code)
	}

	initResp := decodeMCPTestResponse(t, mcpTestRPC(t, s, token, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "test", "version": "1"}},
	}))
	if initResp.Error != nil || len(initResp.ID) == 0 {
		t.Fatalf("initialize failed: %+v", initResp.Error)
	}
	notify := mcpTestRPC(t, s, token, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if notify.Code != http.StatusAccepted || notify.Body.Len() != 0 {
		t.Fatalf("notification status=%d body=%q", notify.Code, notify.Body.String())
	}
	toolsResp := decodeMCPTestResponse(t, mcpTestRPC(t, s, token, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
	if toolsResp.Error != nil || len(toolsResp.Result.Tools) != 6 {
		t.Fatalf("tools/list want six tools, got %+v", toolsResp)
	}
	for _, tool := range toolsResp.Result.Tools {
		ann, _ := tool["annotations"].(map[string]any)
		if ann["readOnlyHint"] != true {
			t.Fatalf("tool %v is not marked readOnlyHint", tool["name"])
		}
	}

	// Restrict the token to project A even though the owner can see other own tasks.
	_, projects := mcpTestToolCall(t, s, token, "list_projects", map[string]any{"query": marker})
	if int(projects["total"].(float64)) != 1 {
		t.Fatalf("project-restricted list_projects total=%v, want 1", projects["total"])
	}
	denied := mcpTestToolCallError(t, s, token, "get_project", map[string]any{"project_id": taskB})
	if denied != "not_found" {
		t.Fatalf("out-of-scope project error=%q, want indistinguishable not_found", denied)
	}
	// A user cannot mint a token for a project they cannot currently see.
	if rec := mcpTestRequest(t, s, visitor, http.MethodPost, "/api/mcp-access/tokens", map[string]any{"name": "越权尝试", "project_ids": []int64{taskA, taskB}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("visitor minting token for invisible project status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Token allowlist is an upper bound, not a grant. Simulate a stale allowlist
	// entry after a department move: visitor still cannot get project B.
	visitorToken := mcpTestIssueToken(t, s, visitor, "访客", []int64{taskA})
	if _, err := pg.Exec(`INSERT INTO mcp_token_projects(token_id,task_id) SELECT id,$2 FROM mcp_tokens WHERE name='访客' AND user_id=$1`, visitor.ID, taskB); err != nil {
		t.Fatal(err)
	}
	if code := mcpTestToolCallError(t, s, visitorToken, "get_project", map[string]any{"project_id": taskB}); code != "not_found" {
		t.Fatalf("visitor crossed department boundary: %q", code)
	}
	if _, data := mcpTestToolCall(t, s, visitorToken, "get_project", map[string]any{"project_id": taskA}); int(data["summary"].(map[string]any)["findings_total"].(float64)) < 0 {
		t.Fatal("visitor should read own department's project")
	}
	adminToken := mcpTestIssueToken(t, s, admin, "管理员", nil)
	if _, data := mcpTestToolCall(t, s, adminToken, "get_project", map[string]any{"project_id": taskB}); int64(data["project"].(map[string]any)["id"].(float64)) != taskB {
		t.Fatal("administrator should be able to read project B")
	}
	// Enablement revocation takes effect immediately.
	if _, err := pg.Exec(`UPDATE users SET enabled=false WHERE id=$1`, visitor.ID); err != nil {
		t.Fatal(err)
	}
	if got := mcpTestRPC(t, s, visitorToken, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"}); got.Code != http.StatusUnauthorized {
		t.Fatalf("disabled account token returned %d, want 401", got.Code)
	}
	_, _ = pg.Exec(`UPDATE users SET enabled=true WHERE id=$1`, visitor.ID)

	// Endpoint assessments are per task. B's later label must not overwrite A.
	epA, err := pg.Assets().UpsertEndpoint(db.UpsertEndpointReq{URL: "https://orders.example.test/api/order/detail", Method: "POST", Permission: "登录用户", TaskID: taskA, SourceFile: "src/OrderController.java", SourceLine: 42})
	if err != nil {
		t.Fatal(err)
	}
	epB, err := pg.Assets().UpsertEndpoint(db.UpsertEndpointReq{URL: "https://orders.example.test/api/order/detail", Method: "POST", Permission: "管理员权限", TaskID: taskB, SourceFile: "src/OtherController.java", SourceLine: 9})
	if err != nil {
		t.Fatal(err)
	}
	if epA != epB {
		t.Fatal("same method+path should reuse one global endpoint asset")
	}
	var globalLabel string
	if err := pg.QueryRow(`SELECT permission FROM assets WHERE id=$1`, epA).Scan(&globalLabel); err != nil || globalLabel != "管理员权限" {
		t.Fatalf("global endpoint label should reflect latest task, label=%q err=%v", globalLabel, err)
	}
	// Simulate an old shared endpoint whose global label cannot be attributed.
	var legacyID int64
	if err := pg.QueryRow(`INSERT INTO assets(type,url,method,permission,task_ids,domain) VALUES('endpoint','/api/legacy/shared','GET','公开',$1::bigint[],'legacy.example.test') RETURNING id`, []int64{taskA, taskB}).Scan(&legacyID); err != nil {
		t.Fatalf("insert legacy shared endpoint: %v", err)
	}
	_, endpointsA := mcpTestToolCall(t, s, token, "list_endpoints", map[string]any{"project_id": taskA})
	itemsE := endpointsA["items"].([]any)
	if len(itemsE) != 2 {
		t.Fatalf("project A endpoints=%d, want 2: %v", len(itemsE), endpointsA)
	}
	accessByID := map[int64]map[string]any{}
	for _, raw := range itemsE {
		item := raw.(map[string]any)
		accessByID[int64(item["id"].(float64))] = item["access"].(map[string]any)
	}
	if accessByID[epA]["code"] != db.AccessAuthenticated || accessByID[epA]["state"] != db.AccessStateAIRecorded || accessByID[epA]["origin"] != db.AccessOriginAuditAgent {
		t.Fatalf("project A access=%v, want authenticated_user/ai_recorded from its own audit", accessByID[epA])
	}
	if accessByID[legacyID]["code"] != db.AccessUnknown || accessByID[legacyID]["state"] != db.AccessStateNotAssessed || accessByID[legacyID]["reason"] != "legacy_shared_label_unattributed" {
		t.Fatalf("legacy shared access=%v, want explicit unknown/unattributed", accessByID[legacyID])
	}
	if _, leaked := accessByID[epA]["raw_label"]; leaked {
		t.Fatal("MCP endpoint view leaked raw internal label")
	}
	_, endpointsB := mcpTestToolCall(t, s, adminToken, "list_endpoints", map[string]any{"project_id": taskB, "access": []string{"admin"}})
	itemsB := endpointsB["items"].([]any)
	if len(itemsB) != 1 || int64(itemsB[0].(map[string]any)["id"].(float64)) != epB {
		t.Fatalf("project B admin-filtered endpoints=%v", itemsB)
	}
	if _, data := mcpTestToolCall(t, s, token, "get_endpoint", map[string]any{"project_id": taskA, "endpoint_id": epA}); data["endpoint"].(map[string]any)["access"].(map[string]any)["code"] != db.AccessAuthenticated {
		t.Fatalf("get_endpoint returned wrong project assessment: %v", data)
	} else {
		// Task B overwrote the global source file. Project A must still see its
		// own project-scoped location and must not expose B's file.
		loc := data["endpoint"].(map[string]any)["source_location"].(map[string]any)
		if loc["source_file"] != "src/OrderController.java" || loc["source_line"].(float64) != 42 {
			t.Fatalf("project A source_location leaked global overwritten value: %v", loc)
		}
	}
	if _, leakedSource := mcpTestToolCall(t, s, token, "list_endpoints", map[string]any{"project_id": taskA, "query": "OtherController"}); int(leakedSource["total"].(float64)) != 0 {
		t.Fatalf("endpoint keyword filter matched another task's overwritten source_file: %v", leakedSource)
	}

	// Seed representative findings. They are direct task findings, as MCP reads.
	idor, err := pg.AddFinding(taskA, 0, "IDOR", "订单详情可读取他人订单", "high",
		"订单详情接口通过遍历订单编号可读取其他用户的订单，已确认返回他人数据。", "src/OrderController.java:42", "test", []int64{epA})
	if err != nil {
		t.Fatal(err)
	}
	unauth, err := pg.AddFinding(taskA, 0, "未授权访问", "报表导出接口未鉴权", "medium",
		"导出接口无需登录即可下载全量数据，路由未挂认证中间件。", "src/ReportController.java:18", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	xss, err := pg.AddFinding(taskA, 0, "Reflected XSS", "搜索参数反射型跨站脚本", "low",
		"搜索关键字未经转义直接回显到页面。", "src/SearchController.java:77", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Remediation advice contains both sensitive words, but this is an XSS, not an
	// authorization finding. Report-only keywords remain searchable as XSS.
	if _, err := pg.Exec(`UPDATE findings SET report=$2 WHERE id=$1`, xss, "修复建议：输出编码，并增加权限校验，防止越权查看他人数据和未授权访问。受影响组件指纹参考 CVE-2021-44228。"); err != nil {
		t.Fatal(err)
	}
	// Seed one realistic AI-inferred retest packet plus extra simulated rows to
	// exercise bounded pagination. Extra asset ids deliberately point outside the
	// project and must never leak endpoint metadata.
	rawRequest := "POST /api/order/detail HTTP/1.1\r\nHost: orders.example.test\r\nAuthorization: Bearer <token>\r\nContent-Type: application/json\r\n\r\n{\"orderId\":1001}"
	rawResponse := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"orderId\":1001,\"owner\":\"other-user\",\"note\":\"AI 推测的响应草稿\"}"
	validation, err := pg.SaveRetestPacket(context.Background(), idor, epA, []int64{epA}, db.RetestPacketInput{
		AssetID: epA, RawRequest: rawRequest, RawResponse: rawResponse,
		GroundedRefs: []string{"src/OrderController.java:42"}, Assumptions: []string{"orderId 可枚举，实际值需按环境替换"},
		Generator: "mcp-test", Source: db.RetestPacketSourceLLM,
	})
	if err != nil {
		t.Fatalf("save AI-inferred packet: %v", err)
	}
	_ = validation // validity is only static format/consistency; the test asserts provenance below
	for i := 0; i < 11; i++ {
		if _, err := pg.Exec(`INSERT INTO finding_packets(finding_id,asset_id,raw_request,raw_response) VALUES($1,$2,$3,$4)`, idor, int64(100001+i), fmt.Sprintf("GET /simulated/%d HTTP/1.1\r\nHost: orders.example.test\r\n\r\n", i), "HTTP/1.1 200 OK\r\n\r\nsimulated"); err != nil {
			t.Fatalf("seed extra simulated packet: %v", err)
		}
	}
	if _, data := mcpTestToolCall(t, s, token, "get_project", map[string]any{"project_id": taskA}); int(data["summary"].(map[string]any)["findings_total"].(float64)) != 3 || int(data["summary"].(map[string]any)["ai_inferred_packets_total"].(float64)) != 12 {
		t.Fatalf("project overview findings/packet counts mismatch: %v", data["summary"])
	}

	// The canonical query: an IDOR report without the literal “越权” and an
	// unauthenticated endpoint report, but NOT the XSS remediation paragraph.
	_, search := mcpTestToolCall(t, s, token, "search_findings", map[string]any{"project_id": taskA, "query": "越权、未授权"})
	if int(search["total"].(float64)) != 2 {
		t.Fatalf("hybrid search total=%v, want 2; items=%v", search["total"], search["items"])
	}
	seen := map[int64]map[string]any{}
	for _, raw := range search["items"].([]any) {
		item := raw.(map[string]any)
		seen[int64(item["finding_id"].(float64))] = item
	}
	if _, ok := seen[xss]; ok {
		t.Fatal("remediation-only mention incorrectly recalled an XSS as an authorization finding")
	}
	if int(seen[idor]["ai_inferred_packet_count"].(float64)) != 12 || int(seen[unauth]["ai_inferred_packet_count"].(float64)) != 0 {
		t.Fatalf("search packet counts mismatch: idor=%v unauth=%v", seen[idor]["ai_inferred_packet_count"], seen[unauth]["ai_inferred_packet_count"])
	}
	if _, leaked := seen[idor]["ai_inferred_packets"]; leaked {
		t.Fatal("search results must stay lightweight and not include packet bodies")
	}
	matchedText, _ := json.Marshal(seen[idor]["matched_by"])
	if !strings.Contains(string(matchedText), "issue_type:"+db.IssueAccessIDOR) || strings.Contains(strings.ToLower(string(matchedText)), "keyword:越权") {
		t.Fatalf("IDOR should be recalled by structured type, matched_by=%s", matchedText)
	}
	if _, ok := seen[unauth]; !ok {
		t.Fatal("unauthenticated report missing from hybrid search")
	}
	// Search hits carry the same project-scoped permission profile as detail
	// tools, so one search call is enough to correlate vulnerability and access.
	searchEndpoints, ok := seen[idor]["affected_endpoints"].([]any)
	if !ok || len(searchEndpoints) != 1 {
		t.Fatalf("search hit should include its affected endpoint with access, got %v", seen[idor]["affected_endpoints"])
	}
	searchEndpoint := searchEndpoints[0].(map[string]any)
	searchAccess, ok := searchEndpoint["access"].(map[string]any)
	if !ok || searchAccess["code"] != db.AccessAuthenticated || searchAccess["label"] != "登录用户" || searchAccess["origin"] != db.AccessOriginAuditAgent || searchAccess["state"] != db.AccessStateAIRecorded {
		t.Fatalf("search affected_endpoints access mismatch: %v", searchEndpoint)
	}
	if _, leaked := searchAccess["raw_label"]; leaked {
		t.Fatal("search endpoint access leaked raw internal label")
	}
	if loc, ok := searchEndpoint["source_location"].(map[string]any); !ok || loc["source_file"] != "src/OrderController.java" {
		t.Fatalf("search affected_endpoints source location should be project-scoped: %v", searchEndpoint["source_location"])
	}
	// Narrowing to 越权 excludes the missing-auth finding.
	_, onlyPrev := mcpTestToolCall(t, s, token, "search_findings", map[string]any{"project_id": taskA, "query": "越权"})
	if int(onlyPrev["total"].(float64)) != 1 {
		t.Fatalf("越权-only search total=%v, want 1", onlyPrev["total"])
	}
	// Explicit controlled filter works without a query.
	_, filtered := mcpTestToolCall(t, s, token, "search_findings", map[string]any{"project_id": taskA, "issue_types": []string{db.IssueAuthMissing}})
	if int(filtered["total"].(float64)) != 1 || int64(filtered["items"].([]any)[0].(map[string]any)["finding_id"].(float64)) != unauth {
		t.Fatalf("issue_types filter mismatch: %v", filtered)
	}
	_, bySeverity := mcpTestToolCall(t, s, token, "search_findings", map[string]any{"project_id": taskA, "severity": []string{"high"}})
	if int(bySeverity["total"].(float64)) != 1 {
		t.Fatalf("severity filter total=%v, want 1", bySeverity["total"])
	}
	// Free-text keyword searches title/summary and report.
	_, kwSummary := mcpTestToolCall(t, s, token, "search_findings", map[string]any{"project_id": taskA, "query": "回显"})
	if int(kwSummary["total"].(float64)) != 1 || kwSummary["items"].([]any)[0].(map[string]any)["finding_id"].(float64) != float64(xss) {
		t.Fatalf("summary keyword search mismatch: %v", kwSummary)
	}
	_, kwReport := mcpTestToolCall(t, s, token, "search_findings", map[string]any{"project_id": taskA, "query": "44228"})
	if int(kwReport["total"].(float64)) != 1 {
		t.Fatalf("report keyword search total=%v, want 1", kwReport["total"])
	}
	lastItems := kwReport["items"].([]any)[0].(map[string]any)
	if lastItems["matched_snippet"].(map[string]any)["field"] != "report" || !strings.Contains(fmt.Sprint(lastItems["matched_by"]), "keyword:44228") {
		t.Fatalf("report keyword snippet/provenance mismatch: %v", lastItems)
	}
	// Detail returns report and project-scoped endpoint assessment, never auth values.
	detail := mcpTestToolCallData(t, s, token, "get_finding", map[string]any{"project_id": taskA, "finding_id": idor})
	fdet := detail["finding"].(map[string]any)
	if fdet["title"] != "订单详情可读取他人订单" || !strings.Contains(fmt.Sprint(fdet["evidence"]), "OrderController") {
		t.Fatalf("get_finding detail mismatch: %v", fdet)
	}
	affected := fdet["affected_endpoints"].([]any)
	if len(affected) != 1 || affected[0].(map[string]any)["access"].(map[string]any)["code"] != db.AccessAuthenticated {
		t.Fatalf("finding affected endpoint access mismatch: %v", affected)
	}
	packets := fdet["ai_inferred_packets"].(map[string]any)
	if int(packets["total"].(float64)) != 12 || int(packets["returned"].(float64)) != 10 || int(packets["offset"].(float64)) != 0 || int(packets["next_offset"].(float64)) != 10 {
		t.Fatalf("AI packet page metadata mismatch: %v", packets)
	}
	if !strings.Contains(fmt.Sprint(packets["notice"]), "不是真实抓包") {
		t.Fatalf("AI packet page notice is not explicit enough: %v", packets["notice"])
	}
	packetItems := packets["items"].([]any)
	firstPacket := packetItems[0].(map[string]any)
	if firstPacket["is_evidence"] != false || firstPacket["evidence_status"] != "ai_inferred_not_captured" || firstPacket["origin"] != "ai_inferred" || firstPacket["source"] != db.RetestPacketSourceLLM || !strings.Contains(fmt.Sprint(firstPacket["label"]), "非抓包证据") {
		t.Fatalf("AI packet provenance labels mismatch: %v", firstPacket)
	}
	if !strings.Contains(fmt.Sprint(firstPacket["raw_request"]), "orderId") || !strings.Contains(fmt.Sprint(firstPacket["raw_response"]), "AI 推测的响应草稿") {
		t.Fatalf("AI packet bodies were not returned intact: %v", firstPacket)
	}
	if firstPacket["raw_request_truncated"] != false || firstPacket["raw_response_truncated"] != false {
		t.Fatalf("short packet bodies unexpectedly truncated: %v", firstPacket)
	}
	firstTarget := firstPacket["target"].(map[string]any)
	firstEndpoint := firstTarget["endpoint"].(map[string]any)
	if firstTarget["association"] != "project_endpoint" || firstEndpoint["path"] != "/api/order/detail" {
		t.Fatalf("AI packet target should resolve project endpoint: %v", firstTarget)
	}
	firstValidation := firstPacket["validation"].(map[string]any)
	if firstValidation["scope"] != "format_and_consistency_only" {
		t.Fatalf("packet validation must not claim runtime proof: %v", firstValidation)
	}
	if _, ok := firstValidation["valid"].(bool); !ok {
		t.Fatalf("packet validation.valid missing: %v", firstValidation)
	}
	if len(firstPacket["assumptions"].([]any)) != 1 || len(firstPacket["grounded_refs"].([]any)) != 1 {
		t.Fatalf("AI packet assumptions/grounded_refs missing: %v", firstPacket)
	}
	// Second page returns the remaining simulated rows. Their asset ids are not
	// linked to this project, so metadata must expose no endpoint path.
	more := mcpTestToolCallData(t, s, token, "get_finding", map[string]any{"project_id": taskA, "finding_id": idor, "packet_offset": 10, "packet_limit": 2})
	morePackets := more["finding"].(map[string]any)["ai_inferred_packets"].(map[string]any)
	if int(morePackets["returned"].(float64)) != 2 || morePackets["next_offset"] != nil {
		t.Fatalf("second packet page mismatch: %v", morePackets)
	}
	unlinkedTarget := morePackets["items"].([]any)[0].(map[string]any)["target"].(map[string]any)
	if unlinkedTarget["association"] != "asset_not_linked_to_project_or_missing" || unlinkedTarget["endpoint"] != nil {
		t.Fatalf("unlinked packet target leaked endpoint metadata: %v", unlinkedTarget)
	}
	if code := mcpTestToolCallError(t, s, token, "get_finding", map[string]any{"project_id": taskA, "finding_id": idor, "packet_limit": 11}); code != "invalid_argument" {
		t.Fatalf("oversized packet_limit error=%q, want invalid_argument", code)
	}
	if code := mcpTestToolCallError(t, s, token, "get_finding", map[string]any{"project_id": taskA, "finding_id": 999999999}); code != "not_found" {
		t.Fatalf("missing finding error=%q", code)
	}
	if code := mcpTestToolCallError(t, s, token, "search_findings", map[string]any{"project_id": taskA, "severity": []string{"urgent"}}); code != "invalid_argument" {
		t.Fatalf("invalid severity error=%q", code)
	}

	// Audit metadata exists but contains no bearer token or report/evidence body.
	var auditCount int
	if err := pg.QueryRow(`SELECT count(*) FROM mcp_audit_logs WHERE user_id=$1 AND tool='search_findings' AND success=true`, owner.ID).Scan(&auditCount); err != nil || auditCount == 0 {
		t.Fatalf("missing MCP audit rows: count=%d err=%v", auditCount, err)
	}
	var auditDump string
	_ = pg.QueryRow(`SELECT string_agg(tool||':'||error_code, '|') FROM mcp_audit_logs WHERE user_id=$1`, owner.ID).Scan(&auditDump)
	if strings.Contains(auditDump, token) || strings.Contains(auditDump, "越权") || strings.Contains(auditDump, "OrderController") {
		t.Fatal("audit metadata leaked token or finding content")
	}
	auditRec := mcpTestRequest(t, s, owner, http.MethodGet, "/api/mcp-access", nil)
	if auditRec.Code != http.StatusOK || !strings.Contains(auditRec.Body.String(), `"tool":"search_findings"`) {
		t.Fatalf("access API missing audit view: %s", auditRec.Body.String())
	}
	// Only administrators may view all accounts or toggle the global gate.
	if rec := mcpTestRequest(t, s, owner, http.MethodGet, "/api/mcp-access?all=1", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin all view status=%d", rec.Code)
	}
	if rec := mcpTestRequest(t, s, owner, http.MethodPut, "/api/mcp-access/settings", map[string]any{"enabled": false}); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin toggle status=%d", rec.Code)
	}

	// Revocation takes effect immediately; second revoke is not found.
	tokenID := int64(issued.Item["id"].(float64))
	if rec := mcpTestRequest(t, s, owner, http.MethodPost, "/api/mcp-access/tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke", nil); rec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := mcpTestRPC(t, s, token, map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/list"}); got.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token returned %d, want 401", got.Code)
	}
	if rec := mcpTestRequest(t, s, owner, http.MethodPost, "/api/mcp-access/tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("second revoke status=%d, want 404", rec.Code)
	}
	// Revoked token cannot be minted into access again by a different user.
	if rec := mcpTestRequest(t, s, outsider, http.MethodPost, "/api/mcp-access/tokens/"+strconv.FormatInt(tokenID, 10)+"/revoke", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-account revoke status=%d, want 404", rec.Code)
	}
}

func mcpTestIssueToken(t *testing.T, s *Server, user *db.User, name string, projectIDs []int64) string {
	t.Helper()
	rec := mcpTestRequest(t, s, user, http.MethodPost, "/api/mcp-access/tokens", map[string]any{"name": name, "project_ids": projectIDs})
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue token for %s: status=%d body=%s", user.Username, rec.Code, rec.Body.String())
	}
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

func mcpTestToolCallError(t *testing.T, s *Server, token, tool string, args any) string {
	t.Helper()
	resp := decodeMCPTestResponse(t, mcpTestRPC(t, s, token, map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args},
	}))
	if resp.Error != nil || !resp.Result.IsError || len(resp.Result.Content) == 0 {
		t.Fatalf("%s expected tool error, got %+v", tool, resp)
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &payload); err != nil {
		t.Fatalf("decode tool error: %v", err)
	}
	return payload.Error.Code
}

func mcpTestToolCallData(t *testing.T, s *Server, token, tool string, args any) map[string]any {
	t.Helper()
	_, data := mcpTestToolCall(t, s, token, tool, args)
	return data
}
