package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// TestAttachRetestPacketSavesToFinding 是"报文单独提交"这条新通道的基本契约：
// 主结论先报（不带报文），再用 attach_retest_packet 把报文挂到同一个漏洞上。
func TestAttachRetestPacketSavesToFinding(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("单独提交报文", "attach_retest_packet", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	epID, err := d.Assets().UpsertEndpoint(db.UpsertEndpointReq{
		URL: "https://app.example.com/api/user", Method: "GET", TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, epID) }()

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	// 1) 先报主结论（不带报文）。
	out := callReportFinding(t, ts, map[string]any{
		"vulnclass": "越权", "severity": "high", "summary": "/api/user 未校验对象归属",
		"evidence": "src/main/java/com/x/UserController.java:88", "asset_ids": []int64{epID},
	})
	fid := findingIDFrom(t, out)

	// 2) 再用新工具补一份报文。
	raw := "GET /api/user?id=2 HTTP/1.1\r\nHost: app.example.com\r\nCookie: <会话 Cookie>\r\n\r\n"
	args, _ := json.Marshal(map[string]any{
		"finding_id":    fid,
		"asset_id":      epID,
		"raw_request":   raw,
		"grounded_refs": []string{"src/main/java/com/x/UserController.java:88"},
		"assumptions":   []string{"id=2 属于他人"},
	})
	res, err := ts.attachRetestPacket().Call(context.Background(), args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("单独提交报文应成功: %q", res.Flatten())
	}
	p, err := d.GetFindingPacket(fid, epID)
	if err != nil || p == nil {
		t.Fatalf("报文未落库: %v %v", err, p)
	}
	if p.RawRequest != raw || p.Source != db.RetestPacketSourceLLM || p.Generator != "worker-1" {
		t.Fatalf("落库内容不符: %+v", p)
	}

	// 3) 大体量报文（明显超过内联上限）走这条通道也必须能存下。
	big := raw + strings.Repeat("X-Large: "+strings.Repeat("a", 200)+"\r\n", 100)
	args2, _ := json.Marshal(map[string]any{"finding_id": fid, "asset_id": epID, "raw_request": big})
	res, err = ts.attachRetestPacket().Call(context.Background(), args2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("大体量报文应能通过独立通道保存: %q", res.Flatten())
	}
	p, _ = d.GetFindingPacket(fid, epID)
	if p == nil || len(p.RawRequest) != len(big) {
		t.Fatalf("大体量报文应被完整保存: got %d want %d", len(p.RawRequest), len(big))
	}
}

// TestAttachRetestPacketRejectsForeignFinding：finding_id 是模型直接给的，必须校验归属，
// 否则一个任务可以往别的任务的漏洞上挂报文。
func TestAttachRetestPacketRejectsForeignFinding(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	mine, err := d.CreateTask("我的任务", "attach 归属校验", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(mine.ID)
	other, err := d.CreateTask("别人的任务", "attach 归属校验", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)
	epID, err := d.Assets().UpsertEndpoint(db.UpsertEndpointReq{URL: "https://x.example.com/a", Method: "GET", TaskID: other.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, epID) }()

	// 在 another task 里登记一个漏洞。
	otherTS := NewToolSet(d.Exploration(other.ExplorationID), "worker-2")
	otherTS.SetTaskID(other.ID)
	foreign := callReportFinding(t, otherTS, map[string]any{
		"vulnclass": "信息泄露", "severity": "low", "summary": "别人的漏洞",
		"evidence": "src/A.java:1", "asset_ids": []int64{epID},
	})
	foreignID := findingIDFrom(t, foreign)

	// 用我的任务去挂报文：必须被拒。
	ts := NewToolSet(d.Exploration(mine.ExplorationID), "worker-1")
	ts.SetTaskID(mine.ID)
	args, _ := json.Marshal(map[string]any{
		"finding_id": foreignID, "asset_id": epID,
		"raw_request": "GET /a HTTP/1.1\r\nHost: x.example.com\r\n\r\n",
	})
	res, err := ts.attachRetestPacket().Call(context.Background(), args, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "不是本任务登记的漏洞") {
		t.Fatalf("跨任务挂报文应被拒: %q", res.Flatten())
	}
	if p, _ := d.GetFindingPacket(foreignID, epID); p != nil {
		t.Fatal("被拒的调用不应写入任何报文")
	}
}

// TestCapInlinePacketsEnforcesTotalCap 是"从源头降低单次参数体量"的另一半：只卡单份是
// 不够的，10 份各自合法的报文加起来仍能把一次工具参数推到几十 KB，正是"参数被截断 →
// 整次上报丢失"的成因。总量上限必须生效，且被摘出来的要逐条说明原因。
func TestCapInlinePacketsEnforcesTotalCap(t *testing.T) {
	const each = 4 << 10 // 4 KiB：远低于单份上限
	mk := func() retestPacketArg { return retestPacketArg{RawRequest: strings.Repeat("a", each)} }
	var pkts []retestPacketArg
	for i := 0; i < 12; i++ {
		pkts = append(pkts, mk())
	}
	kept, skipped := capInlinePackets(pkts)
	wantKept := maxInlinePacketsTotalBytes / each // 8 份（恰好用满 32 KiB）
	if len(kept) != wantKept {
		t.Fatalf("保留份数=%d want %d（总量上限 %d KiB）", len(kept), wantKept, maxInlinePacketsTotalBytes>>10)
	}
	if len(skipped) != len(pkts)-wantKept {
		t.Fatalf("跳过份数=%d want %d", len(skipped), len(pkts)-wantKept)
	}
	for _, s := range skipped {
		if !strings.Contains(s.note, "合计") {
			t.Fatalf("总量超限的说明应点明是合计超限: %q", s.note)
		}
	}
	// 保留的总量必须真的在预算内。
	total := 0
	for _, p := range kept {
		total += packetSize(p)
	}
	if total > maxInlinePacketsTotalBytes {
		t.Fatalf("保留报文合计 %d > 上限 %d", total, maxInlinePacketsTotalBytes)
	}
	worker := context.WithValue(t.Context(), toolDispatchKey{}, &toolDispatch{guard: newRepeatGuard()})
	if status, note := packetSkipNote(worker, skipped); status != "oversized" || !strings.Contains(note, "合计") || !strings.Contains(note, "attach_retest_packet") {
		t.Fatalf("提示应同时说明合计上限与独立通道: %q %q", status, note)
	}
	emptyKept, missing := capInlinePackets([]retestPacketArg{{RawResponse: strings.Repeat("x", maxAttachedPacketBytes+1)}, {}})
	status, note := packetSkipNote(t.Context(), missing)
	if len(emptyKept) != 0 || len(missing) != 2 || status != "invalid" || !strings.Contains(note, "缺少请求") {
		t.Fatalf("空请求应明确拒绝: kept=%d rejected=%d status=%q note=%q", len(emptyKept), len(missing), status, note)
	}
}

// TestReportFindingCapsOversizedInlinePacket: 超过单份内联上限的报文不再随主调用保存，
// 但漏洞照常登记，并明确指向新工具。
func TestReportFindingCapsOversizedInlinePacket(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("内联上限", "cap", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	epID, err := d.Assets().UpsertEndpoint(db.UpsertEndpointReq{URL: "https://cap.example.com/api/x", Method: "POST", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, epID) }()

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)

	small := "POST /api/x HTTP/1.1\r\nHost: cap.example.com\r\n\r\n{}"
	big := "POST /api/x HTTP/1.1\r\nHost: cap.example.com\r\n\r\n" + strings.Repeat("a", maxInlinePacketBytes+1024)

	input, err := json.Marshal(map[string]any{
		"vulnclass": "越权", "severity": "high", "summary": "内联报文上限",
		"evidence": "src/X.java:1", "asset_ids": []int64{epID},
		"retest_packets": []map[string]any{
			{"asset_id": epID, "raw_request": small},
			{"asset_id": epID, "raw_request": big},
			{"asset_id": epID},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reporting := ts.addFinding()
	oldSchema := reporting.InputSchema()
	oldItems := oldSchema["properties"].(map[string]any)["retest_packets"].(map[string]any)["items"].(map[string]any)
	oldItems["required"] = []any{"asset_id", "raw_request"}
	tools, _ := findingWorkflowTools("worker", []actool.CoreTool{reporting})
	if err := actool.ValidateInput(tools[0].InputSchema(), input); err != nil {
		t.Fatalf("optional attachment rejected the finding: %v", err)
	}
	result, err := tools[0].Call(t.Context(), input, nil)
	if err != nil || result.IsError {
		t.Fatalf("report finding: result=%q err=%v", result.Flatten(), err)
	}
	out := reportFindingResult(t, result.Flatten())
	fid := findingIDFrom(t, out) // 漏洞必须照常落库
	if fid == 0 {
		t.Fatal("漏洞应照常登记")
	}
	note, _ := out["packet_note"].(string)
	if !strings.Contains(note, "漏洞详情页") || strings.Contains(note, "attach_retest_packet") {
		t.Fatalf("没有补交工具时提示应指向详情页: %q", note)
	}
	if !strings.Contains(note, "KiB") {
		t.Fatalf("提示应说明体量上限: %q", note)
	}
	if !strings.Contains(note, "缺少请求内容") {
		t.Fatalf("missing packet failure was not reported: %q", note)
	}
	// 落库的是那份小的（大的被摘掉后同一接口被小报文占用）。
	p, err := d.GetFindingPacket(fid, epID)
	if err != nil || p == nil {
		t.Fatalf("小报文应正常保存: %v %v", err, p)
	}
	if p.RawRequest != small {
		t.Fatalf("落库内容应是小报文: %d bytes", len(p.RawRequest))
	}
}
