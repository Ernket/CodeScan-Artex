package db

import (
	"context"
	"strconv"
	"testing"
)

// 导出此前完全不带 AI 推演复测报文：详情页「原始数据包」里有、导出件里没有。
// 这组用例守住 ListFindingsForExport 必须把 finding_packets 挂到 Packets 上，
// 且不能影响原有的可见性范围与勾选导出语义。

func TestListFindingsForExportAttachesPackets(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("导出生效测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	withPacket, err := d.AddFinding(tk.ID, nodeID, "越权", "未鉴权接口", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(withPacket)
	withoutPacket, err := d.AddFinding(tk.ID, 0, "XSS", "反射型 XSS", "low", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(withoutPacket)

	raw := "GET /api/user/1 HTTP/1.1\r\nHost: app.example.com\r\nCookie: <会话 Cookie>\r\n\r\n"
	if _, err = d.SaveRetestPacket(context.Background(), withPacket, 0, nil, RetestPacketInput{
		RawRequest:   raw,
		GroundedRefs: []string{"src/main/java/com/x/UserController.java:88"},
		Generator:    "worker-1",
	}); err != nil {
		t.Fatal(err)
	}

	scope := FindingScope{All: true}

	// 勾选导出（ids 精确匹配）。
	fs, err := d.ListFindingsForExport(FindingFilter{Scope: scope}, []int64{withPacket}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].ID != withPacket {
		t.Fatalf("勾选导出结果不符: %+v", fs)
	}
	if len(fs[0].Packets) != 1 {
		t.Fatalf("导出必须挂上报文，实际 %d 份", len(fs[0].Packets))
	}
	p := fs[0].Packets[0]
	if p.RawRequest != raw || p.FindingID != withPacket || p.AssetID != 0 {
		t.Fatalf("挂载的报文内容不符: %+v", p)
	}
	if len(p.GroundedRefs) != 1 || p.GroundedRefs[0] != "src/main/java/com/x/UserController.java:88" {
		t.Fatalf("源码依据丢失: %+v", p.GroundedRefs)
	}
	if p.Validation.CheckedAt.IsZero() {
		t.Fatal("校验结果应随报文一起导出，否则看报告的人无法判断能不能用")
	}

	// 按筛选导出（ids 为空）：两条都在，只有带报文的那条有 Packets。
	all, err := d.ListFindingsForExport(FindingFilter{Scope: scope, TaskID: strconv.FormatInt(tk.ID, 10)}, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("筛选导出应返回 2 条，实际 %d", len(all))
	}
	for _, f := range all {
		switch f.ID {
		case withPacket:
			if len(f.Packets) != 1 {
				t.Fatalf("带报文的漏洞丢了报文: %+v", f)
			}
		case withoutPacket:
			if len(f.Packets) != 0 {
				t.Fatalf("无报文的漏洞不该凭空多出报文: %+v", f.Packets)
			}
		default:
			t.Fatalf("导出里出现了无关漏洞: %d", f.ID)
		}
	}

	// 可见性范围不能因为挂了报文而松动：零值 scope 必须什么都看不到。
	if hidden, err := d.ListFindingsForExport(FindingFilter{}, []int64{withPacket}, true); err != nil {
		t.Fatal(err)
	} else if len(hidden) != 0 {
		t.Fatalf("零值 scope 必须导出不到任何漏洞，实际 %d 条", len(hidden))
	}
}

// 批量读取本身：一次查询覆盖多个漏洞，分组正确，「未指定接口」排最前。
func TestListFindingPacketsForFindingsGroupsAndOrders(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("报文批量读取测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	fid, err := d.AddFinding(tk.ID, 0, "越权", "未鉴权接口", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(fid)

	ctx := context.Background()
	// asset_id=0（未指定接口）与一个具体接口各一份。
	if _, err = d.SaveRetestPacket(ctx, fid, 0, nil, RetestPacketInput{RawRequest: "GET /a HTTP/1.1\r\nHost: h\r\n\r\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`INSERT INTO finding_packets(finding_id,asset_id,source,raw_request)
		VALUES($1,$2,'llm','GET /b HTTP/1.1\r\nHost: h\r\n\r\n')`, fid, 999); err != nil {
		t.Fatal(err)
	}

	got, err := d.ListFindingPacketsForFindings([]int64{fid, 12345})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("应只分组出有报文的漏洞，实际 %d 组", len(got))
	}
	list := got[fid]
	if len(list) != 2 {
		t.Fatalf("应读到 2 份报文，实际 %d", len(list))
	}
	if list[0].AssetID != 0 || list[1].AssetID != 999 {
		t.Fatalf("未指定接口的报文应排最前，实际顺序 %d,%d", list[0].AssetID, list[1].AssetID)
	}

	if empty, err := d.ListFindingPacketsForFindings(nil); err != nil || len(empty) != 0 {
		t.Fatalf("空 id 列表应直接返回空 map: %v %v", empty, err)
	}
}

// CSV 导出只需要报文数量与接口 id：轻量查询不能拉正文，但分组与排序口径必须和
// ListFindingPacketsForFindings 完全一致，否则 CSV 与 Markdown 会对不上。
func TestListFindingPacketRefsForFindingsSkipsBodies(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("报文轻量读取测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	fid, err := d.AddFinding(tk.ID, 0, "越权", "未鉴权接口", "high", "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteFinding(fid)

	ctx := context.Background()
	if _, err = d.SaveRetestPacket(ctx, fid, 0, nil, RetestPacketInput{
		RawRequest:   "GET /a HTTP/1.1\r\nHost: h\r\nCookie: <会话 Cookie>\r\n\r\n",
		GroundedRefs: []string{"src/main/java/com/x/A.java:1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`INSERT INTO finding_packets(finding_id,asset_id,source,raw_request)
		VALUES($1,$2,'llm','GET /b HTTP/1.1\r\nHost: h\r\n\r\n')`, fid, 999); err != nil {
		t.Fatal(err)
	}

	refs, err := d.ListFindingPacketRefsForFindings([]int64{fid, 12345})
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 {
		t.Fatalf("应只分组出有报文的漏洞，实际 %d 组", len(refs))
	}
	list := refs[fid]
	if len(list) != 2 {
		t.Fatalf("应读到 2 份报文，实际 %d", len(list))
	}
	// 排序口径必须与完整查询一致：未指定接口排最前。
	if list[0].AssetID != 0 || list[1].AssetID != 999 {
		t.Fatalf("排序口径与完整查询不一致: %d,%d", list[0].AssetID, list[1].AssetID)
	}
	// 正文、依据、校验结果一律不加载——这正是这条查询存在的意义。
	for _, p := range list {
		if p.RawRequest != "" || p.RawResponse != "" || len(p.GroundedRefs) != 0 || !p.Validation.CheckedAt.IsZero() {
			t.Fatalf("轻量查询不应加载正文/依据/校验结果: %+v", p)
		}
	}

	// withPacketBodies=false 走轻量路径，并如实标记正文未加载。
	fs, err := d.ListFindingsForExport(FindingFilter{Scope: FindingScope{All: true}}, []int64{fid}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || len(fs[0].Packets) != 2 {
		t.Fatalf("轻量导出应仍能给出报文数量: %+v", fs)
	}
	if fs[0].PacketBodiesLoaded {
		t.Fatal("withPacketBodies=false 时 PacketBodiesLoaded 必须为 false")
	}
	if fs[0].Packets[0].RawRequest != "" {
		t.Fatal("轻量导出不应带正文")
	}
	// withPacketBodies=true 走完整路径。
	fs, err = d.ListFindingsForExport(FindingFilter{Scope: FindingScope{All: true}}, []int64{fid}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !fs[0].PacketBodiesLoaded || fs[0].Packets[0].RawRequest == "" {
		t.Fatalf("完整导出必须带正文: %+v", fs[0].Packets[0])
	}

	if empty, err := d.ListFindingPacketRefsForFindings(nil); err != nil || len(empty) != 0 {
		t.Fatalf("空 id 列表应直接返回空 map: %v %v", empty, err)
	}
}
