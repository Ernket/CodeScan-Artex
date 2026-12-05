package server

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 端到端守住「导出必须带 AI 推演复测报文」：db 挂载 → report 渲染 → handler 四种格式。
// 此前四种格式全部漏掉这份内容（详情页「原始数据包」有、导出没有）。
func TestFindingsExportIncludesRetestPackets(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)

	raw := "GET /api/user/1 HTTP/1.1\r\nHost: app.example.com\r\nCookie: <会话 Cookie>\r\n\r\n"
	v, err := s.m.pg.SaveRetestPacket(context.Background(), f.FindingID, 0, nil, db.RetestPacketInput{
		RawRequest:   raw,
		RawResponse:  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1}",
		GroundedRefs: []string{"src/main/java/com/x/UserController.java:88"},
		Generator:    "worker-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Valid {
		t.Fatalf("测试报文应通过校验: %v", v.Errors)
	}

	// md-single / html / csv / json：正文或列里必须能看见报文。
	for _, format := range []string{"md-single", "html", "csv", "json"} {
		w := req("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=%s", f.FindingID, format), "")
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body)
		}
		body := w.Body.String()
		switch format {
		case "md-single", "html":
			for _, want := range []string{"AI 推演复测报文（非抓包证据）", "GET /api/user/1 HTTP/1.1", "src/main/java/com/x/UserController.java:88"} {
				if !strings.Contains(body, want) {
					t.Fatalf("%s 缺少 %q:\n%s", format, want, body)
				}
			}
		case "csv":
			if !strings.Contains(body, "复测报文数量") {
				t.Fatalf("csv 缺少报文列:\n%s", body)
			}
			// CSV 走轻量查询：只要数量与接口 id，不该把报文正文拉进来。
			if strings.Contains(body, "GET /api/user/1 HTTP/1.1") {
				t.Fatalf("csv 不应带报文正文:\n%s", body)
			}
		case "json":
			if !strings.Contains(body, `"packets"`) || !strings.Contains(body, "raw_request") {
				t.Fatalf("json 缺少 packets:\n%s", body)
			}
		}
	}

	// md-zip：报文落成独立文件，且与抓包证据分目录（packets/ vs evidence/）。
	w := req("GET", fmt.Sprintf("/api/exploration/findings/export?scope=selected&ids=%d&format=md-zip", f.FindingID), "")
	if w.Code != 200 {
		t.Fatalf("md-zip: %d %s", w.Code, w.Body)
	}
	archive, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	prefix := fmt.Sprintf("packets/%d/0/", f.FindingID)
	files := map[string]string{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw2, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name] = string(raw2)
	}
	for _, name := range []string{prefix + "request.http", prefix + "response.http", prefix + "packet.json"} {
		if _, ok := files[name]; !ok {
			t.Fatalf("zip 缺少 %s，实际条目: %v", name, packetZipEntryNames(files))
		}
	}
	if files[prefix+"request.http"] != raw {
		t.Fatalf("请求报文被改写:\n%q", files[prefix+"request.http"])
	}
	// markdown 里的相对链接必须指向真实存在的条目。
	linked := false
	for name, body := range files {
		if !strings.HasSuffix(name, ".md") {
			continue
		}
		if strings.Contains(body, prefix+"request.http") {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("单条 markdown 未链接到报文文件: %v", packetZipEntryNames(files))
	}
	// 报文绝不能混进 evidence/ 目录——那是抓包证据的地盘。
	for name := range files {
		if strings.HasPrefix(name, "evidence/") && strings.Contains(name, "packets") {
			t.Fatalf("推演报文混进了证据目录: %s", name)
		}
	}
}

// P3：PacketBodiesLoaded=false 的跳过条件必须**只包住推演报文段**。
//
// 旧实现用 `continue`，命中时会连带跳过后面的 evidence/ 循环——「没有推演报文正文」和
// 「丢掉真实抓包证据」完全是两件事。当前 ZIP 路由总会加载正文，线上触发不到，但这个条件
// 不该有能力影响抓包证据。
func TestZipSkipsOnlyPacketsWhenBodiesNotLoaded(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)

	// 造一份真实抓包证据并绑到漏洞上。
	seedServerEvidenceFlow(t, s, "zip-skip-only", []byte("real-captured-body"))
	if _, err := s.evidenceStore().Bind(context.Background(), f.FindingID,
		[]db.TrafficRef{{TrafficID: "zip-skip-only", Role: "proof"}}); err != nil {
		t.Fatal(err)
	}

	// 再存一份推演报文。
	if _, err := s.m.pg.SaveRetestPacket(context.Background(), f.FindingID, 0, nil, db.RetestPacketInput{
		RawRequest: "GET /api/user/1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
		Generator:  "worker-1",
	}); err != nil {
		t.Fatal(err)
	}

	// 走 db 导出查询，但只要归属两列（模拟 CSV 那条轻量路径）。
	fs, err := s.m.pg.ListFindingsForExport(db.FindingFilter{Scope: db.FindingScope{All: true}}, []int64{f.FindingID}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("应导出 1 条漏洞，实际 %d", len(fs))
	}
	if fs[0].PacketBodiesLoaded {
		t.Fatal("轻量路径不应标记正文已加载")
	}
	// TrafficBindings 由 StageFindingsExport 挂载（导出路径的既有分工）。
	stage := t.TempDir()
	if err := s.evidenceStore().StageFindingsExport(context.Background(), fs, stage, true); err != nil {
		t.Fatal(err)
	}
	if len(fs[0].TrafficBindings) == 0 {
		t.Fatal("应带上流量绑定")
	}

	var buf bytes.Buffer
	if err := writeFindingsEvidenceZip(&buf, fs, stage, time.Now()); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(archive.File))
	for _, entry := range archive.File {
		names = append(names, entry.Name)
	}
	// 抓包证据必须照常落盘——这是这条用例守的核心。
	evidencePrefix := fmt.Sprintf("evidence/%d/", f.FindingID)
	foundEvidence := false
	for _, name := range names {
		if strings.HasPrefix(name, evidencePrefix) {
			foundEvidence = true
		}
	}
	if !foundEvidence {
		t.Fatalf("正文未加载时抓包证据被一起跳过了，实际条目: %v", names)
	}
	// 推演报文则不该落盘（没有正文，硬写会塞空 .http）。
	for _, name := range names {
		if strings.HasPrefix(name, "packets/") {
			t.Fatalf("正文未加载时不应落盘推演报文: %s（全部: %v）", name, names)
		}
	}
}

func packetZipEntryNames(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
