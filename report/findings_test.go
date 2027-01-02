package report

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// 导出件此前完全不含 AI 推演复测报文（finding_packets）：详情页「原始数据包」里看得到，
// 导出后就没了。这组用例守住「导出必须带上报文，且必须标明它不是抓包证据」。

func packetFinding() *db.DBFinding {
	return &db.DBFinding{
		ID:                 7,
		VulnClass:          "越权",
		Name:               "未鉴权接口",
		Severity:           "high",
		Status:             "pending",
		Summary:            "摘要",
		Evidence:           "src/main/java/com/x/UserController.java:88",
		CreatedAt:          time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC),
		PacketBodiesLoaded: true,
		Packets: []*db.FindingPacket{{
			FindingID: 7,
			AssetID:   42,
			Source:    db.RetestPacketSourceLLM,
			RawRequest: "GET /api/user?id=1 HTTP/1.1\r\n" +
				"Host: app.example.com\r\n" +
				"Cookie: <你的会话>\r\n\r\n",
			RawResponse:  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"id\":1}",
			GroundedRefs: []string{"src/main/java/com/x/UserController.java:88"},
			Assumptions:  []string{"id 取值来自真实业务数据"},
			Validation: db.PacketValidation{
				Valid:    true,
				Method:   "GET",
				Path:     "/api/user?id=1",
				Host:     "app.example.com",
				Warnings: []string{"参数 id 未在锚定接口的 params 里登记"},
			},
			Valid:     true,
			Revision:  2,
			UpdatedAt: time.Date(2026, 12, 4, 8, 30, 0, 0, time.UTC),
		}},
	}
}

func TestFindingsMarkdownIncludesPackets(t *testing.T) {
	md := FindingsMarkdown([]*db.DBFinding{packetFinding()}, time.Now())
	for _, want := range []string{
		"AI 推演复测报文（非抓包证据）",
		"不能作为漏洞成立的依据",
		"接口资产 #42",
		"GET /api/user?id=1",
		"Host: app.example.com",
		"模型推演（llm）",
		"**校验**：通过",
		"修订次数**：2",
		"源码依据",
		"src/main/java/com/x/UserController.java:88",
		"假设取值",
		"校验警告",
		"参数 id 未在锚定接口的 params 里登记",
		"GET /api/user?id=1 HTTP/1.1",
		"HTTP/1.1 200 OK",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("汇总报告缺少 %q\n---\n%s", want, md)
		}
	}
	// 汇总报告不带附件相对路径（那是 md-zip 才有意义的链接）。
	if strings.Contains(md, "packets/7/42/request.http") {
		t.Fatalf("汇总报告不应出现 zip 内相对路径:\n%s", md)
	}
}

func TestSingleFindingMarkdownIncludesPacketsWithAttachments(t *testing.T) {
	md := SingleFindingMarkdown(packetFinding(), time.Now())
	for _, want := range []string{
		"## AI 推演复测报文（非抓包证据）",
		"[请求报文](packets/7/42/request.http)",
		"[响应报文](packets/7/42/response.http)",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("单条报告缺少 %q\n---\n%s", want, md)
		}
	}
}

// 未通过校验的报文照样导出，但错误必须跟着走——否则看报告的人无法判断能不能用。
func TestPacketsExportKeepsInvalidPacketWithErrors(t *testing.T) {
	f := packetFinding()
	f.Packets[0].Valid = false
	f.Packets[0].Validation.Valid = false
	f.Packets[0].Validation.Errors = []string{"请求头 Cookie 必须用 <占位符>，不得编造真实凭证"}

	md := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(md, "**校验**：未通过") {
		t.Fatalf("未通过校验的报文必须标成未通过:\n%s", md)
	}
	if !strings.Contains(md, "不得编造真实凭证") {
		t.Fatalf("校验错误必须导出:\n%s", md)
	}
}

// asset_id=0 的报文必须显示「未指定接口」：把它显示成某个接口会让人误以为覆盖了全部资产。
func TestPacketWithoutAssetShowsUnassigned(t *testing.T) {
	f := packetFinding()
	f.Packets[0].AssetID = 0
	f.Packets[0].Validation.Method = ""
	f.Packets[0].Validation.Path = ""
	f.Packets[0].Validation.Host = ""

	md := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(md, "未指定接口") {
		t.Fatalf("asset_id=0 的报文必须显示未指定接口:\n%s", md)
	}
}

// 报文正文里出现 ``` 时，固定三反引号围栏会提前闭合，报文在导出件里就散架了。
func TestHTTPCodeBlockEscapesBacktickFence(t *testing.T) {
	block := httpCodeBlock("POST /x HTTP/1.1\r\n\r\n```not-a-fence")
	if !strings.Contains(block, "````http") {
		t.Fatalf("围栏应随内容加长:\n%s", block)
	}
	if !strings.HasSuffix(block, "````\n\n") {
		t.Fatalf("围栏应以加长后的反引号收尾:\n%s", block)
	}
}

func TestFindingsExportShowsSourceLeadFields(t *testing.T) {
	f := packetFinding()
	f.SourceRuleID = "audit.java.sql-concat-taint"
	f.SourceLead = "audit.java.sql-concat-taint@src/main/java/com/x/UserController.java:88"
	md := FindingsMarkdown([]*db.DBFinding{f}, time.Now())
	for _, want := range []string{"**来源规则**", f.SourceRuleID, "**来源线索**", f.SourceLead} {
		if !strings.Contains(md, want) {
			t.Fatalf("summary markdown missing %q:\n%s", want, md)
		}
	}
	single := SingleFindingMarkdown(f, time.Now())
	for _, want := range []string{"**来源规则**", f.SourceRuleID, "**来源线索**", f.SourceLead} {
		if !strings.Contains(single, want) {
			t.Fatalf("single markdown missing %q:\n%s", want, single)
		}
	}
	csv := string(FindingsCSV([]*db.DBFinding{f}))
	for _, want := range []string{"来源规则", "来源线索", f.SourceRuleID, f.SourceLead} {
		if !strings.Contains(csv, want) {
			t.Fatalf("CSV missing %q:\n%s", want, csv)
		}
	}
	html := FindingsHTML([]*db.DBFinding{f}, time.Now())
	for _, want := range []string{"来源规则", f.SourceRuleID, "来源线索", f.SourceLead} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing %q", want)
		}
	}
}

func TestFindingsCSVHasPacketColumns(t *testing.T) {
	csv := string(FindingsCSV([]*db.DBFinding{packetFinding()}))
	for _, want := range []string{"复测报文数量", "复测报文接口", ",1,42"} {
		if !strings.Contains(csv, want) {
			t.Fatalf("CSV 缺少 %q\n---\n%s", want, csv)
		}
	}
}

// 没有报文时不能凭空多出一节标题。
func TestNoPacketsRendersNothing(t *testing.T) {
	f := packetFinding()
	f.Packets = nil
	if got := findingPacketsMarkdown(f, true, 2); got != "" {
		t.Fatalf("无报文时应返回空串，实际:\n%s", got)
	}
	md := SingleFindingMarkdown(f, time.Now())
	if strings.Contains(md, "AI 推演复测报文") {
		t.Fatalf("无报文时不应出现报文小节:\n%s", md)
	}
}

// ---- P2：元数据必须按纯文本转义 ----
//
// 报文正文有围栏保护，元数据（源码依据/假设/校验消息/接口标签）没有：模型输出里的
// `![x](http://…)` 会被查看器当图片渲染，打开导出件就自动向外部发请求。

func injectionFinding() *db.DBFinding {
	f := packetFinding()
	f.Packets[0].GroundedRefs = []string{"![tracker](https://evil.example/ping?leak=1)"}
	f.Packets[0].Assumptions = []string{"[点我](https://evil.example/phish)", "**伪造加粗** 与 `行内代码`"}
	f.Packets[0].Validation.Warnings = []string{"警告里带 ![img](https://evil.example/w.png)"}
	f.Packets[0].Validation.Path = "/a](https://evil.example) [x"
	return f
}

// 注入的标记不能以「会被渲染」的形态出现：元数据整体包在行内代码里，所以原文照旧、
// 但查看器不会把它当图片/链接/强调。这比逐字符转义可靠——转义拦不住 GFM 自动链接。
func TestPacketMetadataIsEscaped(t *testing.T) {
	md := SingleFindingMarkdown(injectionFinding(), time.Now())
	// 内容本身仍要在——脱敏式地整段丢掉不可接受。
	for _, want := range []string{"evil.example/ping", "evil.example/phish", "evil.example/w.png", "伪造加粗"} {
		if !strings.Contains(md, want) {
			t.Fatalf("元数据内容被丢了，缺少 %q:\n%s", want, md)
		}
	}
	// 每条元数据都必须在行内代码里（反引号包住），这是不可渲染的保证。
	for _, bad := range []string{"![tracker](", "[点我](", "![img]("} {
		idx := strings.Index(md, bad)
		if idx < 0 {
			continue // 该条未出现在本夹具里
		}
		lineStart := strings.LastIndex(md[:idx], "\n") + 1
		line := md[lineStart : strings.Index(md[idx:], "\n")+idx]
		if !strings.HasPrefix(strings.TrimSpace(line), "- `") {
			t.Fatalf("注入内容 %q 未包在行内代码里:\n%s", bad, line)
		}
	}
	// 元数据不得出现在裸文本行里：分组标题行之外，每行都要是行内代码。
	for _, line := range strings.Split(md, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- **") || trimmed == "" || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, ">") || strings.HasPrefix(trimmed, "**") ||
			strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "- **原始文件**") {
			continue
		}
		if strings.HasPrefix(trimmed, "- ") && !strings.HasPrefix(trimmed, "- `") {
			t.Fatalf("元数据行未包成行内代码: %q", line)
		}
	}
}

// 元数据必须整体落在行内代码里：GFM 的自动链接与列表识别不依赖任何标记字符，
// 逐字符转义拦不住「裸 URL 变成 <a>」和「1. 开头变成 <ol>」。
func TestPacketMetadataIsInlineCode(t *testing.T) {
	f := packetFinding()
	f.Packets[0].GroundedRefs = []string{"详见 https://evil.example/phish", "1. 第一步先登录"}
	f.Packets[0].Assumptions = []string{"host 取 https://app.example.com"}
	f.Packets[0].Validation.Warnings = []string{"2. 顺序不对"}
	var out strings.Builder
	writePacketStrings(&out, "源码依据", f.Packets[0].GroundedRefs)
	writePacketStrings(&out, "假设取值", f.Packets[0].Assumptions)
	writePacketStrings(&out, "校验警告", f.Packets[0].Validation.Warnings)
	got := out.String()
	// 每条元数据都要被反引号包住，行内代码里 GFM 不做自动链接、不解析列表。
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if strings.HasPrefix(line, "- **") {
			continue // 分组标题行
		}
		if !strings.HasPrefix(strings.TrimSpace(line), "- `") || !strings.HasSuffix(strings.TrimSpace(line), "`") {
			t.Fatalf("元数据未包成行内代码: %q\n---\n%s", line, got)
		}
	}
	// 裸 URL 必须原样出现在代码里（不转义、不丢内容）。
	if !strings.Contains(got, "https://evil.example/phish") {
		t.Fatalf("裸 URL 被改写或丢失:\n%s", got)
	}
}

// 标题里的接口标签同样要包成行内代码，否则路径里的 URL 会被自动链接。
func TestPacketTargetLabelIsInlineCode(t *testing.T) {
	f := packetFinding()
	f.Packets[0].Validation.Host = "https://evil.example"
	md := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(md, "### 报文 1 · `") {
		t.Fatalf("报文标题里的接口标签未包成行内代码:\n%s", md)
	}
}

// 行内代码不能打散源码依据：路径里的 / . : 必须原样保留，否则没法复制去核对。
func TestInlineCodeKeepsSourceRefCopyable(t *testing.T) {
	got := mdInlineCode("src/main/java/com/x/UserController.java:88")
	if got != "`src/main/java/com/x/UserController.java:88`" {
		t.Fatalf("源码依据被改写: %q", got)
	}
}

// 元数据里的换行必须压成空格：行内代码不能跨行，跨行会让后面内容掉出代码范围。
func TestInlineCodeFlattensNewlines(t *testing.T) {
	got := mdInlineCode("第一行\n第二行\r\n第三行")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("元数据不应保留换行: %q", got)
	}
	if !strings.Contains(got, "第一行") || !strings.Contains(got, "第三行") {
		t.Fatalf("压平换行时丢了内容: %q", got)
	}
}

// 内容自带反引号时围栏要加长，首尾贴反引号时要补空格——否则围栏被提前闭合。
// CommonMark 会剥掉行内代码首尾各一个空格，所以补空格后渲染结果仍是原文。
func TestInlineCodeHandlesBackticks(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"含 `反引号`", "`` 含 `反引号` ``"},
		{"`开头", "`` `开头 ``"},
		{"结尾`", "`` 结尾` ``"},
		{"```三连", "```` ```三连 ````"},
		{"中间`单个", "``中间`单个``"},
	} {
		if got := mdInlineCode(tc.in); got != tc.want {
			t.Fatalf("mdInlineCode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// ---- P1：围栏长度必须有下限 3 ----

// 只取「最长连续反引号 + 1」时，不含反引号的普通报文（绝大多数报文）会得到长度为 1 的
// 围栏，Markdown 把它当**行内代码**而不是代码块——换行被压成空格，报文渲染成一行。
// CommonMark 要求围栏至少 3 个反引号。
func TestFenceHasMinimumThreeBackticks(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"普通报文（无反引号）", "GET /api/user/1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n", 3},
		{"空报文", "", 3},
		{"含 1 个反引号", "GET /x HTTP/1.1\r\n\r\n`", 3},
		{"含 2 个反引号", "GET /x HTTP/1.1\r\n\r\n``", 3},
		{"含 3 个反引号", "GET /x HTTP/1.1\r\n\r\n```", 4},
		{"含 4 个反引号", "GET /x HTTP/1.1\r\n\r\n````", 5},
	} {
		block := httpCodeBlock(tc.body)
		fence := block[:strings.Index(block, "http")]
		if len(fence) != tc.want {
			t.Fatalf("%s: 围栏长度 = %d, want %d\n---\n%q", tc.name, len(fence), tc.want, block)
		}
		// 收尾围栏必须与开头等长，否则代码块不闭合。
		if !strings.HasSuffix(block, strings.Repeat("`", tc.want)+"\n\n") {
			t.Fatalf("%s: 收尾围栏长度不一致:\n%q", tc.name, block)
		}
	}
}

// ---- P3：围栏长度必须单次扫描得出 ----

// 旧实现 `for strings.Contains(body, fence) { fence += "`" }` 是 O(n²)：全反引号的
// 256 KB 报文（报文上限）实测 5 秒以上，输入翻倍耗时翻四倍。这里用超时守住回归——
// 单次扫描下 256 KB 应当是毫秒级。
func TestFenceLengthIsSinglePass(t *testing.T) {
	body := strings.Repeat("`", 256<<10)
	done := make(chan string, 1)
	go func() { done <- httpCodeBlock(body) }()
	select {
	case block := <-done:
		if !strings.HasPrefix(block, strings.Repeat("`", len(body)+1)+"http\n") {
			t.Fatalf("围栏长度应为最长连续反引号+1")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("围栏计算超过 5 秒：O(n²) 回归了")
	}
}

// 围栏长度取「最长连续反引号 + 1」，而不是别的口径。
func TestLongestBacktickRun(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
	}{
		{"", 0},
		{"no backtick", 0},
		{"`", 1},
		{"```", 3},
		{"a``b```c", 3},
		{"``````", 6},
	} {
		if got := longestBacktickRun(tc.in); got != tc.want {
			t.Fatalf("longestBacktickRun(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// ---- P4：内嵌报文是预览，不能剥掉头部结束空行 ----

// 剥掉末尾 CR/LF 后，HTTP 报文头部与正文之间的空行就没了——这段内容直接复制出去
// 不是合法请求。zip 里 packets/*.http 是逐字节原文，markdown 内嵌只是预览。
func TestPreviewKeepsHeaderTerminator(t *testing.T) {
	raw := "GET /api/user/1 HTTP/1.1\r\nHost: app.example.com\r\n\r\n"
	block := httpCodeBlock(raw)
	if !strings.Contains(block, "Host: app.example.com\r\n\r\n") {
		t.Fatalf("头部结束空行被剥掉，内嵌内容不是可用的 HTTP 请求:\n%q", block)
	}
	if !strings.Contains(block, "GET /api/user/1 HTTP/1.1") {
		t.Fatalf("起始行丢了:\n%q", block)
	}
}

// 汇总报告里报文小节必须落在所属漏洞（###）之下，不能跳到更高层级。
func TestSummaryPacketHeadingNestsUnderFinding(t *testing.T) {
	md := FindingsMarkdown([]*db.DBFinding{packetFinding()}, time.Now())
	if !strings.Contains(md, "#### AI 推演复测报文（非抓包证据）") {
		t.Fatalf("汇总报告里报文小节应为 ####（落在 ### 漏洞之下）:\n%s", md)
	}
	if !strings.Contains(md, "##### 报文 1 ·") {
		t.Fatalf("汇总报告里单份报文标题应为 #####:\n%s", md)
	}
	if strings.Contains(md, "\n## AI 推演复测报文") {
		t.Fatalf("汇总报告里报文小节跳到了 ## 层级:\n%s", md)
	}
}

// 单条报告里漏洞是 #，报文小节用 ##。
func TestSingleFindingPacketHeadingLevel(t *testing.T) {
	md := SingleFindingMarkdown(packetFinding(), time.Now())
	if !strings.Contains(md, "\n## AI 推演复测报文（非抓包证据）") {
		t.Fatalf("单条报告里报文小节应为 ##:\n%s", md)
	}
	if !strings.Contains(md, "### 报文 1 ·") {
		t.Fatalf("单条报告里单份报文标题应为 ###:\n%s", md)
	}
}

// 内嵌报文要标明是预览，并指向 zip 里的逐字节原文。
func TestPreviewIsLabelled(t *testing.T) {
	md := FindingsMarkdown([]*db.DBFinding{packetFinding()}, time.Now())
	if !strings.Contains(md, "请求报文（预览）") {
		t.Fatalf("内嵌报文应标明预览:\n%s", md)
	}
	if !strings.Contains(md, "需要逐字节原文时请用「导出 ZIP」") {
		t.Fatalf("预览应指向 zip 内的逐字节原文:\n%s", md)
	}
}

// ---- 关联流量证据：标题层级同样必须落在所属漏洞之下 ----

func trafficFinding() *db.DBFinding {
	f := packetFinding()
	f.TrafficBindings = []db.FindingTrafficBinding{{
		ID:        11,
		FindingID: 7,
		Role:      "exploit",
		Snapshot: db.TrafficEvidenceSnapshot{
			Method: "GET",
			URL:    "https://app.example.com/api/user?id=1",
			Status: 200,
		},
	}}
	return f
}

func TestSummaryTrafficHeadingNestsUnderFinding(t *testing.T) {
	md := FindingsMarkdown([]*db.DBFinding{trafficFinding()}, time.Now())
	if !strings.Contains(md, "#### 关联流量证据") {
		t.Fatalf("汇总报告里流量证据小节应为 ####（落在 ### 漏洞之下）:\n%s", md)
	}
	if strings.Contains(md, "\n## 关联流量证据") {
		t.Fatalf("汇总报告里流量证据小节跳到了 ## 层级:\n%s", md)
	}
}

func TestSingleFindingTrafficHeadingLevel(t *testing.T) {
	md := SingleFindingMarkdown(trafficFinding(), time.Now())
	if !strings.Contains(md, "\n## 关联流量证据") {
		t.Fatalf("单条报告里流量证据小节应为 ##:\n%s", md)
	}
}

// level<2 兜底成 2，不能生成没有标题的正文。
func TestTrafficHeadingLevelFloor(t *testing.T) {
	if got := findingTrafficMarkdown(trafficFinding(), false, 0); !strings.Contains(got, "\n## 关联流量证据") {
		t.Fatalf("level<2 应兜底为 ##:\n%s", got)
	}
	if got := findingTrafficMarkdown(trafficFinding(), false, 1); !strings.Contains(got, "\n## 关联流量证据") {
		t.Fatalf("level=1 应兜底为 ##:\n%s", got)
	}
}

// 没有流量绑定且证据未过期时，仍然不能凭空多出一节标题。
func TestNoTrafficRendersNothing(t *testing.T) {
	f := packetFinding()
	f.TrafficBindings = nil
	f.Report = ""
	if got := findingTrafficMarkdown(f, false, 4); got != "" {
		t.Fatalf("无流量证据时应返回空串，实际:\n%s", got)
	}
}

// ---- HTML 单文件报告 ----

// HTML 报告与 Markdown 保持同一信息口径：摘要、流量证据、推演报文都要在。
func TestFindingsHTMLIncludesFindingsAndPackets(t *testing.T) {
	f := trafficFinding()
	html := FindingsHTML([]*db.DBFinding{f}, time.Now())
	for _, want := range []string{
		"<!DOCTYPE html>",
		"漏洞发现报告",
		"未鉴权接口",
		"AI 推演复测报文（非抓包证据）",
		"接口资产 #42",
		"GET /api/user?id=1 HTTP/1.1",
		"Host: app.example.com",
		"src/main/java/com/x/UserController.java:88",
		"关联流量证据",
		"https://app.example.com/api/user?id=1",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML 报告缺少 %q\n---\n%s", want, html)
		}
	}
}

// 打开导出的 .html 就是本机 file:// 上下文：模型写的脚本、事件属性、图片必须被清洗，
// 否则看报告本身就会执行代码或向外发起请求。
func TestFindingsHTMLSanitizesUntrustedContent(t *testing.T) {
	f := packetFinding()
	f.Name = `<script>alert("title")</script>`
	f.Summary = `<b>加粗</b>`
	f.Report = "## 报告\n\n<script>alert('report')</script>\n\n" +
		"<img src=\"https://evil.example/ping\" onerror=\"alert(1)\">\n\n" +
		"[点我](javascript:alert(1))\n\n" +
		"<iframe src=\"https://evil.example\"></iframe>\n"
	html := FindingsHTML([]*db.DBFinding{f}, time.Now())

	script := "<script>" + findingsHTMLScript + "</script>"
	if !strings.Contains(html, script) || !strings.Contains(html, "script-src 'sha256-") {
		t.Fatal("missing trusted directory script or its content security policy")
	}
	html = strings.Replace(html, script, "", 1)
	for _, bad := range []string{"<script", "<img", "<iframe", "onerror", "javascript:"} {
		if strings.Contains(strings.ToLower(html), bad) {
			t.Fatalf("HTML 报告未清洗 %q\n---\n%s", bad, html)
		}
	}
	// 正文内容不能整段丢掉，只是必须以转义/纯文本形态出现。
	for _, want := range []string{"加粗", "报告", "点我"} {
		if !strings.Contains(html, want) {
			t.Fatalf("清洗时丢了内容 %q\n---\n%s", want, html)
		}
	}
	if !strings.Contains(html, "&lt;b&gt;加粗&lt;/b&gt;") {
		t.Fatalf("摘要应作为纯文本转义:\n%s", html)
	}
}

func TestFindingsHTMLDirectoryAndRiskSummary(t *testing.T) {
	task := int64(8)
	report := FindingsHTML([]*db.DBFinding{
		{ID: 10, TaskID: &task, Severity: db.SeverityCritical, Status: db.FindingFixed},
		{ID: 11, TaskID: &task, Severity: db.SeverityCritical, Status: db.FindingConfirmed, Name: "标题 & 说明"},
		{ID: 12, Severity: db.SeverityHigh},
		{ID: 13, Severity: db.SeverityHigh, Status: db.FindingRiskAccepted},
	}, time.Now())
	for _, want := range []string{
		"报告范围：1 个任务 · 2 条未关联任务",
		`<strong id="open-critical">严重 1</strong>`,
		`<strong id="open-high">高危 1</strong>`,
		`data-severity="critical" data-status="confirmed"><a href="#finding-11">`,
		`data-severity="high" data-status="pending"><a href="#finding-12">`,
		`<option value="pending">待处理</option>`,
		`id="finding-11" tabindex="-1"`,
		"标题 &amp; 说明",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestFindingsHTMLHighlightsAndCollapsedDetails(t *testing.T) {
	finding := trafficFinding()
	finding.Evidence = "原始证据内容"
	finding.Report = "## 影响与危害\n\n影响正文。\n\n### 业务影响\n\n次级描述。\n\n" +
		"## 根因分析\n\n仅完整报告展示。\n\n## **修复建议**\n\n- 回归检查。\n"
	report := FindingsHTML([]*db.DBFinding{finding}, time.Now())
	highlightsStart := strings.Index(report, `<section class="highlights md"`)
	fullReportStart := strings.Index(report, `<details class="disclosure"><summary>完整报告`)
	if highlightsStart < 0 || fullReportStart <= highlightsStart {
		t.Fatal("highlights must precede the collapsed full report")
	}
	highlights := report[highlightsStart:fullReportStart]
	for _, want := range []string{"影响正文。", "次级描述。", "修复建议", "<li>回归检查。</li>"} {
		if !strings.Contains(highlights, want) {
			t.Errorf("highlights missing %q", want)
		}
	}
	if strings.Contains(highlights, "仅完整报告展示。") || !strings.Contains(report[fullReportStart:], "仅完整报告展示。") {
		t.Fatal("content outside the highlights must stay in the full report")
	}
	for _, want := range []string{
		`<details class="disclosure"><summary>证据原文`,
		`<details class="evidence-entry packet">`,
		"原始证据内容",
		"关联流量证据",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("missing collapsed evidence content %q", want)
		}
	}
}

// 正文未加载（CSV 轻量查询那条路径）时不能渲染空报文。
func TestFindingsHTMLSkipsPacketsWhenBodiesNotLoaded(t *testing.T) {
	f := packetFinding()
	f.PacketBodiesLoaded = false
	f.Packets = []*db.FindingPacket{{FindingID: 7, AssetID: 42}}
	html := FindingsHTML([]*db.DBFinding{f}, time.Now())
	if strings.Contains(html, "AI 推演复测报文") {
		t.Fatalf("正文未加载时不应渲染报文小节:\n%s", html)
	}
}

func TestFindingsHTMLEmpty(t *testing.T) {
	html := FindingsHTML(nil, time.Now())
	if !strings.Contains(html, "无匹配的漏洞") {
		t.Fatalf("空报告缺少空状态:\n%s", html)
	}
}

// ---- P3：正文未加载时不能把空正文当「模型没写」导出 ----

func TestPacketRefsOnlyRendersNothing(t *testing.T) {
	f := packetFinding()
	f.PacketBodiesLoaded = false
	f.Packets = []*db.FindingPacket{{FindingID: 7, AssetID: 42}} // 只有归属两列
	if got := findingPacketsMarkdown(f, true, 2); got != "" {
		t.Fatalf("正文未加载时不应渲染报文小节，实际:\n%s", got)
	}
	// 但 CSV 仍要能给出数量与接口 id——它读的就是这两列。
	csv := string(FindingsCSV([]*db.DBFinding{f}))
	if !strings.Contains(csv, ",1,42") {
		t.Fatalf("CSV 应仍能输出报文数量与接口 id:\n%s", csv)
	}
}

// ---- 导出文件名：截断必须落在 rune 边界并保留 #id ----

func TestFindingFilename(t *testing.T) {
	normal := &db.DBFinding{ID: 123, Severity: "critical", Name: "SQL注入"}
	if got, want := FindingFilename(normal), "critical_SQL注入_#123.md"; got != want {
		t.Fatalf("FindingFilename(normal) = %q, want %q", got, want)
	}

	long := &db.DBFinding{ID: 456, Severity: "high", Name: strings.Repeat("非常长的中文漏洞标题", 30)}
	got := FindingFilename(long)
	if !utf8.ValidString(got) {
		t.Fatalf("FindingFilename(long) is not valid UTF-8: %q", got)
	}
	if !strings.HasSuffix(got, "_#456.md") {
		t.Fatalf("FindingFilename(long) lost id suffix: %q", got)
	}
	if len(got) > 120 {
		t.Fatalf("FindingFilename(long) length = %d, want <= 120", len(got))
	}
	if strings.ContainsRune(got, utf8.RuneError) {
		t.Fatalf("FindingFilename(long) contains replacement rune: %q", got)
	}
}
