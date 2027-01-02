package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := sevRank[fs[i].Severity], sevRank[fs[j].Severity]
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "未分类"))
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告)。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# 漏洞发现汇总报告\n\n")
	fmt.Fprintf(&b, "- **生成时间**：%s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **发现总数**：%d 个\n\n", len(items))

	// 摘要:各严重等级计数。
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## 摘要\n\n")
	b.WriteString("| 严重等级 | 数量 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_无匹配的漏洞。_\n")
		return b.String()
	}

	b.WriteString("## 漏洞明细\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
		}
		if rule := strings.TrimSpace(f.SourceRuleID); rule != "" {
			fmt.Fprintf(&b, "- **来源规则**：%s\n", rule)
		}
		if lead := strings.TrimSpace(f.SourceLead); lead != "" {
			fmt.Fprintf(&b, "- **来源线索**：%s\n", lead)
		}
		fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
		}
		fmt.Fprintf(&b, "- **发现时间**：%s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**证据：**\n\n```\n%s\n```\n\n", e)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("**详细报告：**\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(historyImpactMarkdown(f.HistoryImpact, 4))
		b.WriteString(findingTrafficMarkdown(f, false, 4))
		b.WriteString(findingPacketsMarkdown(f, false, 4))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
	}
	if rule := strings.TrimSpace(f.SourceRuleID); rule != "" {
		fmt.Fprintf(&b, "- **来源规则**：%s\n", rule)
	}
	if lead := strings.TrimSpace(f.SourceLead); lead != "" {
		fmt.Fprintf(&b, "- **来源线索**：%s\n", lead)
	}
	fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
	}
	fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## 详细报告\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(historyImpactMarkdown(f.HistoryImpact, 2))
	b.WriteString(findingTrafficMarkdown(f, true, 2))
	b.WriteString(findingPacketsMarkdown(f, true, 2))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
// 截断必须落在 rune 边界并保留 `_#id.md` 后缀:按字节硬切会切在汉字中间产生
// 非法 UTF-8,zip 条目不置 UTF-8 标志时 Windows 解压就会乱码,编号也会被切掉。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	prefix := sev + "_" + title
	prefix = strings.ToValidUTF8(prefix, "_")
	prefix = unsafeFilenameChars.ReplaceAllString(prefix, "_")
	prefix = strings.Trim(prefix, "._")

	suffix := fmt.Sprintf("_#%d.md", f.ID)
	const maxLen = 120
	limit := maxLen - len(suffix)
	if limit < 0 {
		limit = 0
	}
	if len(prefix) > limit {
		cut := 0
		for i, r := range prefix {
			n := i + utf8.RuneLen(r)
			if n > limit {
				break
			}
			cut = n
		}
		prefix = prefix[:cut]
	}
	prefix = strings.TrimRight(prefix, "._")
	if prefix == "" {
		prefix = "finding"
	}
	return prefix + suffix
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
// 复测报文同理只给数量与对应接口,正文走 Markdown/JSON/zip。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "名称", "类别", "严重等级", "状态", "所属任务", "发现时间", "概述", "流量证据数量", "流量证据ID", "复测报文数量", "复测报文接口", "版本影响", "来源规则", "来源线索"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
			fmt.Sprint(len(f.Packets)), findingPacketAssetIDs(f),
			strings.TrimSpace(historyImpactText(f.HistoryImpact)),
			strings.TrimSpace(f.SourceRuleID),
			strings.TrimSpace(f.SourceLead),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

// findingPacketAssetIDs 列出报文对应的接口资产 id；0（未指定接口）写成 0，
// 不省略——「有一份报文但不知道它覆盖哪个接口」这件事必须看得见。
func findingPacketAssetIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.Packets))
	for _, p := range f.Packets {
		if p == nil {
			continue
		}
		ids = append(ids, fmt.Sprint(p.AssetID))
	}
	return strings.Join(ids, ",")
}

// findingTrafficMarkdown 渲染漏洞的「关联流量证据」（真实抓包，不是推演报文）。
//
// level 是本小节的标题层级。汇总报告里漏洞本身是 ###，本小节必须落在它下面（####），
// 否则会跳到比所属漏洞更高的层级，渲染出来像是独立章节；单条报告里漏洞是 #，用 ##。
// level<2 时按 2 兜底，避免生成没有标题的正文。
func findingTrafficMarkdown(f *db.DBFinding, attachments bool, level int) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	if level < 2 {
		level = 2
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\n%s 关联流量证据\n\n", strings.Repeat("#", level))
	fmt.Fprintf(&out, "证据版本：%d；绑定数量：%d。\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("证据已变更，详细报告待更新。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **证据 #%d · %s** — `%s %s`，状态码 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [请求报文](evidence/%d/%d/request.http) · [响应报文](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}

// findingPacketsMarkdown 渲染漏洞的「AI 推演复测报文」（finding_packets）。
//
// 它是模型依据源码推演的复测用例，**不是抓包证据**——导出件脱离页面上下文后很容易
// 被误读成真实流量，所以标题和正文都显式写明。校验未通过的报文照样导出，但 errors /
// warnings 一并带上：能不能用由看报告的人判断，而不是悄悄丢掉（详情页也是这么做的）。
//
// attachments=true 时给出 zip 内原始报文文件的相对路径（md-zip 打包用）。
//
// level 是报文小节的标题层级。汇总报告里漏洞本身是 ###，报文必须落在它下面（####），
// 否则报文小节会跳到比所属漏洞更高的层级，渲染出来像是独立章节；单条报告里漏洞是 #，
// 报文用 ##。level<2 时按 2 兜底，避免生成没有标题的正文。
//
// 元数据（依据/假设/校验消息/接口标签）全部按纯文本转义：它们来自模型输出，直接拼进
// Markdown 时，模型写进去的链接、图片或强调标记会被查看器当作报告内容渲染——
// `![x](http://…)` 甚至会在打开导出件时自动发起外部请求。正文有围栏保护，元数据没有。
func findingPacketsMarkdown(f *db.DBFinding, attachments bool, level int) string {
	if len(f.Packets) == 0 {
		return ""
	}
	if level < 2 {
		level = 2
	}
	// 正文没加载（Packets 只是归属引用）时绝不能渲染报文：那样导出的会是「空请求报文」，
	// 看报告的人会以为模型没写正文。CSV 走这条轻量路径，但它只读数量与接口 id，不会调到这里。
	if !f.PacketBodiesLoaded {
		return ""
	}
	section := strings.Repeat("#", level)
	item := strings.Repeat("#", level+1)

	var out strings.Builder
	fmt.Fprintf(&out, "\n%s AI 推演复测报文（非抓包证据）\n\n", section)
	fmt.Fprintf(&out, "共 %d 份，按涉及接口各一份。报文由模型依据源码推演，仅供复测参考，不能作为漏洞成立的依据。\n\n", len(f.Packets))
	for i, p := range f.Packets {
		if p == nil {
			continue
		}
		fmt.Fprintf(&out, "%s 报文 %d · %s\n\n", item, i+1, mdInlineCode(packetTargetLabel(p)))
		fmt.Fprintf(&out, "- **来源**：%s\n", packetSourceLabel(p.Source))
		fmt.Fprintf(&out, "- **校验**：%s\n", packetValidLabel(p))
		if p.Revision > 1 {
			fmt.Fprintf(&out, "- **修订次数**：%d\n", p.Revision)
		}
		if !p.UpdatedAt.IsZero() {
			fmt.Fprintf(&out, "- **更新时间**：%s\n", p.UpdatedAt.Format("2006-01-02 15:04:05"))
		}
		writePacketStrings(&out, "源码依据", p.GroundedRefs)
		writePacketStrings(&out, "假设取值", p.Assumptions)
		writePacketStrings(&out, "校验错误", p.Validation.Errors)
		writePacketStrings(&out, "校验警告", p.Validation.Warnings)
		if attachments {
			fmt.Fprintf(&out, "- **原始文件**：[请求报文](packets/%d/%d/request.http)", f.ID, p.AssetID)
			if strings.TrimSpace(p.RawResponse) != "" {
				fmt.Fprintf(&out, " · [响应报文](packets/%d/%d/response.http)", f.ID, p.AssetID)
			}
			out.WriteString("\n")
		}
		out.WriteString("\n**请求报文（预览）：**\n\n")
		out.WriteString(httpCodeBlock(p.RawRequest))
		if resp := strings.TrimSpace(p.RawResponse); resp != "" {
			out.WriteString("**响应报文（推断，预览）：**\n\n")
			out.WriteString(httpCodeBlock(p.RawResponse))
		}
	}
	if !attachments {
		out.WriteString("> 以上为报文预览：Markdown 渲染会规整换行，需要逐字节原文时请用「导出 ZIP」取 `packets/` 下的 `.http` 文件。\n\n")
	}
	return out.String()
}

// packetTargetLabel 用报文自己声明的方法/路径/Host 描述它打的是哪个接口；
// asset_id=0 的报文必须显示成「未指定接口」，否则会被误读成覆盖了全部涉及资产。
func packetTargetLabel(p *db.FindingPacket) string {
	iface := "未指定接口"
	if p.AssetID > 0 {
		iface = fmt.Sprintf("接口资产 #%d", p.AssetID)
	}
	target := strings.TrimSpace(strings.TrimSpace(p.Validation.Method) + " " + strings.TrimSpace(p.Validation.Path))
	host := strings.TrimSpace(p.Validation.Host)
	switch {
	case target == "" && host == "":
		return iface
	case target == "":
		return iface + " · Host " + host
	case host == "":
		return iface + " · " + target
	default:
		return iface + " · " + target + " · Host " + host
	}
}

func packetSourceLabel(source string) string {
	switch source {
	case db.RetestPacketSourceManual:
		return "人工修订（manual）"
	case db.RetestPacketSourceLLM:
		return "模型推演（llm）"
	default:
		return nz(source, "未知")
	}
}

func packetValidLabel(p *db.FindingPacket) string {
	if p.Valid {
		return "通过"
	}
	if len(p.Validation.Errors) > 0 {
		return fmt.Sprintf("未通过（%d 项错误，见下）", len(p.Validation.Errors))
	}
	return "未通过"
}

// mdInlineCode 把一段不可信文本包成 Markdown 行内代码，让它按原文展示。
//
// 报文元数据（源码依据、假设取值、校验消息、接口标签）全部来自模型输出或人工录入，
// 直接拼进 Markdown 时，模型写进去的 `![x](http://…)` 会被查看器当成图片——打开导出件
// 就自动向外部发请求；`[点我](…)` 会变成可点链接；`**…**` / “ `…` “ 会改变排版。
// 正文有围栏保护不受影响，元数据没有。
//
// 逐字符转义做不到「按原文展示」：GFM 的**自动链接**会把裸 URL 变成可点 `<a>`（转义掉
// `[ ] ( )` 也拦不住，`https://x` 本身就能成链），`1. ` 开头的行会被解析成**嵌套有序列表**。
// 这两样都不依赖标记字符，所以转义覆盖不到。行内代码里 GFM 不做自动链接、不解析列表标记、
// 也不处理强调/图片/HTML，是唯一可靠的做法。
//
// 围栏长度按内容自适应（CommonMark 允许任意长度的反引号串作行内代码围栏），并在内容
// 首尾贴反引号时补一个空格——否则围栏会被内容里的反引号提前闭合。
// 换行压成空格：行内代码不能跨行，跨行会让后面的内容掉出代码范围。
// 内容里的 `/`、`.`、`:` 与中文原样保留，源码依据 `src/main/java/com/x/UserController.java:88`
// 仍可直接复制去核对。
func mdInlineCode(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
	n := longestBacktickRun(s) + 1
	if n < 1 {
		n = 1
	}
	fence := strings.Repeat("`", n)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

// longestBacktickRun 返回 s 里最长的一段连续反引号的长度，单次扫描。
func longestBacktickRun(s string) int {
	longest, cur := 0, 0
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			cur++
			if cur > longest {
				longest = cur
			}
			continue
		}
		cur = 0
	}
	return longest
}

func writePacketStrings(out *strings.Builder, title string, items []string) {
	clean := make([]string, 0, len(items))
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			clean = append(clean, item)
		}
	}
	if len(clean) == 0 {
		return
	}
	fmt.Fprintf(out, "- **%s**：\n", title)
	for _, item := range clean {
		fmt.Fprintf(out, "  - %s\n", mdInlineCode(item))
	}
}

// httpCodeBlock 把一段报文包进围栏。围栏长度按内容自适应：报文里出现 ``` 时固定三反引号
// 会提前闭合，导出件里的报文就散架了。
//
// 围栏长度取 max(3, 最长连续反引号 + 1)，用单次扫描求最长段。旧实现是
// `for strings.Contains(body, fence) { fence += "`" }`：每加长一个反引号就全量重扫一遍，
// 全反引号的 256 KB 报文（报文上限）实测要 5 秒以上，且输入翻倍耗时翻四倍——导出几十份
// 这种报文就能把 CPU 打满。
//
// **下限 3 不能省**：只取「最长 + 1」时，不含反引号的普通报文（也就是绝大多数报文）会得到
// 长度为 1 的围栏，Markdown 把它当**行内代码**而不是代码块——换行被压成空格，报文渲染成
// 一行，头部结构全看不出来。CommonMark 要求围栏至少 3 个反引号。
//
// 末尾的 CR/LF 不再剥掉：HTTP 报文靠头部后的空行分隔头部与正文，剥掉后这段内容直接复制
// 出去就不是合法请求了。逐字节原文始终以 zip 里 packets/ 下的 .http 为准，这里只是预览。
func httpCodeBlock(body string) string {
	n := longestBacktickRun(body) + 1
	if n < 3 {
		n = 3
	}
	fence := strings.Repeat("`", n)
	return fence + "http\n" + body + "\n" + fence + "\n\n"
}
