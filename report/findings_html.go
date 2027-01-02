package report

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"
)

// 发现页「导出」的 HTML 形态:一个自包含、可离线打开的单文件报告。
//
// 和 Markdown 导出的信息口径保持一致(摘要 / 按严重等级排序 / 抓包证据 / AI 推演
// 复测报文),差别只在于渲染方式。单文件不携带 evidence/ 与 packets/ 附件,所以抓包
// 证据只展示头部与绑定信息,完整正文仍要走 ZIP 导出。
//
// 安全边界比 Markdown 更硬:Markdown 查看器默认不执行 HTML,导出的 .html 一旦被打开
// 就是本机 file:// 上下文。报告正文由模型生成,可能带 <script>、事件属性、javascript:
// 链接或 <img src="http://…">;后者会在打开文件的瞬间向外部发起请求。因此正文先经
// goldmark 渲染,再走 bluemonday 白名单清洗。CSP 阻止资源加载,只允许模板自带的目录脚本。

var findingsMarkdown = goldmark.New(goldmark.WithExtensions(extension.GFM))

var findingsHTMLSanitizer = bluemonday.UGCPolicy()

//go:embed findings_html.js
var findingsHTMLScriptSource string

var findingsHTMLScript = strings.ReplaceAll(findingsHTMLScriptSource, "\r\n", "\n")
var findingsHTMLScriptHash = func() string {
	sum := sha256.Sum256([]byte(findingsHTMLScript))
	return base64.StdEncoding.EncodeToString(sum[:])
}()

var severityHTML = map[string]struct{ label, class string }{
	db.SeverityCritical: {"严重", "critical"},
	db.SeverityHigh:     {"高危", "high"},
	db.SeverityMedium:   {"中危", "medium"},
	db.SeverityLow:      {"低危", "low"},
}

var statusHTML = map[string]string{
	db.FindingPending:       "待处理",
	db.FindingInProgress:    "处理中",
	db.FindingConfirmed:     "已确认",
	db.FindingResolved:      "已处理",
	db.FindingFixed:         "已修复",
	db.FindingFalsePositive: "误报",
	db.FindingIgnored:       "忽略",
	db.FindingDuplicate:     "重复",
	db.FindingRiskAccepted:  "风险接受",
}

type findingsHTMLPage struct {
	GeneratedAt  string
	Total        int
	Tasks        int
	Unassigned   int
	Critical     int
	High         int
	Medium       int
	Low          int
	Other        int
	OpenCritical int
	OpenHigh     int
	Statuses     []findingHTMLStatus
	Findings     []findingHTML
	Script       template.JS
	ScriptHash   string
}

type findingHTMLStatus struct {
	Key, Label string
}

type findingHTML struct {
	ID           int64
	Anchor       string
	Severity     string // 用于 CSS class
	SeverityName string
	Title        string
	VulnClass    string
	SourceRuleID string
	SourceLead   string
	Status       string
	StatusKey    string
	Task         string
	CreatedAt    string
	Summary      string
	Evidence     string
	History      string
	Report       template.HTML
	Highlights   template.HTML
	Traffic      *trafficHTML
	Packets      *packetsHTML
}

type trafficHTML struct {
	Version  int64
	Count    int
	Stale    bool
	Bindings []bindingHTML
}

type bindingHTML struct {
	ID       int64
	Role     string
	Method   string
	URL      string
	Status   int
	Note     string
	ReqHead  string
	RespHead string
}

type packetsHTML struct {
	Count int
	Items []packetHTML
}

type packetHTML struct {
	Index        int
	Label        string
	Source       string
	Valid        string
	Revision     int
	UpdatedAt    string
	GroundedRefs []string
	Assumptions  []string
	Errors       []string
	Warnings     []string
	Request      string
	Response     string
}

// FindingsHTML 把一批 findings 渲染成一份自包含的单文件 HTML 报告。
func FindingsHTML(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	page := findingsHTMLPage{
		GeneratedAt: generatedAt.Format("2006-01-02 15:04:05"),
		Total:       len(items),
		Findings:    make([]findingHTML, 0, len(items)),
		Script:      template.JS(findingsHTMLScript),
		ScriptHash:  findingsHTMLScriptHash,
	}
	tasks := make(map[int64]struct{})
	statuses := make(map[string]string)
	for _, f := range items {
		view := buildFindingHTML(f)
		statuses[view.StatusKey] = view.Status
		page.Findings = append(page.Findings, view)
		if f.TaskID != nil && *f.TaskID > 0 {
			tasks[*f.TaskID] = struct{}{}
		} else {
			page.Unassigned++
		}
		open := view.StatusKey == db.FindingPending || view.StatusKey == db.FindingInProgress || view.StatusKey == db.FindingConfirmed
		switch f.Severity {
		case db.SeverityCritical:
			page.Critical++
			if open {
				page.OpenCritical++
			}
		case db.SeverityHigh:
			page.High++
			if open {
				page.OpenHigh++
			}
		case db.SeverityMedium:
			page.Medium++
		case db.SeverityLow:
			page.Low++
		default:
			page.Other++
		}
	}
	page.Tasks = len(tasks)
	for key, label := range statuses {
		page.Statuses = append(page.Statuses, findingHTMLStatus{Key: key, Label: label})
	}
	sort.Slice(page.Statuses, func(i, j int) bool { return page.Statuses[i].Key < page.Statuses[j].Key })

	var buf bytes.Buffer
	// 模板是常量、数据全部来自结构体,Execute 只会因写入失败出错;bytes.Buffer 不会失败。
	_ = findingsHTMLTemplate.Execute(&buf, page)
	return buf.String()
}

func buildFindingHTML(f *db.DBFinding) findingHTML {
	meta, ok := severityHTML[f.Severity]
	if !ok {
		meta = struct{ label, class string }{strings.ToUpper(nz(f.Severity, "INFO")), "info"}
	}
	status := nz(strings.TrimSpace(f.Status), db.FindingPending)
	out := findingHTML{
		ID:           f.ID,
		Anchor:       "finding-" + strconv.FormatInt(f.ID, 10),
		Severity:     meta.class,
		SeverityName: meta.label,
		Title:        findingTitle(f),
		VulnClass:    f.VulnClass,
		SourceRuleID: strings.TrimSpace(f.SourceRuleID),
		SourceLead:   strings.TrimSpace(f.SourceLead),
		Status:       nz(statusHTML[status], status),
		StatusKey:    status,
		Task:         strings.TrimSpace(f.TaskDescription),
		CreatedAt:    f.CreatedAt.Format("2006-01-02 15:04:05"),
		Summary:      strings.TrimSpace(f.Summary),
		Evidence:     strings.TrimSpace(f.Evidence),
		History:      historyImpactText(f.HistoryImpact),
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		out.Report, out.Highlights = findingReportHTML(rep)
	}
	out.Traffic = buildTrafficHTML(f)
	out.Packets = buildPacketsHTML(f)
	return out
}

func buildTrafficHTML(f *db.DBFinding) *trafficHTML {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return nil
	}
	t := &trafficHTML{Version: f.EvidenceVersion, Count: len(f.TrafficBindings), Stale: stale}
	for _, b := range f.TrafficBindings {
		t.Bindings = append(t.Bindings, bindingHTML{
			ID:       b.ID,
			Role:     b.Role,
			Method:   b.Snapshot.Method,
			URL:      b.Snapshot.URL,
			Status:   b.Snapshot.Status,
			Note:     strings.TrimSpace(b.Note),
			ReqHead:  b.Snapshot.ReqHead,
			RespHead: b.Snapshot.RespHead,
		})
	}
	return t
}

func buildPacketsHTML(f *db.DBFinding) *packetsHTML {
	// 正文未加载时不能渲染报文:否则会输出「空请求报文」,看报告的人会以为模型没写正文。
	// 这与 Markdown 导出、ZIP 导出是同一条约束。
	if !f.PacketBodiesLoaded || len(f.Packets) == 0 {
		return nil
	}
	p := &packetsHTML{}
	for _, item := range f.Packets {
		if item == nil {
			continue
		}
		p.Count++
		pk := packetHTML{
			Index:        p.Count,
			Label:        packetTargetLabel(item),
			Source:       packetSourceLabel(item.Source),
			Valid:        packetValidLabel(item),
			Revision:     item.Revision,
			GroundedRefs: cleanStrings(item.GroundedRefs),
			Assumptions:  cleanStrings(item.Assumptions),
			Errors:       cleanStrings(item.Validation.Errors),
			Warnings:     cleanStrings(item.Validation.Warnings),
			Request:      item.RawRequest,
			Response:     item.RawResponse,
		}
		if !item.UpdatedAt.IsZero() {
			pk.UpdatedAt = item.UpdatedAt.Format("2006-01-02 15:04:05")
		}
		p.Items = append(p.Items, pk)
	}
	if p.Count == 0 {
		return nil
	}
	return p
}

func findingReportHTML(markdown string) (full, highlights template.HTML) {
	source := []byte(markdown)
	document := findingsMarkdown.Parser().Parse(text.NewReader(source))
	renderer := findingsMarkdown.Renderer()
	var report, excerpt bytes.Buffer
	if err := renderer.Render(&report, source, document); err != nil {
		return template.HTML(template.HTMLEscapeString(markdown)), ""
	}
	full = template.HTML(findingsHTMLSanitizer.SanitizeBytes(report.Bytes()))
	sectionLevel := 0
	for block := document.FirstChild(); block != nil; block = block.NextSibling() {
		if heading, ok := block.(*ast.Heading); ok {
			label := strings.TrimSpace(strings.TrimRight(strings.TrimSpace(string(heading.Text(source))), ":："))
			switch label {
			case "影响与危害", "影响范围", "受影响范围", "修复建议", "修复方案":
				sectionLevel = heading.Level
			default:
				if heading.Level <= sectionLevel {
					sectionLevel = 0
				}
			}
		}
		if sectionLevel > 0 {
			if err := renderer.Render(&excerpt, source, block); err != nil {
				return full, ""
			}
		}
	}
	return full, template.HTML(findingsHTMLSanitizer.SanitizeBytes(excerpt.Bytes()))
}

func cleanStrings(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

var findingsHTMLTemplate = template.Must(template.New("findings-html").Parse(findingsHTMLTemplateText))

const findingsHTMLTemplateText = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'sha256-{{.ScriptHash}}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>漏洞发现报告 · {{.GeneratedAt}}</title>
<style>
:root{
  --bg:#f4f6f7;--card:#fff;--ink:#1f292b;--muted:#526062;--line:#dce3e4;--accent:#146854;
  --crit:#a52241;--high:#9f4318;--med:#795c08;--low:#176483;
}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.7 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.page{max-width:1312px;margin:0 auto;padding:0 24px}
.report-header{background:var(--card);border-bottom:1px solid var(--line);padding:20px 0 14px}
.brand{color:var(--accent);font-size:12px;font-weight:700}
.report-header h1{margin:2px 0 4px;font-size:26px;line-height:1.3}
.report-meta,.risk-summary{display:flex;flex-wrap:wrap;gap:4px 18px;margin:0;color:var(--muted);font-size:13px}
.risk-summary{margin-top:10px;padding-top:10px;border-top:1px solid var(--line);gap:4px 16px;font-variant-numeric:tabular-nums}
.risk-summary strong{color:var(--ink)}
.risk-summary .risk{font-weight:650}
.risk-summary .pending-risk{margin-inline-start:auto}
.critical{--risk:var(--crit);--tint:#fbeef1}.high{--risk:var(--high);--tint:#fcf0e8}
.medium{--risk:var(--med);--tint:#f7f3e4}.low{--risk:var(--low);--tint:#e8f4f8}
.risk{color:var(--risk,var(--muted))}
.report-layout{display:grid;grid-template-columns:minmax(260px,312px) minmax(0,1fr);align-items:start;gap:20px;padding-top:20px}
.directory{position:sticky;top:12px;min-width:0;border:1px solid var(--line);border-radius:8px;background:var(--card)}
summary{cursor:pointer;overflow-wrap:anywhere}
.directory > summary{padding:10px 14px;font-weight:700;min-height:44px}
.directory-count{float:right;color:var(--muted);font-size:12px;font-weight:400;font-variant-numeric:tabular-nums}
.directory-panel{display:flex;flex-direction:column;max-height:max(160px,calc(100dvh - 144px));border-top:1px solid var(--line)}
.filters{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;padding:12px;border-bottom:1px solid var(--line)}
.filters label{display:grid;gap:3px;color:var(--muted);font-size:12px}
.filters .search{grid-column:1/-1}
.filters input,.filters select{width:100%;min-width:0;min-height:36px;padding:5px 8px;border:1px solid #b8c5c6;border-radius:5px;background:var(--card);color:var(--ink);font:inherit;font-size:14px}
.directory-list{overflow:auto;overscroll-behavior:contain;list-style:none;padding:0;margin:0}
.directory-list li + li{border-top:1px solid var(--line)}
.directory-list a{display:block;padding:9px 12px;border-inline-start:3px solid transparent;color:var(--ink);line-height:1.45;overflow-wrap:anywhere}
.directory-list a:hover,.directory-list a[aria-current]{background:#edf6f3;text-decoration:none}
.directory-list a[aria-current]{border-inline-start-color:var(--accent)}
.directory-list a:focus-visible{outline-offset:-3px}
.row-meta{display:flex;gap:4px 8px;flex-wrap:wrap;color:var(--muted);font-size:12px;margin-bottom:3px}
.row-meta .id,.fid{font-variant-numeric:tabular-nums}
.row-title{font-size:13px;font-weight:600}
.finding{min-width:0;padding:18px 22px;margin-bottom:14px;background:var(--card);border:1px solid var(--line);border-inline-start:3px solid var(--risk,var(--line));border-radius:8px;scroll-margin-top:14px;overflow-wrap:anywhere}
.finding:target{border-color:var(--accent);border-inline-start-color:var(--risk,var(--accent))}
.finding-head{margin-bottom:12px}
.finding-head h2{margin:4px 0 0;font-size:19px;line-height:1.45}
.finding-meta{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px;color:var(--muted);font-size:12px}
.fid{font-weight:600}
.sev{display:inline-block;padding:1px 6px;border-radius:4px;background:var(--tint,#edf1f2);color:var(--risk,var(--muted));font-weight:650}
.facts{display:flex;flex-wrap:wrap;gap:5px 18px;margin:0 0 12px;color:var(--muted);font-size:12px}
.facts div{display:flex;flex-wrap:wrap;gap:0 6px;min-width:0}
.facts dd{margin:0;color:var(--ink)}
.finding h3{font-size:14px;margin:0 0 4px}
.finding h4{font-size:13px;margin:12px 0 5px;color:var(--muted)}
.prewrap{white-space:pre-wrap;margin:0}
.highlights{margin:12px 0}
.dim,.hint{color:var(--muted);font-size:13px;margin:0 0 8px}
.warn{color:#884516;background:#fdf4e7;border-inline-start:2px solid #ac6425;padding:6px 10px;font-size:13px;margin:8px 0}

pre{margin:0 0 10px;padding:10px 12px;background:#f4f6f7;border:1px solid var(--line);border-radius:5px;overflow:auto;font:13px/1.65 ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;white-space:pre-wrap;overflow-wrap:anywhere}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:.92em}
pre code{background:none;border:0;border-radius:0;padding:0}
table{width:100%;border-collapse:collapse;margin:8px 0 14px;font-size:13px}
th,td{border:1px solid var(--line);padding:8px 11px;text-align:left;vertical-align:top}
th{background:#f4f6f7;color:var(--muted);font-weight:600}
tbody tr:nth-child(even){background:#fafbfd}
td{word-break:break-word}

.disclosures{margin-top:14px;border-top:1px solid var(--line)}
.disclosure + .disclosure{border-top:1px solid var(--line)}
.disclosure > summary{padding:7px 2px;font-size:13px;font-weight:600;color:var(--accent)}
.detail-count{color:var(--muted);font-weight:400}
.detail-body{padding:1px 2px 8px}
.evidence-entry{border-inline-start:2px solid var(--line);padding:2px 8px;margin:8px 0}
.evidence-entry > summary{font-size:13px;font-weight:600}
.evidence-entry[open] > summary{margin-bottom:8px}
.refs,.errs,.warns{margin:0 0 12px;padding-left:20px}
.refs li,.errs li,.warns li{margin:2px 0}
.refs code{background:#fff;border:1px solid var(--line);border-radius:4px;padding:0 5px}
.errs{color:#b91c1c}
.warns{color:#92400e}

.empty{margin:14px 0;padding:24px;text-align:center;color:var(--muted);background:var(--card);border:1px solid var(--line);border-radius:8px}
.md{font-size:14px}
.md h1,.md h2,.md h3,.md h4{padding:0;border:0;line-height:1.5}
.md h1{font-size:19px;margin:6px 0 10px}
.md h2{font-size:16px;margin:14px 0 5px}
.md h3{font-size:15px;margin:20px 0 8px}
.md h4{font-size:14px;margin:16px 0 6px}
.md > :first-child{margin-top:0}
.md p{margin:0 0 8px}
.md ul,.md ol{margin:0 0 12px;padding-left:22px}
.md li{margin:3px 0}
.md code{background:#f1f5f9;border:1px solid var(--line);border-radius:4px;padding:1px 5px}
.md table{margin:12px 0 16px}
.md blockquote{margin:12px 0;padding:8px 16px;border-left:3px solid #cbd5e1;background:#f7f9fc;border-radius:0 8px 8px 0;color:#475569}
.md blockquote p{margin:0}
.md hr{border:0;border-top:1px solid var(--line);margin:22px 0}
.md img{max-width:100%}

footer{margin:18px 0 24px;padding-top:12px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}

@media (max-width:820px){
  .page{padding:0 12px}
  .report-header{padding:14px 0 10px}
  .report-header h1{font-size:23px}
  .risk-summary .pending-risk{margin-inline-start:0}
  .report-layout{display:block;padding-top:12px}
  .directory{top:0;z-index:1;margin-bottom:10px}
  .directory-panel{max-height:56dvh}
  .finding{padding:14px;scroll-margin-top:60px}
}
@media print{
  body{background:#fff}
  .page{max-width:none;padding:0}
  .report-layout{display:block}
  .directory,#no-results,.printing .highlights{display:none!important}
  .finding[hidden]{display:block!important}
  .finding-head,summary{break-after:avoid}
}
</style>
</head>
<body>
<header class="report-header">
  <div class="page">
    <div class="brand">Artex 代码审计</div>
    <h1>漏洞发现报告</h1>
    <p class="report-meta">
      <span>报告范围：{{if .Tasks}}{{.Tasks}} 个任务{{if .Unassigned}} · {{.Unassigned}} 条未关联任务{{end}}{{else if .Total}}{{.Total}} 条未关联任务{{else}}无发现{{end}}</span>
      <span>生成时间：{{.GeneratedAt}}</span>
    </p>
    <p class="risk-summary">
      <strong>共 {{.Total}} 条</strong>
      <span class="risk critical">严重 {{.Critical}}</span><span class="risk high">高危 {{.High}}</span>
      <span class="risk medium">中危 {{.Medium}}</span><span class="risk low">低危 {{.Low}}</span>
      {{if .Other}}<span>其他 {{.Other}}</span>{{end}}
      <span class="pending-risk">待处置：<strong id="open-critical">严重 {{.OpenCritical}}</strong> · <strong id="open-high">高危 {{.OpenHigh}}</strong></span>
    </p>
  </div>
</header>

<main class="page">
  {{if .Findings}}
  <div class="report-layout">
    <details id="directory" class="directory" open>
      <summary>发现目录 <span class="directory-count" aria-live="polite"><span id="match-count">{{.Total}}</span> / {{.Total}} 条</span></summary>
      <nav class="directory-panel" aria-label="发现目录">
        <div id="filters" class="filters" hidden>
          <label class="search">搜索<input id="finding-search" type="search" placeholder="标题或编号" autocomplete="off"></label>
          <label>严重等级<select id="severity-filter">
            <option value="">全部</option>
            {{if .Critical}}<option value="critical">严重</option>{{end}}
            {{if .High}}<option value="high">高危</option>{{end}}
            {{if .Medium}}<option value="medium">中危</option>{{end}}
            {{if .Low}}<option value="low">低危</option>{{end}}
            {{if .Other}}<option value="info">其他</option>{{end}}
          </select></label>
          <label>处置状态<select id="status-filter">
            <option value="">全部</option>
            {{range .Statuses}}<option value="{{.Key}}">{{.Label}}</option>{{end}}
          </select></label>
        </div>
        <ol id="directory-list" class="directory-list">
          {{range .Findings}}
          <li data-severity="{{.Severity}}" data-status="{{.StatusKey}}"><a href="#{{.Anchor}}">
            <span class="row-meta"><span class="id">#{{.ID}}</span><span class="risk {{.Severity}}">{{.SeverityName}}</span><span>{{.Status}}</span></span>
            <span class="row-title">{{.Title}}</span>
          </a></li>
          {{end}}
        </ol>
      </nav>
    </details>
    <div class="finding-list">
      <p id="no-results" class="empty" hidden>没有符合筛选条件的发现。</p>
  {{range .Findings}}
  <article class="finding {{.Severity}}" id="{{.Anchor}}" tabindex="-1">
    <header class="finding-head">
      <div class="finding-meta"><span class="fid">#{{.ID}}</span><span class="sev">{{.SeverityName}}</span><span>{{.Status}}</span></div>
      <h2>{{.Title}}</h2>
    </header>

    <dl class="facts">
      {{if .VulnClass}}<div><dt>类别</dt><dd>{{.VulnClass}}</dd></div>{{end}}
      {{if .SourceRuleID}}<div><dt>来源规则</dt><dd>{{.SourceRuleID}}</dd></div>{{end}}
      {{if .SourceLead}}<div><dt>来源线索</dt><dd>{{.SourceLead}}</dd></div>{{end}}
      {{if .Task}}<div><dt>所属任务</dt><dd>{{.Task}}</dd></div>{{end}}
      <div><dt>发现时间</dt><dd>{{.CreatedAt}}</dd></div>
    </dl>

    {{if .Summary}}<section><h3>概述</h3><p class="prewrap">{{.Summary}}</p></section>{{end}}
    {{with .Traffic}}{{if .Stale}}<p class="warn">证据已变更，详细报告待更新。</p>{{end}}{{end}}
    {{if .Highlights}}<section class="highlights md" aria-label="影响与修复">{{.Highlights}}</section>{{end}}

    {{if or .Report .Evidence .Traffic .Packets .History}}
    <div class="disclosures">
    {{if .Report}}<details class="disclosure"><summary>完整报告</summary><div class="detail-body md">{{.Report}}</div></details>{{end}}
    {{if .Evidence}}<details class="disclosure"><summary>证据原文</summary><div class="detail-body"><pre>{{.Evidence}}</pre></div></details>{{end}}
    {{if .History}}<details class="disclosure"><summary>版本影响</summary><div class="detail-body"><pre>{{.History}}</pre></div></details>{{end}}
    {{with .Traffic}}
    <details class="disclosure">
      <summary>关联流量证据 <span class="detail-count">{{.Count}} 条</span></summary>
      <div class="detail-body">
      <p class="dim">证据版本：{{.Version}}</p>
      {{if .Bindings}}
      {{range .Bindings}}
      <details class="evidence-entry">
        <summary>证据 #{{.ID}} · {{.Role}} · {{.Method}} {{.URL}} → {{.Status}}</summary>
        {{if .Note}}<p class="prewrap">{{.Note}}</p>{{end}}
        {{if .ReqHead}}<h4>请求头</h4><pre>{{.ReqHead}}</pre>{{end}}
        {{if .RespHead}}<h4>响应头</h4><pre>{{.RespHead}}</pre>{{end}}
      </details>
      {{end}}
      {{end}}
      <p class="hint">单文件报告不携带抓包正文；完整请求/响应请使用「导出 ZIP」或在平台内查看。</p>
      </div>
    </details>
    {{end}}

    {{with .Packets}}
    <details class="disclosure">
      <summary>AI 推演复测报文（非抓包证据） <span class="detail-count">{{.Count}} 份</span></summary>
      <div class="detail-body">
      <p class="warn">报文由模型依据源码推演，仅供复测参考，不能作为漏洞成立的依据。</p>
      {{range .Items}}
      <details class="evidence-entry packet">
        <summary>报文 {{.Index}} · {{.Label}}</summary>
        <div class="packet-body">
          <dl class="facts">
            <div><dt>来源</dt><dd>{{.Source}}</dd></div>
            <div><dt>校验</dt><dd>{{.Valid}}</dd></div>
            {{if gt .Revision 1}}<div><dt>修订次数</dt><dd>{{.Revision}}</dd></div>{{end}}
            {{if .UpdatedAt}}<div><dt>更新时间</dt><dd>{{.UpdatedAt}}</dd></div>{{end}}
          </dl>
          {{if .GroundedRefs}}<h4>源码依据</h4><ul class="refs">{{range .GroundedRefs}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
          {{if .Assumptions}}<h4>假设取值</h4><ul class="refs">{{range .Assumptions}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
          {{if .Errors}}<h4>校验错误</h4><ul class="errs">{{range .Errors}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
          {{if .Warnings}}<h4>校验警告</h4><ul class="warns">{{range .Warnings}}<li><code>{{.}}</code></li>{{end}}</ul>{{end}}
          <h4>请求报文</h4>
          <pre>{{.Request}}</pre>
          {{if .Response}}<h4>响应报文（推断）</h4><pre>{{.Response}}</pre>{{end}}
        </div>
      </details>
      {{end}}
      </div>
    </details>
    {{end}}
    </div>
    {{end}}
  </article>
  {{end}}
    </div>
  </div>
  {{else}}
  <p class="empty">无匹配的漏洞。</p>
  {{end}}

  <footer>由 Artex 代码审计平台生成 · {{.GeneratedAt}}</footer>
</main>
{{if .Findings}}<script>{{.Script}}</script>{{end}}
</body>
</html>
`
