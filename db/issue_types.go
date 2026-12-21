package db

import "strings"

// 漏洞问题类型是一套受控词表，用于 MCP 的语义检索。它不替代模型填写的原始
// vulnclass（后者是自由文本），而是把常见的中英文表述归到稳定代码。标签是可以
// 被召回和修订的线索，不是经过人工确认的漏洞结论。
const (
	IssueAccessIDOR      = "access_control.idor"
	IssueAccessPrivEsc   = "access_control.privilege_escalation"
	IssueAccessGeneral   = "access_control.general"
	IssueAuthMissing     = "authentication.missing"
	IssueAuthBypass      = "authentication.bypass"
	IssueTypesVersion    = "issue-types-v1"
	IssueOriginAIAudit   = "audit_agent"
	IssueOriginRule      = "rule_inferred"
	IssueOriginLegacy    = "legacy_rule_inferred"
	IssueOriginRechecked = "rule_reclassified"
)

// IssueTypeDef 描述一个稳定问题类型及其展示名称。
type IssueTypeDef struct {
	Code  string `json:"code"`
	Label string `json:"label"`
	Group string `json:"group"`
}

// IssueTypeCatalog 固定顺序，输出稳定。新增类型须同时补充分类/检索规则和测试。
var IssueTypeCatalog = []IssueTypeDef{
	{IssueAccessIDOR, "越权 / 对象级访问控制缺陷", "access_control"},
	{IssueAccessPrivEsc, "越权 / 权限提升", "access_control"},
	{IssueAccessGeneral, "越权 / 通用访问控制缺陷", "access_control"},
	{IssueAuthMissing, "未授权访问 / 缺少认证", "authentication"},
	{IssueAuthBypass, "认证或鉴权绕过", "authentication"},
}

// IssueConcept 把用户的自然语言词映射到一组问题类型，并带有用于补充召回的
// 同义表达。structured tags 负责覆盖换了写法的记录，字面词负责兜底旧数据。
type IssueConcept struct {
	Key     string
	Label   string
	Codes   []string
	Aliases []string
	Keyword []string
}

// IssueConcepts 是用户在 MCP 里表达“越权 / 未授权”等意图时的受控扩展。
// 认可的问题类型优先由结构化标签回答；别名只用于关键词兜底和排序加权。
var IssueConcepts = []IssueConcept{
	{
		Key: "privilege_escalation", Label: "越权",
		Codes:   []string{IssueAccessIDOR, IssueAccessPrivEsc, IssueAccessGeneral, IssueAuthBypass},
		Aliases: []string{"越权", "越权访问", "权限越权", "越权漏洞", "访问控制缺陷", "水平越权", "垂直越权", "idor", "bola", "权限绕过"},
		Keyword: []string{"越权", "idor", "bola", "水平越权", "垂直越权", "权限提升", "提权", "privilege escalation", "broken access control", "未校验归属", "未校验资源归属", "未校验对象归属", "权限校验缺失", "缺少权限校验"},
	},
	{
		Key: "unauthorized_access", Label: "未授权访问",
		Codes:   []string{IssueAuthMissing, IssueAuthBypass},
		Aliases: []string{"未授权", "未授权访问", "未鉴权", "未认证", "无需登录", "匿名访问", "认证缺失", "unauthorized", "unauthenticated", "missing authentication"},
		Keyword: []string{"未授权访问", "未授权", "未鉴权", "未认证", "无需登录", "无需认证", "匿名访问", "匿名可访问", "缺少认证", "缺少身份认证", "认证缺失", "unauthenticated", "missing authentication"},
	},
	{
		Key: "idor", Label: "对象级越权（IDOR）",
		Codes:   []string{IssueAccessIDOR},
		Aliases: []string{"idor", "bola", "水平越权", "对象级越权", "不安全的直接对象引用"},
		Keyword: []string{"idor", "bola", "水平越权", "越权读取", "越权查看", "越权修改", "越权删除", "未校验归属"},
	},
	{
		Key: "missing_auth", Label: "缺少认证",
		Codes:   []string{IssueAuthMissing},
		Aliases: []string{"未鉴权", "未认证", "无需登录", "匿名访问", "未授权访问", "missing authentication", "unauthenticated"},
		Keyword: []string{"未授权访问", "未鉴权", "无需登录", "无需认证", "匿名访问", "缺少认证", "认证缺失", "unauthenticated"},
	},
	{
		Key: "authorization_bypass", Label: "鉴权绕过",
		Codes:   []string{IssueAuthBypass},
		Aliases: []string{"鉴权绕过", "认证绕过", "权限绕过", "authentication bypass", "authorization bypass"},
		Keyword: []string{"鉴权绕过", "认证绕过", "权限绕过", "authentication bypass", "authorization bypass"},
	},
}

// ValidIssueType reports whether code is a known controlled issue type.
func ValidIssueType(code string) bool {
	for _, d := range IssueTypeCatalog {
		if d.Code == code {
			return true
		}
	}
	return false
}

// IssueTypeLabel returns the display label for a known code.
func IssueTypeLabel(code string) string {
	for _, d := range IssueTypeCatalog {
		if d.Code == code {
			return d.Label
		}
	}
	return code
}

func issueTypeOrder(code string) int {
	for i, d := range IssueTypeCatalog {
		if d.Code == code {
			return i
		}
	}
	return len(IssueTypeCatalog)
}

// NormalizeIssueTypes keeps only controlled codes, de-duplicated and in catalog order.
func NormalizeIssueTypes(input []string) []string {
	seen := map[string]bool{}
	for _, raw := range input {
		code := strings.ToLower(strings.TrimSpace(raw))
		if ValidIssueType(code) {
			seen[code] = true
		}
	}
	out := make([]string, 0, len(seen))
	for _, d := range IssueTypeCatalog {
		if seen[d.Code] {
			out = append(out, d.Code)
		}
	}
	return out
}

func containsAnyFold(text string, words []string) bool {
	for _, word := range words {
		if strings.Contains(text, strings.ToLower(word)) {
			return true
		}
	}
	return false
}

// ClassifyIssueTypes infers controlled issue types from the short, high-signal
// fields (title, original vulnclass, summary). Evidence and report are deliberately
// excluded: remediation advice such as “防止越权” must not turn an XSS into an
// access-control finding. The inference is lexical and deterministic, suitable for
// historical backfill; audits can provide explicit controlled tags at write time.
func ClassifyIssueTypes(vulnclass, name, summary string) []string {
	text := strings.ToLower(strings.Join([]string{vulnclass, name, summary}, " \n "))
	if strings.TrimSpace(text) == "" {
		return []string{}
	}
	seen := map[string]bool{}

	// Object-level authorization.
	if containsAnyFold(text, []string{
		"idor", "bola", "broken object level authorization", "insecure direct object reference",
		"水平越权", "对象级越权", "越权访问", "越权读取", "越权查看", "越权修改", "越权删除", "越权操作",
		"未校验归属", "未校验资源归属", "未校验对象归属", "资源归属校验缺失", "归属校验缺失",
		"越权访问他人", "越权读取他人", "越权查看他人", "越权修改他人", "越权删除他人",
	}) {
		seen[IssueAccessIDOR] = true
	}
	// Vertical / function-level authorization.
	if containsAnyFold(text, []string{
		"垂直越权", "权限提升", "提权", "privilege escalation", "bfla", "broken function level authorization",
		"功能级越权", "角色越权", "越权访问管理员", "越权访问后台", "越权进入管理后台",
		"普通用户可访问管理员", "低权限用户可访问管理员", "低权限访问管理员接口",
	}) {
		seen[IssueAccessPrivEsc] = true
	}
	// Authentication missing: an anonymous/unauthenticated caller is enough.
	if containsAnyFold(text, []string{
		"未授权访问", "未授权", "未鉴权", "未认证", "无需登录", "无需认证", "匿名访问", "匿名可访问",
		"缺少认证", "缺少身份认证", "认证缺失", "无鉴权", "missing authentication", "unauthenticated",
		"without authentication", "anonymous access",
	}) {
		seen[IssueAuthMissing] = true
	}
	// Explicit bypass wording is kept separate from generic privilege escalation.
	if containsAnyFold(text, []string{
		"鉴权绕过", "认证绕过", "身份认证绕过", "权限绕过", "authentication bypass", "authorization bypass", "auth bypass",
	}) {
		seen[IssueAuthBypass] = true
	}
	// Generic access-control wording.
	if containsAnyFold(text, []string{
		"越权", "broken access control", "访问控制缺陷", "权限校验缺失", "缺少权限校验", "未校验权限",
		"权限检查缺失", "缺失权限校验", "缺失权限检查", "missing authorization", "improper access control",
	}) {
		seen[IssueAccessGeneral] = true
	}
	out := make([]string, 0, len(seen))
	for _, d := range IssueTypeCatalog {
		if seen[d.Code] {
			out = append(out, d.Code)
		}
	}
	return out
}

// ResolveFindingIssueTypes prefers explicit controlled tags supplied by the audit
// agent. Only when none are supplied does it fall back to lexical inference.
func ResolveFindingIssueTypes(explicit []string, vulnclass, name, summary string) (tags []string, origin string) {
	if tags = NormalizeIssueTypes(explicit); len(tags) > 0 {
		return tags, IssueOriginAIAudit
	}
	return ClassifyIssueTypes(vulnclass, name, summary), IssueOriginRule
}

// refreshFindingIssueTypes recomputes derived tags after a human edits the title
// or original vulnclass. Explicit model tags are intentionally replaced here:
// once a person changes the classification text, the old AI tags may no longer
// describe the finding.
func (d *DB) refreshFindingIssueTypes(id int64, origin string) error {
	var vulnclass, name, summary string
	if err := d.QueryRow(`SELECT COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,'') FROM findings WHERE id=$1`, id).Scan(&vulnclass, &name, &summary); err != nil {
		return err
	}
	tags := NormalizeIssueTypes(ClassifyIssueTypes(vulnclass, name, summary))
	if len(tags) == 0 {
		origin = ""
	}
	_, err := d.Exec(`UPDATE findings SET issue_types=$2::text[], issue_types_origin=$3 WHERE id=$1`, id, tags, origin)
	return err
}

// migrateFindingIssueTypes backfills historical findings once. The version key
// allows a future classifier revision to run deliberately without re-tagging on
// every startup. Existing non-empty tags are never overwritten here.
func (d *DB) migrateFindingIssueTypes() error {
	const settingKey = "migration_finding_issue_types_v1"
	if v, ok, err := d.GetSetting(settingKey); err != nil || (ok && v == "done") {
		return err
	}
	rows, err := d.Query(`SELECT id, COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,'') FROM findings WHERE cardinality(issue_types)=0`)
	if err != nil {
		return err
	}
	type pending struct {
		id                    int64
		vulnclass, name, text string
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.vulnclass, &p.name, &p.text); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, p := range todo {
		tags := NormalizeIssueTypes(ClassifyIssueTypes(p.vulnclass, p.name, p.text))
		origin := IssueOriginLegacy
		if len(tags) == 0 {
			origin = ""
		}
		if _, err := d.Exec(`UPDATE findings SET issue_types=$2::text[], issue_types_origin=$3 WHERE id=$1 AND cardinality(issue_types)=0`, p.id, tags, origin); err != nil {
			return err
		}
	}
	return d.SetSetting(settingKey, "done")
}
