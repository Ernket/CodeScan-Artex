package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

// DBFinding is a row in the standalone findings table. It persists across task
// deletion unless the caller explicitly requests related finding cleanup.
type DBFinding struct {
	HistoryImpact         *sourcehistory.Impact
	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding // populated only for export
	// Packets 是漏洞的「AI 推演复测报文」（finding_packets，按接口各一份）。
	// 只在导出路径填充（ListFindingsForExport），列表/详情查询不带——详情页走
	// ListFindingPackets 单独取。**它不是抓包证据**，导出件里必须显式标注。
	//
	// PacketBodiesLoaded 区分「带正文的完整报文」与「只有归属两列的引用」：CSV 导出只需要
	// 数量与接口 id，走轻量查询省掉全部正文（见 ListFindingPacketRefsForFindings）。
	// 为 false 时 RawRequest/RawResponse/校验结果都是空的，任何要正文的渲染路径都必须
	// 先检查这个标记，否则会把空报文当成「模型没写正文」导出。
	Packets            []*FindingPacket
	PacketBodiesLoaded bool

	ID              int64
	TaskID          *int64
	NodeID          *int64
	VulnClass       string
	Name            string // 漏洞名称(可读标题);为空时前端回退展示 VulnClass
	Severity        string
	Summary         string
	Evidence        string
	Worker          string
	AssetIDs        []int64
	Status          string
	Report          string // 详细报告(Markdown);仅 GetFinding 填充,列表查询不带
	CreatedAt       time.Time
	TaskDescription string // populated via LEFT JOIN on tasks
	// FixedVersion* 在版本修复核验把漏洞标为已修复时记录目标版本；人工把状态
	// 改成已修复时为空。Label/Digest 是快照，版本删除后仍可展示"已修复 · 版本 X"。
	FixedVersionID     string
	FixedVersionLabel  string
	FixedVersionDigest string
	// SourceRuleID / SourceLead 记录该漏洞来源的静态扫描线索（可选，旧数据为空）。
	SourceRuleID string
	SourceLead   string
}

// Finding triage states (findings.status).
const (
	FindingPending       = "pending"        // 待处理
	FindingInProgress    = "in_progress"    // 处理中
	FindingConfirmed     = "confirmed"      // 已确认(真实漏洞,未修复)
	FindingResolved      = "resolved"       // 已处理
	FindingFixed         = "fixed"          // 已修复
	FindingFalsePositive = "false_positive" // 误报
	FindingIgnored       = "ignored"        // 忽略
	FindingDuplicate     = "duplicate"      // 重复
	FindingRiskAccepted  = "risk_accepted"  // 风险接受
)

// ValidFindingStatus reports whether s is a known triage state.
func ValidFindingStatus(s string) bool {
	switch s {
	case FindingPending, FindingInProgress, FindingConfirmed, FindingResolved, FindingFixed,
		FindingFalsePositive, FindingIgnored, FindingDuplicate, FindingRiskAccepted:
		return true
	}
	return false
}

// Finding severity levels (findings.severity).
const (
	SeverityCritical = "critical" // 严重
	SeverityHigh     = "high"     // 高
	SeverityMedium   = "medium"   // 中
	SeverityLow      = "low"      // 低
)

// ValidSeverity reports whether s is a known severity level.
func ValidSeverity(s string) bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return true
	}
	return false
}

// SeverityFallback is what an unrecognized severity is stored as. "medium" is the
// least surprising neutral value: it keeps the finding visible in triage without
// silently promoting garbage to critical or burying it at the bottom.
const SeverityFallback = SeverityMedium

// NormalizeSeverity maps a model-supplied severity onto the four legal levels.
//
// Returns (canonical, raw): canonical always satisfies ValidSeverity, raw is the
// trimmed original when it had to be overridden (and "" when it was already
// legal). Without this, `findings.severity` is a free-text column: the list query
// ranks unknown values as 0 (db/findings.go severity ORDER BY CASE), so a model
// that answers "严重" or "High " would have its finding silently sorted last —
// a high-severity issue becomes invisible at the bottom of the report.
func NormalizeSeverity(s string) (canonical, raw string) {
	v := strings.ToLower(strings.TrimSpace(s))
	// Tolerate the common near-misses instead of discarding the model's intent.
	switch v {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow:
		return v, ""
	case "crit", "blocker", "severe", "urgent":
		return SeverityCritical, strings.TrimSpace(s)
	case "important", "major", "moderate-high":
		return SeverityHigh, strings.TrimSpace(s)
	case "moderate", "med", "normal":
		return SeverityMedium, strings.TrimSpace(s)
	case "minor", "info", "informational", "trivial", "note":
		return SeverityLow, strings.TrimSpace(s)
	}
	return SeverityFallback, strings.TrimSpace(s)
}

// AddFinding inserts a finding into the standalone findings table. taskID and
// nodeID may be 0 (stored as NULL). name may be "" (frontend falls back to
// vulnclass). Returns the new finding id.
func (d *DB) AddFinding(taskID, nodeID int64, vulnclass, name, severity, summary, evidence, worker string, assetIDs []int64) (int64, error) {
	aidsJSON, _ := json.Marshal(assetIDs)
	if assetIDs == nil {
		aidsJSON = []byte("[]")
	}
	issueTypes, issueOrigin := ResolveFindingIssueTypes(nil, vulnclass, name, summary)
	var tid, nid *int64
	if taskID > 0 {
		tid = &taskID
	}
	if nodeID > 0 {
		nid = &nodeID
	}
	var id int64
	severity, severityRaw := NormalizeSeverity(severity)
	err := d.QueryRow(
		`INSERT INTO findings (task_id, node_id, vulnclass, name, severity, severity_raw, summary, evidence, worker, asset_ids, issue_types, issue_types_origin)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::text[], $12) RETURNING id`,
		tid, nid, vulnclass, name, severity, severityRaw, summary, evidence, worker, string(aidsJSON), issueTypes, issueOrigin,
	).Scan(&id)
	return id, err
}

// findingSelectCols is the column list (with task_description join) every finding
// list query selects, so scanFinding stays in sync across callers.
const findingSelectCols = `f.id, f.task_id, f.node_id, f.vulnclass, COALESCE(f.name, ''), f.severity, f.summary,
	       f.evidence, f.worker, f.asset_ids, COALESCE(f.status, 'pending'), f.created_at,
	       COALESCE(t.description, '') AS task_description, f.evidence_version, f.report_evidence_version,
 (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id),
 COALESCE(f.fixed_version_id, ''), COALESCE(f.fixed_version_label, ''), COALESCE(f.fixed_version_digest, ''),
 COALESCE(f.source_rule_id, ''), COALESCE(f.source_lead, '')`

// scanFindings materializes rows selected via findingSelectCols.
func scanFindings(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]*DBFinding, error) {
	var out []*DBFinding
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt, &f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.FixedVersionID, &f.FixedVersionLabel, &f.FixedVersionDigest, &f.SourceRuleID, &f.SourceLead); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListFindings returns findings the scope allows (newest first), joined with task
// description. Kept for the dashboard's summary; the paginated 发现 page uses
// ListFindingsPage. scope is required — pass FindingScope{All: true} for the
// unrestricted (administrator) view.
func (d *DB) ListFindings(limit int, scope FindingScope) ([]*DBFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	conds, args := scope.apply(nil, nil)
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	rows, err := d.Query(`
		SELECT `+findingSelectCols+`
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id`+where+`
		ORDER BY f.created_at DESC
		LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// FindingScope narrows a findings query to the accounts allowed to see a finding.
// A finding is visible when its owning task belongs to one of DepartmentIDs or was
// created by UserID; All=true means unrestricted (administrator).
//
// Findings whose owning task is absent (task_id NULL, or the task row is gone — the FK
// is ON DELETE SET NULL) match neither branch and are therefore administrator-only.
// That mirrors the existing policy in DeleteDepartment: revoked tasks stay visible only
// to administrators and their creator.
//
// An empty scope (no departments, no user, All=false) matches nothing. Emitting an
// explicit FALSE there is load-bearing: returning no condition would expose every row.
type FindingScope struct {
	All           bool
	DepartmentIDs []int64
	UserID        int64
}

// apply appends the visibility predicate to conds, continuing positional numbering from
// args. Every findings query that uses it must join tasks t.
func (s FindingScope) apply(conds []string, args []any) ([]string, []any) {
	if s.All {
		return conds, args
	}
	switch {
	case len(s.DepartmentIDs) == 0 && s.UserID <= 0:
		// No membership and no own tasks: match nothing.
		return append(conds, "FALSE"), args
	case len(s.DepartmentIDs) > 0 && s.UserID > 0:
		// Both branches are an OR — they must be one condition, since where() ANDs.
		args = append(args, s.DepartmentIDs, s.UserID)
		conds = append(conds, fmt.Sprintf("(t.department_id = ANY($%d) OR t.created_by = $%d)", len(args)-1, len(args)))
	case len(s.DepartmentIDs) > 0:
		args = append(args, s.DepartmentIDs)
		conds = append(conds, fmt.Sprintf("t.department_id = ANY($%d)", len(args)))
	default:
		args = append(args, s.UserID)
		conds = append(conds, fmt.Sprintf("t.created_by = $%d", len(args)))
	}
	return conds, args
}

// FindingFilter narrows a paginated findings query. Empty-string fields mean "no
// filter on that column". Sort is "severity" (severity desc, then newest) or
// anything else (newest first).
type FindingFilter struct {
	Severity  string // high | medium | low
	Status    string // pending | false_positive | ignored | resolved
	VulnClass string
	TaskID    string // 任务 id(字符串形式;空/非法 = 不按任务筛选)
	Query     string // 名称/类型/摘要/证据/报告正文的模糊检索关键词
	Sort      string // "severity" | "time"
	// AssetScope 是资产树的节点 key(a:<id> / c:<id> / r:<domain> / __none__),
	// 选中一个节点等于选中它的整棵子树。空 = 不按资产筛选。
	AssetScope string

	// Scope 是部门可见性范围,由服务层根据当前账号计算(见 server.findingScopeFor)。
	// 零值表示「什么都看不到」,不是「不过滤」。
	Scope FindingScope

	// 下面三个由 applyAssetScope 从 AssetScope 解析而来,调用方不用设置。
	assetIDs  []int64 // 子树里所有资产 id
	assetNone bool    // 只要「未关联资产」的发现
	assetMiss bool    // 选中的节点在当前筛选下不存在 → 结果恒空
}

// FindingUnassignedTask is the task filter sentinel for findings whose task is
// absent. That includes rows created without a task and rows retained after their
// originating task was deleted (the findings FK is ON DELETE SET NULL).
const FindingUnassignedTask = "__unassigned__"

// where builds the WHERE clause (shared by the page and count queries) plus its
// positional args. All values are parameterized; Query also escapes ILIKE
// wildcards so user input is always matched literally.
func (f FindingFilter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("f.%s = $%d", col, len(args)))
	}
	add("severity", f.Severity)
	add("status", f.Status)
	add("vulnclass", f.VulnClass)
	// task_id 是 bigint 列,按整数比较(不能走上面的文本 add);空/非法值忽略。
	if f.TaskID == FindingUnassignedTask {
		conds = append(conds, "(f.task_id IS NULL OR t.id IS NULL)")
	} else if tid, err := strconv.ParseInt(f.TaskID, 10, 64); err == nil && tid > 0 {
		args = append(args, tid)
		conds = append(conds, fmt.Sprintf("f.task_id = $%d", len(args)))
	}
	// 资产筛选:asset_ids 是 jsonb 数组,@> ANY(...) 能走 idx_findings_asset_ids。
	switch {
	case f.assetMiss:
		conds = append(conds, "FALSE")
	case f.assetNone:
		// 「未关联资产」= asset_ids 为空,或者里面的 id 一个都不在 assets 表里
		// (资产已被删除)。两类都进资产树的未关联桶,这里必须同样收下,否则桶上
		// 的计数会大于点开后能查到的条数。
		conds = append(conds, `(
			jsonb_array_length(COALESCE(f.asset_ids, '[]'::jsonb)) = 0
			OR NOT EXISTS (
				SELECT 1 FROM jsonb_array_elements_text(f.asset_ids) e(v)
				JOIN assets a ON a.id = e.v::bigint
			)
		)`)
	case len(f.assetIDs) > 0:
		args = append(args, assetIDContainments(f.assetIDs))
		conds = append(conds, fmt.Sprintf("f.asset_ids @> ANY($%d::jsonb[])", len(args)))
	}
	if query := strings.TrimSpace(f.Query); query != "" {
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
		args = append(args, "%"+escaped+"%")
		placeholder := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(`(
			COALESCE(f.name, '') ILIKE %s ESCAPE '\' OR
			f.vulnclass ILIKE %s ESCAPE '\' OR
			f.summary ILIKE %s ESCAPE '\' OR
			f.evidence ILIKE %s ESCAPE '\' OR
			COALESCE(f.report, '') ILIKE %s ESCAPE '\' OR
			COALESCE(f.source_lead, '') ILIKE %s ESCAPE '\' OR
			COALESCE(f.source_rule_id, '') ILIKE %s ESCAPE '\'
		)`, placeholder, placeholder, placeholder, placeholder, placeholder, placeholder, placeholder))
	}
	// 部门可见性:必须 AND 进来,且不可省略——零值 scope 会解析成 FALSE(见 FindingScope)。
	conds, args = f.Scope.apply(conds, args)
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListFindingsPage returns one page of findings matching the filter, plus the
// total count of matching rows (for the frontend pager). page is 1-based.
func (d *DB) ListFindingsPage(f FindingFilter, page, pageSize int) ([]*DBFinding, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, err
	}
	where, args := f.where()

	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM findings f LEFT JOIN tasks t ON f.task_id=t.id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// Avoid overflowing (page-1)*pageSize for an arbitrarily large page number.
	// Once the requested page is beyond the exact count, no data query is needed.
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*DBFinding{}, total, nil
	}

	order := "f.created_at DESC, f.id DESC"
	if f.Sort == "severity" {
		// critical > high > medium > low > 其它, then newest first.
		order = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC, f.id DESC`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	q := fmt.Sprintf(`
		SELECT %s
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d`, findingSelectCols, where, order, len(args)+1, len(args)+2)
	rows, err := d.Query(q, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, err := scanFindings(rows)
	return out, total, err
}

// FindingGroup is one task-level bucket in the global findings view. TaskID is
// nil for both findings that never had a task and findings retained after task
// deletion; those records intentionally share one "unassigned/deleted" bucket.
type FindingGroup struct {
	TaskID          *int64    `json:"task_id"`
	TaskName        string    `json:"task_name"` // 可选任务名称;空=未命名
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

// ListFindingGroups returns a page of task groups matching the same filters as
// ListFindingsPage. The group count and finding count are independent totals so
// clients can page groups without losing the exact export/selection count.
func (d *DB) ListFindingGroups(f FindingFilter, page, pageSize int) ([]FindingGroup, int, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	f, err := d.applyAssetScope(f)
	if err != nil {
		return nil, 0, 0, err
	}
	where, args := f.where()
	grouped := ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` + where +
		` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued`

	var groupTotal, findingTotal int
	countQuery := `SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (` +
		`SELECT COUNT(*) AS finding_count` + grouped + `) grouped_findings`
	if err := d.QueryRow(countQuery, args...).Scan(&groupTotal, &findingTotal); err != nil {
		return nil, 0, 0, err
	}
	if groupTotal == 0 || page > (groupTotal-1)/pageSize+1 {
		return []FindingGroup{}, groupTotal, findingTotal, nil
	}

	order := "MAX(f.created_at) DESC, t.id DESC NULLS LAST"
	if f.Sort == "severity" {
		order = `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, MAX(f.created_at) DESC, t.id DESC NULLS LAST`
	}
	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	query := fmt.Sprintf(`SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
		CASE
			WHEN t.status IN ('done','failed','timeout') THEN t.status
			WHEN t.queued THEN 'queued'
			WHEN t.paused THEN 'paused'
			ELSE t.status
		END, ''),
		COUNT(*),
		COUNT(*) FILTER (WHERE f.severity='critical'),
		COUNT(*) FILTER (WHERE f.severity='high'),
		COUNT(*) FILTER (WHERE f.severity='medium'),
		COUNT(*) FILTER (WHERE f.severity='low'),
		MAX(f.created_at)%s
		ORDER BY %s LIMIT $%d OFFSET $%d`, grouped, order, len(args)+1, len(args)+2)
	rows, err := d.Query(query, pageArgs...)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rows.Close()
	groups := []FindingGroup{}
	for rows.Next() {
		var group FindingGroup
		var taskID sql.NullInt64
		if err := rows.Scan(&taskID, &group.TaskName, &group.TaskDescription, &group.TaskStatus, &group.Count,
			&group.Critical, &group.High, &group.Medium, &group.Low, &group.LastFoundAt); err != nil {
			return nil, 0, 0, err
		}
		if taskID.Valid {
			id := taskID.Int64
			group.TaskID = &id
		}
		groups = append(groups, group)
	}
	return groups, groupTotal, findingTotal, rows.Err()
}

// ErrFindingOriginUnavailable means a retained finding no longer has a live
// owning task and finding node from which a follow-up intent can be derived.
var ErrFindingOriginUnavailable = errors.New("finding origin is no longer available")

// AddFindingFollowUpIntent atomically creates a priority-10 human intent from a
// live finding node, copies that finding's asset anchors, records the
// finding --derived_from--> intent lineage edge, and persists its audit activity.
// The returned activity is the committed row and can be broadcast as-is without
// calling AppendActivity again.
func (s *ExplorationStore) AddFindingFollowUpIntent(findingID, findingNodeID int64, description string, audit Activity) (int64, Activity, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, Activity{}, err
	}
	defer tx.Rollback()

	var liveNodeID int64
	err = tx.QueryRow(`SELECT n.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id
		JOIN exploration_nodes n ON n.id=f.node_id AND n.exploration_id=t.exploration_id
		WHERE f.id=$1 AND f.node_id=$2 AND t.exploration_id=$3 AND n.kind='finding'
		FOR SHARE OF f, t, n`, findingID, findingNodeID, s.expID).Scan(&liveNodeID)
	if err == sql.ErrNoRows {
		return 0, Activity{}, ErrFindingOriginUnavailable
	}
	if err != nil {
		return 0, Activity{}, err
	}

	anchors := []int64{}
	anchorRows, err := tx.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, liveNodeID)
	if err != nil {
		return 0, Activity{}, err
	}
	for anchorRows.Next() {
		var assetID int64
		if err := anchorRows.Scan(&assetID); err != nil {
			anchorRows.Close()
			return 0, Activity{}, err
		}
		anchors = append(anchors, assetID)
	}
	if err := anchorRows.Err(); err != nil {
		anchorRows.Close()
		return 0, Activity{}, err
	}
	if err := anchorRows.Close(); err != nil {
		return 0, Activity{}, err
	}

	payload := map[string]any{
		"summary":                description,
		"source_finding_id":      findingID,
		"source_finding_node_id": liveNodeID,
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, Activity{}, err
	}
	var intentID int64
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES ($1,'intent',$2,10,'open','human') RETURNING id`, s.expID, raw).Scan(&intentID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
		SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
		ON CONFLICT DO NOTHING`, intentID, liveNodeID); err != nil {
		return 0, Activity{}, err
	}
	if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
		VALUES ($1,$2,$3,$4)`, s.expID, liveNodeID, RelDerivedFrom, intentID); err != nil {
		return 0, Activity{}, err
	}

	audit.NodeID = &intentID
	if summary := strings.TrimSpace(audit.Summary); summary != "" {
		audit.Summary = fmt.Sprintf("%s #%d", summary, intentID)
	} else {
		audit.Summary = ""
	}
	metadata := audit.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	if err := tx.QueryRow(`
INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10,$11,$12,$13,$14)
RETURNING id, created_at`, s.expID, audit.NodeID, utf8Clean(audit.Worker), utf8Clean(audit.Kind), utf8Clean(audit.Tool), utf8Clean(audit.ToolUseID), audit.IsError,
		utf8Clean(audit.Summary), utf8Clean(audit.Detail), metadata, audit.InputTokens, audit.OutputTokens, audit.CacheReadTokens, audit.CacheWriteTokens).
		Scan(&audit.ID, &audit.CreatedAt); err != nil {
		return 0, Activity{}, err
	}
	audit.Metadata = metadata
	if err := tx.Commit(); err != nil {
		return 0, Activity{}, err
	}
	return intentID, audit, nil
}

// ListFindingPacketRefsForFindings 只读报文的「归属」两列（finding_id + asset_id），
// 不碰 raw_request / raw_response 正文。
//
// CSV 导出只需要报文数量与对应接口（见 report.FindingsCSV），却跟着 Markdown/JSON 一起
// 把每份 256 KB 上限的正文全量拉进内存——大批量导出时这是纯浪费。分组与排序口径与
// ListFindingPacketsForFindings 完全一致，调用方可以互换。
func (d *DB) ListFindingPacketRefsForFindings(findingIDs []int64) (map[int64][]*FindingPacket, error) {
	out := map[int64][]*FindingPacket{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT finding_id,asset_id FROM finding_packets
WHERE finding_id = ANY($1) ORDER BY finding_id, (asset_id > 0), asset_id`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		p := &FindingPacket{}
		if err := rows.Scan(&p.FindingID, &p.AssetID); err != nil {
			return nil, err
		}
		out[p.FindingID] = append(out[p.FindingID], p)
	}
	return out, rows.Err()
}

// ListFindingPacketsForFindings 一次读出多个漏洞的全部推演报文，按 finding id 分组返回。
// 导出用它批量挂载（ListFindingsForExport），避免「每条漏洞一次查询」的 N+1。
// 组内顺序与 ListFindingPackets 一致：「未指定接口」(asset_id=0) 排最前，其余按接口 id 升序。
func (d *DB) ListFindingPacketsForFindings(findingIDs []int64) (map[int64][]*FindingPacket, error) {
	out := map[int64][]*FindingPacket{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := d.Query(`
SELECT finding_id,asset_id,source,raw_request,raw_response,grounded_refs,assumptions,validation,valid,generator,prompt_version,revision,created_at,updated_at
FROM finding_packets WHERE finding_id = ANY($1) ORDER BY finding_id, (asset_id > 0), asset_id`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanFindingPacket(rows)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		out[p.FindingID] = append(out[p.FindingID], p)
	}
	return out, rows.Err()
}

// ListFindingsForExport returns findings for the 发现 page 导出功能，携带完整
// report 字段、不分页。ids 非空时按这批 finding id 精确导出(勾选导出),忽略
// filter;ids 为空时按 filter 导出(导出当前筛选/全部)。结果按严重等级降序、
// 再按时间倒序,与「导出汇总报告」的分组顺序一致。
//
// 同时挂载每条漏洞的 AI 推演复测报文(Packets)：导出件此前完全不含这份内容——
// 详情页「原始数据包」里看得到，导出后就没了。
//
// withPacketBodies=false 时只挂归属两列（数量 + 接口 id），不拉正文：CSV 导出用不上正文，
// 大批量导出时每份报文 256 KB 上限的正文全是白读。调用方必须按渲染需要选对——
// Markdown/JSON/zip 要正文，CSV 不要。
func (d *DB) ListFindingsForExport(f FindingFilter, ids []int64, withPacketBodies bool) ([]*DBFinding, error) {
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, ''), f.history_impact`

	var q string
	var args []any
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		for i, id := range ids {
			ph[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		// 勾选导出走 id 精确匹配、不看 filter,但可见性范围必须照样生效:否则任何登录
		// 账号只要猜到 finding id 就能导出任意部门的漏洞全文(含 report 正文)。
		conds, scopedArgs := f.Scope.apply(nil, args)
		args = scopedArgs
		vis := ""
		if len(conds) > 0 {
			vis = " AND " + strings.Join(conds, " AND ")
		}
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id
			WHERE f.id IN (` + strings.Join(ph, ",") + `)` + vis + `
			` + order
	} else {
		scoped, err := d.applyAssetScope(f)
		if err != nil {
			return nil, err
		}
		where, wargs := scoped.where()
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id` + where + `
			` + order
		args = wargs
	}

	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}

	var out []*DBFinding
	for rows.Next() {
		f := &DBFinding{}
		var aidsJSON string
		var historyJSON []byte
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
			&f.FixedVersionID, &f.FixedVersionLabel, &f.FixedVersionDigest, &f.SourceRuleID, &f.SourceLead, &f.Report, &historyJSON); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		if len(historyJSON) > 0 {
			if err := json.Unmarshal(historyJSON, &f.HistoryImpact); err != nil {
				rows.Close()
				return nil, err
			}
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	// 先把结果集放掉，再发第二条查询：连接池里这条连接要还回去。
	rows.Close()

	// 报文单独批量取（一次查询覆盖全部 finding），不塞进上面的 SELECT：
	// findings 一对多报文，join 会把每条漏洞的正文重复 N 份。
	packetFindingIDs := make([]int64, 0, len(out))
	for _, f := range out {
		packetFindingIDs = append(packetFindingIDs, f.ID)
	}
	var packets map[int64][]*FindingPacket
	if withPacketBodies {
		packets, err = d.ListFindingPacketsForFindings(packetFindingIDs)
	} else {
		packets, err = d.ListFindingPacketRefsForFindings(packetFindingIDs)
	}
	if err != nil {
		return nil, err
	}
	for _, f := range out {
		f.Packets = packets[f.ID]
		f.PacketBodiesLoaded = withPacketBodies
	}
	return out, nil
}

// FindingStats is the whole-table aggregate powering the 发现 page's stat cards
// and vuln-class filter — computed server-side so it stays exact regardless of
// pagination.
type FindingStats struct {
	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Critical    int                 `json:"critical"`
	High        int                 `json:"high"`
	Medium      int                 `json:"medium"`
	Low         int                 `json:"low"`
	VulnClasses []string            `json:"vulnclasses"`
	Tasks       []FindingTaskOption `json:"tasks"` // 有漏洞的任务(供「按任务」下拉)
}

// FindingTaskOption is one entry in the 发现 page's 任务 filter: a task that has at
// least one finding, with its description and finding count. Description is empty when
// the task has since been deleted (finding rows persist), so the frontend falls back to
// the id.
type FindingTaskOption struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"` // 可选任务名称;空=未命名
	Description string `json:"description"`
	Count       int    `json:"count"`
}

// FindingStats returns counts (by severity + pending) and the sorted set of distinct
// vuln classes, restricted to what scope may see. scope is required — pass
// FindingScope{All: true} for the unrestricted (administrator) view.
//
// 注意:归档任务的冷聚合(archivedTaskAggregates)没有部门维度,无法按范围过滤,因此
// 只对管理员计入。否则受限用户会看到「列表是空的、卡片数字却是上万」。
func (d *DB) FindingStats(scope FindingScope) (*FindingStats, error) {
	st := &FindingStats{VulnClasses: []string{}, Tasks: []FindingTaskOption{}}

	conds, args := scope.apply(nil, nil)
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	err := d.QueryRow(`SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE f.status = 'pending'),
		COUNT(*) FILTER (WHERE f.severity = 'critical'),
		COUNT(*) FILTER (WHERE f.severity = 'high'),
		COUNT(*) FILTER (WHERE f.severity = 'medium'),
		COUNT(*) FILTER (WHERE f.severity = 'low')
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id`+where, args...).
		Scan(&st.Total, &st.Pending, &st.Critical, &st.High, &st.Medium, &st.Low)
	if err != nil {
		return nil, err
	}

	// 漏洞类型下拉:同样按可见范围收敛(基础条件是「非空类型」)。
	vconds := append([]string{"f.vulnclass <> ''"}, conds...)
	vargs := args
	rows, err := d.Query(`SELECT DISTINCT f.vulnclass FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE `+strings.Join(vconds, " AND ")+`
		ORDER BY f.vulnclass`, vargs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var vc string
		if err := rows.Scan(&vc); err != nil {
			return nil, err
		}
		st.VulnClasses = append(st.VulnClasses, vc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// 任务下拉:有漏洞的任务,带描述(任务删除后为空,前端回退 id)和条数,最新有漏洞的排前。
	tconds, targs := scope.apply([]string{"f.task_id IS NOT NULL"}, nil)
	trows, err := d.Query(`SELECT f.task_id, COALESCE(t.name, ''), COALESCE(t.description, ''), COUNT(*)
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE `+strings.Join(tconds, " AND ")+`
		GROUP BY f.task_id, t.name, t.description
		ORDER BY MAX(f.created_at) DESC`, targs...)
	if err != nil {
		return nil, err
	}
	defer trows.Close()
	for trows.Next() {
		var opt FindingTaskOption
		if err := trows.Scan(&opt.ID, &opt.Name, &opt.Description, &opt.Count); err != nil {
			return nil, err
		}
		st.Tasks = append(st.Tasks, opt)
	}
	if err := trows.Err(); err != nil {
		return nil, err
	}

	// 冷聚合无部门维度 → 仅管理员计入。
	if scope.All {
		archived, err := d.archivedTaskAggregates()
		if err != nil {
			return nil, err
		}
		vulnclasses := make(map[string]bool, len(st.VulnClasses))
		for _, vulnclass := range st.VulnClasses {
			vulnclasses[vulnclass] = true
		}
		for _, aggregate := range archived {
			cold := aggregate.FindingStats
			st.Total += cold.Total
			st.Pending += cold.Pending
			st.Critical += cold.Critical
			st.High += cold.High
			st.Medium += cold.Medium
			st.Low += cold.Low
			for _, vulnclass := range cold.VulnClasses {
				if vulnclass != "" {
					vulnclasses[vulnclass] = true
				}
			}
		}
		st.VulnClasses = st.VulnClasses[:0]
		for vulnclass := range vulnclasses {
			st.VulnClasses = append(st.VulnClasses, vulnclass)
		}
		sort.Strings(st.VulnClasses)
	}
	return st, nil
}

// FindingVisible reports whether scope may see the finding with this id, using exactly
// the same predicate as the list queries — so a detail view can never exceed the list.
func (d *DB) FindingVisible(id int64, scope FindingScope) (bool, error) {
	conds, args := scope.apply(nil, nil)
	where := ""
	if len(conds) > 0 {
		where = " AND " + strings.Join(conds, " AND ")
	}
	args = append(args, id)
	var n int
	err := d.QueryRow(`SELECT COUNT(*) FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = $`+strconv.Itoa(len(args))+where, args...).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetFinding returns a single finding row (with task_description joined and the
// full Markdown report), or nil when no row has that id. Unlike the list queries
// it also selects `report` — that column is only needed on the detail page.
func (d *DB) GetFinding(id int64) (*DBFinding, error) {
	f := &DBFinding{}
	var aidsJSON string
	var historyJSON []byte
	err := d.QueryRow(`SELECT `+findingSelectCols+`, COALESCE(f.report, ''), f.history_impact
		FROM findings f
		LEFT JOIN tasks t ON f.task_id = t.id
		WHERE f.id = $1`, id).Scan(
		&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
		&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.CreatedAt,
		&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount,
		&f.FixedVersionID, &f.FixedVersionLabel, &f.FixedVersionDigest, &f.SourceRuleID, &f.SourceLead, &f.Report, &historyJSON)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
	if len(historyJSON) > 0 {
		if err := json.Unmarshal(historyJSON, &f.HistoryImpact); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// DeleteFinding removes a finding entirely: the standalone findings row and its
// originating exploration node (kind='finding'), so it disappears from the findings
// list, the per-task 发现 Tab, and the exploration graph alike. Deleting the node
// cascades its edges + node_assets and nulls any activity referencing it. Returns
// rows affected (0 = no finding with that id).
func (d *DB) DeleteFinding(id int64) (n int64, err error) {
	err = d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			if errors.Is(err, ErrFindingNotFound) {
				return nil
			}
			return err
		}
		var nodeID sql.NullInt64
		if err := tx.QueryRow(`DELETE FROM findings WHERE id=$1 RETURNING node_id`, id).Scan(&nodeID); err != nil {
			return err
		}
		// 清理线索处置台账：关联行 finding_id 置 NULL，confirmed 降级为 refuted
		// （detail 记原因）。与 schema.sql 的 findings.status 触发器保持同一语义。
		if err := detachLeadDispositionsForDeletedFindingTx(tx, id); err != nil {
			return err
		}
		if nodeID.Valid {
			if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=$1 AND kind='finding'`, nodeID.Int64); err != nil {
				return err
			}
		}
		n = 1
		return nil
	})
	return
}

// DeleteFindingsByTask removes all findings rows of a task. The originating
// exploration finding nodes are cascade-deleted separately when the task's
// exploration subgraph is dropped. Lead dispositions linked to the deleted
// findings are detached the same way DeleteFinding does. Returns rows deleted.
func (d *DB) DeleteFindingsByTask(taskID int64) (int64, error) {
	if d == nil || taskID <= 0 {
		return 0, nil
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`DELETE FROM findings WHERE task_id=$1 RETURNING id`, taskID)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, id := range ids {
		if err := detachLeadDispositionsForDeletedFindingTx(tx, id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int64(len(ids)), nil
}

// SetFindingStatus updates one finding's triage state. Returns rows affected.
//
// 底层 setter：只改状态、不登记推送事件。生产代码改状态请走
// SetFindingStatusWithNotify —— 直接调本函数会让「状态变更推送」静默失效。
// 保留它是为了让不关心通知的用例（参数校验、复测流程）能单独驱动状态。
func (d *DB) SetFindingStatus(id int64, status string) (int64, error) {
	res, err := d.Exec(`UPDATE findings SET status=$1,
		fixed_version_id=CASE WHEN $1='fixed' THEN fixed_version_id ELSE NULL END,
		fixed_version_label=CASE WHEN $1='fixed' THEN fixed_version_label ELSE '' END,
		fixed_version_digest=CASE WHEN $1='fixed' THEN fixed_version_digest ELSE '' END
		WHERE id=$2`, status, id)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetFindingReportByNodeID sets the Markdown report on the standalone finding row
// whose node_id matches — report_finding returns that node id, so an agent tool
// can address the finding it just created. Returns rows affected (0 when no row).
func (d *DB) SetFindingReportByNodeID(nodeID int64, report string) (int64, error) {
	return d.SetFindingReportVersionByNodeID(context.Background(), nodeID, report, nil)
}

// setFindingCol updates one text column on the standalone finding row AND mirrors
// the new value into the originating exploration node's payload under jsonKey, so the
// per-task 发现 Tab (which reads the node payload, not this table) stays in sync.
// Returns rows affected (0 when no finding has that id); the node sync is best-effort.
// col and jsonKey MUST be trusted constants (they are interpolated into SQL) — never
// pass user input.
func (d *DB) setFindingCol(id int64, col, jsonKey, val string) (int64, error) {
	var nodeID *int64
	err := d.QueryRow(`UPDATE findings SET `+col+`=$1 WHERE id=$2 RETURNING node_id`, val, id).Scan(&nodeID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if nodeID != nil {
		_, _ = d.Exec(`UPDATE exploration_nodes
			SET payload = jsonb_set(payload, '{`+jsonKey+`}', to_jsonb($1::text))
			WHERE id = $2`, val, *nodeID)
	}
	return 1, nil
}

// SetFindingSeverity updates one finding's severity (+ node payload sync). Returns
// rows affected (0 when no finding has that id).
func (d *DB) SetFindingSeverity(id int64, severity string) (int64, error) {
	return d.setFindingCol(id, "severity", "severity", severity)
}

// SetFindingName updates one finding's 漏洞名称 (+ node payload sync). Empty name is
// allowed — the frontend falls back to the vuln class for display.
func (d *DB) SetFindingName(id int64, name string) (int64, error) {
	n, err := d.setFindingCol(id, "name", "name", name)
	if err == nil && n > 0 {
		err = d.refreshFindingIssueTypes(id, IssueOriginRechecked)
	}
	return n, err
}

// SetFindingVulnClass updates one finding's 漏洞类别 (+ node payload sync).
func (d *DB) SetFindingVulnClass(id int64, vulnclass string) (int64, error) {
	n, err := d.setFindingCol(id, "vulnclass", "vulnclass", vulnclass)
	if err == nil && n > 0 {
		err = d.refreshFindingIssueTypes(id, IssueOriginRechecked)
	}
	return n, err
}

// FindingMeta is the standalone-row data (id, triage state, anchored assets) the
// per-task view grafts onto its exploration-node findings.
type FindingMeta struct {
	TrafficCount int

	ID                 int64
	Status             string
	AssetIDs           []int64
	FixedVersionID     string
	FixedVersionLabel  string
	FixedVersionDigest string
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata (status + anchored asset ids) via the asset store, so callers holding
// only an AssetStore (e.g. the agent ToolSet) can reach it without a raw *DB.
func (a *AssetStore) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	return a.db.FindingMetaByNodeID(taskID)
}

// FindingMetaByNodeID maps a task's finding node ids to their standalone-row
// metadata, so the per-task view (which reads exploration nodes) can show and
// edit the same status — and the same anchored assets — as the global 发现 page.
func (d *DB) FindingMetaByNodeID(taskID int64) (map[int64]FindingMeta, error) {
	out := map[int64]FindingMeta{}
	if taskID <= 0 {
		return out, nil
	}
	rows, err := d.Query(`SELECT node_id, id, COALESCE(status,'pending'), asset_ids, (SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=findings.id),
		COALESCE(fixed_version_id,''), COALESCE(fixed_version_label,''), COALESCE(fixed_version_digest,'') FROM findings
		WHERE task_id=$1 AND node_id IS NOT NULL`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid int64
		var m FindingMeta
		var aidsJSON string
		if err := rows.Scan(&nid, &m.ID, &m.Status, &aidsJSON, &m.TrafficCount,
			&m.FixedVersionID, &m.FixedVersionLabel, &m.FixedVersionDigest); err != nil {
			return out, err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &m.AssetIDs)
		out[nid] = m
	}
	return out, rows.Err()
}

// FindingStatusByNodeIDs returns exploration-node id → findings.status for the
// given node ids (nil/empty ids means every finding node of the exploration).
// Nodes without a standalone row are absent (callers treat them as active).
func (d *DB) FindingStatusByNodeIDs(expID int64, nodeIDs []int64) (map[int64]string, error) {
	out := map[int64]string{}
	if d == nil {
		return out, nil
	}
	var (
		rows *sql.Rows
		err  error
	)
	if len(nodeIDs) == 0 {
		if expID <= 0 {
			return out, nil
		}
		rows, err = d.Query(`SELECT n.id, COALESCE(f.status,'')
FROM exploration_nodes n JOIN findings f ON f.node_id=n.id
WHERE n.exploration_id=$1 AND n.kind='finding'`, expID)
	} else {
		rows, err = d.Query(`SELECT n.id, COALESCE(f.status,'')
FROM exploration_nodes n JOIN findings f ON f.node_id=n.id
WHERE n.id = ANY($1) AND n.kind='finding'`, nodeIDs)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var status string
		if err := rows.Scan(&id, &status); err != nil {
			return nil, err
		}
		out[id] = status
	}
	return out, rows.Err()
}

// ExplorationStore delegates so agent tools can query triage status without a
// raw *DB handle.
func (s *ExplorationStore) FindingStatusByNodeIDs(nodeIDs []int64) (map[int64]string, error) {
	if s == nil || s.db == nil {
		return map[int64]string{}, nil
	}
	return s.db.FindingStatusByNodeIDs(s.expID, nodeIDs)
}

// FindingStatusInactive reports whether a triage status means the finding is no
// longer an active confirmed vulnerability (false positive / ignored / duplicate).
// Those must not count toward findings_total and may be re-reported.
func FindingStatusInactive(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case FindingFalsePositive, FindingIgnored, FindingDuplicate:
		return true
	}
	return false
}
