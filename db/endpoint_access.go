package db

import (
	"strings"
)

// 接口所需权限的受控值。原始审计 agent 填的是自由文本，这里只做精确映射；
// 认不出的值保留 raw_label 并归为 unknown，绝不把“没标清楚”解释成“公开”。
const (
	AccessPublic        = "public"
	AccessRegistered    = "registered_user"
	AccessAuthenticated = "authenticated_user"
	AccessAdmin         = "admin"
	AccessInternal      = "internal"
	AccessOther         = "other"
	AccessUnknown       = "unknown"

	AccessOriginAuditAgent = "audit_agent"
	AccessOriginLegacy     = "legacy_audit_agent"
	AccessStateAIRecorded  = "ai_recorded"
	AccessStateNotAssessed = "not_assessed"
)

// AccessValueDef 是权限取值的稳定代码和展示名。
type AccessValueDef struct {
	Code  string `json:"code"`
	Label string `json:"label"`
}

// AccessValueCatalog lists the public vocabulary in stable order.
var AccessValueCatalog = []AccessValueDef{
	{AccessPublic, "公开"},
	{AccessRegistered, "注册用户"},
	{AccessAuthenticated, "登录用户"},
	{AccessAdmin, "管理员权限"},
	{AccessInternal, "内部接口"},
	{AccessOther, "其他"},
	{AccessUnknown, "未判断"},
}

// NormalizeRequiredAccess maps the free-text audit label to a controlled code.
// The mapping is intentionally exact after case/space folding, not fuzzy: labels
// such as “可能是管理员” must remain unknown rather than be promoted to admin.
func NormalizeRequiredAccess(raw string) (code, label string) {
	v := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(raw)), " "))
	switch v {
	case "公开", "公开访问", "无需认证", "无需登录", "public":
		return AccessPublic, "公开"
	case "注册用户", "注册用户可访问", "registered_user", "registered user":
		return AccessRegistered, "注册用户"
	case "登录用户", "登录后可访问", "需登录", "authenticated_user", "authenticated user", "authenticated":
		return AccessAuthenticated, "登录用户"
	case "管理员权限", "管理员", "需管理员", "admin", "administrator":
		return AccessAdmin, "管理员权限"
	case "内部接口", "仅内部", "internal", "internal only":
		return AccessInternal, "内部接口"
	case "其他", "other":
		return AccessOther, "其他"
	default:
		return AccessUnknown, "未判断"
	}
}

// AccessLabel returns the canonical display label for a controlled code.
func AccessLabel(code string) string {
	for _, d := range AccessValueCatalog {
		if d.Code == code {
			return d.Label
		}
	}
	return "未判断"
}

// AccessEvidence points to the source location recorded with an assessment.
// It is model-provided evidence, not an independently verified source mapping.
type AccessEvidence struct {
	SourceFile string `json:"source_file,omitempty"`
	SourceLine int    `json:"source_line,omitempty"`
	Origin     string `json:"origin"`
}

// EndpointAccessAssessment is the latest project-scoped access record.
type EndpointAccessAssessment struct {
	Code       string           `json:"code"`
	Label      string           `json:"label"`
	RawLabel   string           `json:"raw_label,omitempty"`
	Origin     string           `json:"origin"`
	State      string           `json:"state"`
	Basis      string           `json:"basis,omitempty"`
	RecordedAt string           `json:"recorded_at,omitempty"`
	Evidence   []AccessEvidence `json:"evidence,omitempty"`
}

// recordEndpointAccess appends a project-scoped assessment inside the same
// transaction as the endpoint upsert. Blank labels are not recorded here: a later
// call that only adds parameters must never clear an earlier access judgement.
// Repeated identical values are coalesced; a changed value appends a new revision
// so other tasks' assessments are never touched.
func (s *AssetStore) recordEndpointAccess(assetID int64, req UpsertEndpointReq) error {
	if s.tx == nil || assetID <= 0 || req.TaskID <= 0 {
		return nil
	}
	raw := strings.TrimSpace(req.Permission)
	if raw == "" {
		// Discovery often registers the endpoint first and adds its source
		// coordinate later. Enrich only the latest project-scoped assessment when
		// its evidence is still missing; never read or copy the global asset
		// columns, which another task may already have overwritten.
		if strings.TrimSpace(req.SourceFile) != "" || req.SourceLine > 0 {
			_, err := s.tx.Exec(`
UPDATE endpoint_access_assessments SET source_file=$3,source_line=$4
WHERE id=(
  SELECT id FROM endpoint_access_assessments
  WHERE task_id=$1 AND asset_id=$2 ORDER BY id DESC LIMIT 1
) AND source_file='' AND source_line=0`,
				req.TaskID, assetID, strings.TrimSpace(req.SourceFile), max(req.SourceLine, 0))
			return err
		}
		return nil
	}
	code, _ := NormalizeRequiredAccess(raw)
	var exists bool
	if err := s.tx.QueryRow(`
SELECT EXISTS(
  SELECT 1 FROM endpoint_access_assessments
  WHERE task_id=$1 AND asset_id=$2 AND required_access=$3
    AND origin=$4 AND state=$5
)`, req.TaskID, assetID, code, AccessOriginAuditAgent, AccessStateAIRecorded).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	_, err := s.tx.Exec(`
INSERT INTO endpoint_access_assessments
  (task_id, asset_id, required_access, raw_label, origin, state, basis, source_file, source_line)
VALUES ($1,$2,$3,$4,$5,$6,'',$7,$8)`,
		req.TaskID, assetID, code, raw, AccessOriginAuditAgent, AccessStateAIRecorded,
		strings.TrimSpace(req.SourceFile), max(req.SourceLine, 0))
	return err
}

// migrateLegacyEndpointAccess backfills only endpoints unambiguously owned by one
// task. Shared endpoints have no reliable per-task history: copying the current
// global label to each task could attribute another task's overwritten judgement.
// Those rows intentionally stay unassessed and surface as unknown over MCP.
func (d *DB) migrateLegacyEndpointAccess() error {
	const settingKey = "migration_endpoint_access_legacy_v1"
	if v, ok, err := d.GetSetting(settingKey); err != nil || (ok && v == "done") {
		return err
	}
	rows, err := d.Query(`
SELECT id, task_ids[1], COALESCE(permission,''), COALESCE(source_file,''), COALESCE(source_line,0)
FROM assets
WHERE type='endpoint' AND cardinality(task_ids)=1 AND COALESCE(permission,'')<>''`)
	if err != nil {
		return err
	}
	type legacy struct {
		assetID, taskID int64
		raw, file       string
		line            int
	}
	var todo []legacy
	for rows.Next() {
		var p legacy
		if err := rows.Scan(&p.assetID, &p.taskID, &p.raw, &p.file, &p.line); err != nil {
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
		code, _ := NormalizeRequiredAccess(p.raw)
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM endpoint_access_assessments WHERE task_id=$1 AND asset_id=$2)`, p.taskID, p.assetID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		// A task that already wrote a project-scoped row during this release must
		// not also inherit a stale legacy value; exists covers that case above.
		if _, err := d.Exec(`
INSERT INTO endpoint_access_assessments
  (task_id, asset_id, required_access, raw_label, origin, state, basis, source_file, source_line)
VALUES ($1,$2,$3,$4,$5,$6,'',$7,$8)`,
			p.taskID, p.assetID, code, p.raw, AccessOriginLegacy, AccessStateAIRecorded, p.file, max(p.line, 0)); err != nil {
			return err
		}
	}
	return d.SetSetting(settingKey, "done")
}
