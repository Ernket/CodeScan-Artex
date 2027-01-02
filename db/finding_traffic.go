package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/sourcehistory"
	"github.com/Autumn-27/artex/notify"
)

var (
	ErrEvidenceConflict = errors.New("流量证据已变更，请刷新后重试")
	ErrFindingNotFound  = errors.New("漏洞不存在")
	ErrEvidenceNotFound = errors.New("流量证据不存在")
)

// This lock covers the evidence filesystem as well as its SQL references. All
// processes sharing the database use it, including readers, exports and GC.
const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id 不能为空")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("无效的流量用途 %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize makes the snapshot's text columns safe for PostgreSQL. URL and the
// head blocks come straight off the wire, so a target answering with a non-UTF-8
// header (a GBK `Content-Disposition: filename=…`, a NUL byte) would otherwise
// abort the INSERT and roll back the whole finding — losing a confirmed finding
// over a malformed response header. Applied before hashing so the ID always
// matches the bytes that actually land in the table.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LockTaskEvidenceTx serializes writes with archive queueing (which locks the
// same task row). Once queued, its snapshot must not acquire new evidence.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRow(`SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRow(`SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("证据快照元数据哈希不匹配")
	}
	// The ID was computed over the normalized form; store those same bytes.
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	var position int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	_, err := tx.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
	return err
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(`SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return nil, err
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out, rows.Err()
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("无效的流量用途")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := map[int64]bool{}
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for position, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var res sql.Result
			var err error
			if remove {
				res, err = tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				res, err = tx.Exec(`UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

type RecordFindingInput struct {
	HistoryImpact                                        *sourcehistory.Impact
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	// IssueTypes 是审计模型可选提供的受控问题类型（见 issue_types.go）。缺失或
	// 不合法时按标题/原始类别/摘要做确定性补标；显式提供的合法标签优先。
	IssueTypes []string
	// DedupeKey 是可选的幂等键（由调用方按位置或"漏洞类别 + 证据"算好）。非空时同一任务内
	// 同键只保留一条漏洞：重复上报返回已有记录（RecordedFinding.Deduped=true），
	// 并把这次带来的新资产锚点补并进去。
	DedupeKey string
	// SourceRuleID / SourceLead 记录漏洞来源的静态扫描线索（可选，旧调用方留空）。
	// SourceLead 格式通常为 rule_id@path:line；仅用于溯源与复核，不影响漏洞结论。
	SourceRuleID string
	SourceLead   string
	// SeverityRaw 由 RecordFindingTx 填写（模型原始等级，仅在 severity 被收敛时非空），
	// 调用方不需要设置。
	SeverityRaw string
}

type RecordedFinding struct {
	FindingID int64           `json:"finding_id,string"`
	NodeID    int64           `json:"finding_node_id,string"`
	Traffic   *FindingTraffic `json:"traffic"`
	// Deduped=true 表示本次没有新建漏洞，返回的是已存在的那一条。
	Deduped bool `json:"deduped,omitempty"`
}

// ctx 由调用方传入本次事务所用的上下文（而非在内部取 context.Background）：
// 事务内新加的推送事件写入同样应受调用方的取消与超时约束。
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("漏洞所属任务与探索记录不匹配")
		}
	}
	if in.IntentID > 0 {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
	}
	// 收敛等级：severity 是自由文本列，模型可能写 "严重"/"High "/"blocker"。
	// 列表排序把未知值当 0（见 findings.go 的 ORDER BY CASE），不收敛就等于让乱填的
	// 高危漏洞沉到报告末尾。原始值留在 severity_raw 里备查。
	in.Severity, in.SeverityRaw = NormalizeSeverity(in.Severity)
	issueTypes, issueOrigin := ResolveFindingIssueTypes(in.IssueTypes, in.VulnClass, in.Name, in.Summary)
	in.IssueTypes = issueTypes
	// 幂等：同一任务 + 同一 DedupeKey 只留一条漏洞。重复上报不新建节点、不再发推送，
	// 但会把这次带来的新资产锚点补并进去（同一缺陷在更多接口可达时，覆盖面不会因为
	// 被判定为重复而缩小）。
	if key := strings.TrimSpace(in.DedupeKey); key != "" {
		existing, existingStatus, hit, err := findingByDedupeKeyTx(tx, in.TaskID, key)
		if err != nil {
			return nil, err
		}
		if hit {
			if findingStatusAllowsRereport(existingStatus) {
				// 已有同键记录被人工/自动复核判为误报、忽略或重复：不能再去重到它，
				// 否则真实缺陷永远无法重新上报。把旧行的 dedupe_key 摘掉（保留历史记录），
				// 让本次继续走新建流程并占用该幂等键。
				if _, err := tx.Exec(`UPDATE findings SET dedupe_key=NULL WHERE id=$1`, existing.FindingID); err != nil {
					return nil, err
				}
			} else {
				if err := mergeFindingAssetsTx(tx, existing.FindingID, existing.NodeID, in.AssetIDs); err != nil {
					return nil, err
				}
				if err := mergeFindingSourceTx(tx, existing.FindingID, existing.NodeID, in.SourceRuleID, in.SourceLead); err != nil {
					return nil, err
				}
				existing.Deduped = true
				return existing, nil
			}
		}
	}
	fields := map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}, "issue_types": issueTypes, "issue_types_origin": issueOrigin}
	if v := strings.TrimSpace(in.SourceRuleID); v != "" {
		fields["source_rule_id"] = v
	}
	if v := strings.TrimSpace(in.SourceLead); v != "" {
		fields["source_lead"] = v
		fields["lead_ref"] = v // 结构化引用别名：与 source_lead 同值，便于按 lead_ref 检索
	}
	var impactJSON any
	if in.HistoryImpact != nil {
		fields["history_impact"] = in.HistoryImpact
		encoded, err := json.Marshal(in.HistoryImpact)
		if err != nil {
			return nil, err
		}
		impactJSON = string(encoded)
	}
	payload, _ := json.Marshal(fields)
	out := &RecordedFinding{}
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2,9,'confirmed',$3) RETURNING id`, in.ExplorationID, string(payload), in.Worker).Scan(&out.NodeID); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assets := in.AssetIDs
	if assets == nil {
		assets = []int64{}
	}
	raw, _ := json.Marshal(assets)
	if err := tx.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,name,severity,severity_raw,summary,evidence,worker,asset_ids,dedupe_key,history_impact,issue_types,issue_types_origin,source_rule_id,source_lead)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),$12,$13::text[],$14,$15,$16) RETURNING id`, in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.SeverityRaw, in.Summary, in.Evidence, in.Worker, string(raw), strings.TrimSpace(in.DedupeKey), impactJSON, issueTypes, issueOrigin, strings.TrimSpace(in.SourceRuleID), strings.TrimSpace(in.SourceLead)).Scan(&out.FindingID); err != nil {
		// 并发下同一键会撞唯一索引（idx_findings_dedupe）。整个事务（含刚建的节点）随之
		// 回滚，不留半条记录；调用方拿到明确原因，可用 list_findings 确认已有那条。
		if strings.Contains(err.Error(), "idx_findings_dedupe") {
			return nil, fmt.Errorf("同一漏洞正在被并发上报（dedupe_key=%s），本次未新建；请用 list_findings 确认已有记录后再决定是否补充材料",
				strings.TrimSpace(in.DedupeKey))
		}
		return nil, err
	}
	// 在**同一事务**里登记一条推送事件：提交即保证「漏洞落库」与「推送任务存在」
	// 原子一致，不存在提交成功却没入队、消息永久丢失的窗口。
	// 这里的失败被隔离在保存点上、不影响漏洞写入（见函数注释），因此忽略返回值。
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
		Kind:      notify.EventFindingCreated,
		FindingID: out.FindingID,
		TaskID:    in.TaskID,
		VulnClass: in.VulnClass,
		Name:      in.Name,
		Severity:  in.Severity,
		Summary:   in.Summary,
		AssetIDs:  assets,
	})
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	var err error
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// findingByDedupeKeyTx looks up an existing finding by (task, dedupe key) inside the
// caller's transaction. task_id may be NULL (orphan findings), so the comparison is
// NULL-safe via IS NOT DISTINCT FROM. The status is returned so callers can decide
// whether a triaged false-positive/ignored/duplicate row may be superseded.
func findingByDedupeKeyTx(tx *sql.Tx, taskID int64, key string) (*RecordedFinding, string, bool, error) {
	if strings.TrimSpace(key) == "" {
		return nil, "", false, nil
	}
	var out RecordedFinding
	var status string
	err := tx.QueryRow(`
SELECT id, COALESCE(node_id,0), COALESCE(status,'') FROM findings
WHERE task_id IS NOT DISTINCT FROM NULLIF($1,0) AND dedupe_key = $2
ORDER BY id DESC LIMIT 1`, taskID, key).Scan(&out.FindingID, &out.NodeID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	return &out, status, true, nil
}

func findingStatusAllowsRereport(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case FindingFalsePositive, FindingIgnored, FindingDuplicate:
		return true
	}
	return false
}

// mergeFindingSourceTx backfills source_rule_id/source_lead on an existing finding
// (and its graph node payload) when the incoming report carries provenance the old
// row lacked. Existing non-empty values are never overwritten.
func mergeFindingSourceTx(tx *sql.Tx, findingID, nodeID int64, ruleID, lead string) error {
	ruleID, lead = strings.TrimSpace(ruleID), strings.TrimSpace(lead)
	if findingID <= 0 || (ruleID == "" && lead == "") {
		return nil
	}
	var curRule, curLead string
	if err := tx.QueryRow(`SELECT COALESCE(source_rule_id,''), COALESCE(source_lead,'') FROM findings WHERE id=$1`, findingID).Scan(&curRule, &curLead); err != nil {
		return err
	}
	newRule, newLead := curRule, curLead
	if strings.TrimSpace(curRule) == "" && ruleID != "" {
		newRule = ruleID
	}
	if strings.TrimSpace(curLead) == "" && lead != "" {
		newLead = lead
	}
	if newRule != curRule || newLead != curLead {
		if _, err := tx.Exec(`UPDATE findings SET source_rule_id=$2, source_lead=$3 WHERE id=$1`, findingID, newRule, newLead); err != nil {
			return err
		}
	}
	if nodeID <= 0 || (newRule == "" && newLead == "") {
		return nil
	}
	var raw []byte
	if err := tx.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		return nil
	}
	changed := false
	fill := func(key, val string) {
		if strings.TrimSpace(val) == "" {
			return
		}
		if cur, _ := payload[key].(string); strings.TrimSpace(cur) != "" {
			return
		}
		payload[key] = val
		changed = true
	}
	fill("source_rule_id", newRule)
	fill("source_lead", newLead)
	fill("lead_ref", newLead)
	if !changed {
		return nil
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE exploration_nodes SET payload=$2::jsonb WHERE id=$1`, nodeID, string(encoded))
	return err
}

// mergeFindingAssetsTx folds this submission's asset ids into an existing finding:
// the same defect reachable on more endpoints should widen the finding's coverage,
// not create a second finding. Anchors are added to the finding's graph node too so
// coverage/资产覆盖图 stay consistent with findings.asset_ids.
func mergeFindingAssetsTx(tx *sql.Tx, findingID, nodeID int64, add []int64) error {
	if len(add) == 0 || findingID <= 0 {
		return nil
	}
	var raw []byte
	if err := tx.QueryRow(`SELECT asset_ids FROM findings WHERE id=$1`, findingID).Scan(&raw); err != nil {
		return err
	}
	merged := map[int64]bool{}
	var ordered []int64
	if len(raw) > 0 {
		var cur []int64
		if err := json.Unmarshal(raw, &cur); err == nil {
			for _, id := range cur {
				if !merged[id] {
					merged[id] = true
					ordered = append(ordered, id)
				}
			}
		}
	}
	var fresh []int64
	for _, id := range add {
		if id <= 0 || merged[id] {
			continue
		}
		merged[id] = true
		ordered = append(ordered, id)
		fresh = append(fresh, id)
	}
	if len(fresh) == 0 {
		return nil
	}
	out, err := json.Marshal(ordered)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE findings SET asset_ids=$2::jsonb WHERE id=$1`, findingID, string(out)); err != nil {
		return err
	}
	if nodeID > 0 {
		for _, id := range fresh {
			if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, nodeID, id); err != nil {
				return err
			}
		}
	}
	return nil
}

// RecordFinding is the atomic legacy/no-recorder path used by tools and tests.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	err = d.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return
}

// PopulateFindingTrafficIDs only enriches already-visible nodes. It performs no
// discovery or ID guessing, and leaves the legacy node ID unchanged.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID int64
		var count int
		if err := rows.Scan(&findingID, &nodeID, &count); err != nil {
			return err
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
	}
	return rows.Err()
}

func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		if err := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return
}
