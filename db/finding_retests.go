package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/sourcehistory"
)

const FindingRetestAgentKey = "retester"

// FindingReviewAgentKey 是自动黑盒复核 agent 的 key。
//
// 必须是下划线而不是连字符：agents.key 有 CHECK (key ~ '^[a-z][a-z0-9_]*$')，
// "finding-reviewer" 在种子化第一条就撞约束（这也是这套功能此前根本跑不起来的原因之一）。
const FindingReviewAgentKey = "finding_reviewer"

// 复核结论。
//
// 不选版本的原基线复核仍用三态（confirmed/refuted/inconclusive），取代渗透时代的
// reproduced/fixed。用户选了任务下的候选源码版本时走「版本修复核验」：fixed 表示
// 原漏洞在目标版本源码中已不成立，still_vulnerable 表示仍成立，partial 表示部分
// 入口仍存在，inconclusive 表示源码不足等无法判断。这里验证的是源码事实，平台仍
// 不发起任何请求、不执行目标程序。
const (
	VerdictConfirmed       = "confirmed"        // 漏洞真实：源码证据充分且可复核
	VerdictRefuted         = "refuted"          // 漏洞不成立：证据被证伪或不足以支撑结论
	VerdictInconclusive    = "inconclusive"     // 无法确认：缺少源码或证据
	VerdictFixed           = "fixed"            // 版本修复核验：目标版本中已修复
	VerdictStillVulnerable = "still_vulnerable" // 版本修复核验：目标版本中仍存在
	VerdictPartial         = "partial"          // 版本修复核验：部分入口已修、部分仍存在
)

var ErrRetestNotRunning = errors.New("本次复测已结束或尚未开始，请从漏洞详情发起新的复测")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
type FindingRetest struct {
	ID               int64           `json:"id"`
	FindingID        int64           `json:"finding_id"`
	ConversationID   *int64          `json:"conversation_id"`
	Status           string          `json:"status"`
	Verdict          string          `json:"verdict"`
	Notes            string          `json:"notes"`
	Snapshot         json.RawMessage `json:"snapshot,omitempty"`
	Summary          string          `json:"summary"`
	Evidence         string          `json:"evidence"`
	Automatic        bool            `json:"automatic"`
	OriginalSeverity string          `json:"original_severity,omitempty"`
	ReviewedSeverity string          `json:"reviewed_severity,omitempty"`
	Error            string          `json:"error"`
	// TargetVersion* 非空表示本轮是「版本修复核验」；为空是原基线真实性复核。
	// 标签与摘要随记录快照保存，版本被删除后历史结论仍可完整展示。
	TargetVersionID     string     `json:"target_version_id,omitempty"`
	TargetVersionLabel  string     `json:"target_version_label,omitempty"`
	TargetVersionDigest string     `json:"target_version_digest,omitempty"`
	TargetVersionPurged bool       `json:"target_version_purged,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	StartedAt           *time.Time `json:"started_at"`
	FinishedAt          *time.Time `json:"finished_at"`
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at,
 automatic, COALESCE(snapshot #>> '{finding,severity}', ''), reviewed_severity,
 COALESCE(target_version_id, ''), target_version_label, target_version_digest, target_version_purged`

// HasFreshAutomaticReview 判断这条漏洞是否已经有一条「结论对当前证据仍然成立」的
// 自动复核。
//
// 判据是**快照里的 evidence_version**，不是时间戳：复核的结论是绑在它读到的那份证据
// 上的。证据绑定被增删改（evidence_version +1）之后，旧结论就不再回答"现在这条漏洞
// 还是不是这个级别"，必须允许重跑；反过来，证据没变就没必要再烧一轮会话。
//
// 只认 pending/running 与"已落结论的 completed"：
//   - completed 但没有 verdict（模型没存结论就被判失败）→ 不算数，允许重试；
//   - inconclusive 也算数，避免"源码没上传"这种确定性阻塞被无限重试打穿额度。
func (d *DB) HasFreshAutomaticReview(findingID int64) (bool, error) {
	var fresh bool
	err := d.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM finding_retests r JOIN findings f ON f.id = r.finding_id
		WHERE r.finding_id=$1 AND r.automatic AND (
			r.status IN ('pending','running')
			OR (r.status='completed' AND r.verdict<>''
				AND COALESCE((r.snapshot #>> '{finding,evidence_version}')::bigint, 0) = f.evidence_version)
		))`, findingID).Scan(&fresh)
	return fresh, err
}

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

// ListActiveFindingRetests returns in-flight retests visible to scope. The scope
// predicate is expressed on tasks t, so the query joins findings → tasks like every
// other scoped findings query (see FindingScope.apply).
func (d *DB) ListActiveFindingRetests(ctx context.Context, scope FindingScope) ([]ActiveFindingRetest, error) {
	conds := []string{"r.status IN ('pending','running')", "r.conversation_id IS NOT NULL"}
	args := []any{}
	conds, args = scope.apply(conds, args)
	// LEFT JOIN tasks：findings.task_id 是 ON DELETE SET NULL 的，任务被删（或漏洞从未
	// 关联任务）后 task_id 为 NULL。INNER JOIN 会让这类复核对【管理员】也彻底消失
	// （全平台视图本该看得见）；而按部门/账号收敛时 t.* 为 NULL 使 scope 条件恒不成立，
	// 所以改成 LEFT JOIN 不会把任何行泄漏给受限账号。
	rows, err := d.QueryContext(ctx, `SELECT r.id, r.finding_id, r.conversation_id, r.status FROM finding_retests r
	JOIN findings f ON f.id = r.finding_id
	LEFT JOIN tasks t ON t.id = f.task_id
	WHERE `+strings.Join(conds, " AND ")+` ORDER BY r.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt,
		&r.Automatic, &r.OriginalSeverity, &r.ReviewedSeverity,
		&r.TargetVersionID, &r.TargetVersionLabel, &r.TargetVersionDigest, &r.TargetVersionPurged)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	return d.createFindingRetest(ctx, findingID, notes, nil, false, "")
}

// CreateFindingRetestForVersion starts a manual review whose target is a
// candidate source version owned by the finding's task. The version row is
// share-locked in the same transaction as the retest insert, serializing this
// creation against PurgeTaskVersion (which takes FOR UPDATE).
func (d *DB) CreateFindingRetestForVersion(ctx context.Context, findingID int64, notes, versionID string) (*FindingRetest, *Conversation, bool, error) {
	if !ValidTaskVersionID(versionID) {
		return nil, nil, false, ErrTaskVersionNotFound
	}
	return d.createFindingRetest(ctx, findingID, notes, nil, false, versionID)
}

func (d *DB) CreateFindingReview(ctx context.Context, findingID int64, profileID *int64) (*FindingRetest, *Conversation, bool, error) {
	return d.createFindingRetest(ctx, findingID, "", profileID, true, "")
}

func (d *DB) createFindingRetest(ctx context.Context, findingID int64, notes string, profileID *int64, automatic bool, targetVersionID string) (*FindingRetest, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	var title string
	var snapshot []byte
	var taskID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), '未分类'), f.task_id,
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 -- 复测报文（按接口一份，asset_id 标明它属于哪个接口；0=未指定接口）。
	 -- 这是模型依据源码推演的复测用例、不是抓包证据，但复测 Agent 必须能看到它才能照着复现。
	 'packets', COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY (p.asset_id > 0), p.asset_id) FROM finding_packets p WHERE p.finding_id=f.id), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &taskID, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	var (
		targetLabel  string
		targetDigest string
	)
	if targetVersionID != "" {
		if !taskID.Valid {
			return nil, nil, false, ErrTaskVersionNotFound
		}
		// FOR SHARE conflicts with PurgeTaskVersion's FOR UPDATE: a concurrent
		// delete either commits first (we see no active row) or waits for this
		// transaction and then sees our pending retest via the EXISTS probe.
		err = tx.QueryRowContext(ctx, `SELECT label, digest FROM task_versions
			WHERE id=$1 AND task_id=$2 AND deleted_at IS NULL FOR SHARE`, targetVersionID, taskID.Int64).Scan(&targetLabel, &targetDigest)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, false, ErrTaskVersionNotFound
		}
		if err != nil {
			return nil, nil, false, err
		}
		var snap map[string]any
		if err := json.Unmarshal(snapshot, &snap); err != nil {
			return nil, nil, false, fmt.Errorf("decode retest snapshot: %w", err)
		}
		snap["target_version"] = map[string]any{
			"id": targetVersionID, "label": targetLabel, "digest": targetDigest,
		}
		if snapshot, err = json.Marshal(snap); err != nil {
			return nil, nil, false, err
		}
	}
	// 去重只针对**在飞**的复核（pending/running）：一个漏洞同时只能有一轮复核在跑，
	// 人工和自动共用同一条约束（idx_finding_retests_active 也是这么建的）。
	//
	// 这里刻意不再匹配「已结束的 automatic 记录」。此前的写法在 automatic=true 时会把
	// 任何一条历史自动复核都当成"已存在"返回，于是复核一旦失败（额度耗尽、服务重启、
	// 模型没存结论），这个漏洞的自动复核就被永久封死，连人工重新发起也会被顶掉。
	// 历史结论是否还算数由 HasFreshAutomaticReview 按证据版本判断，不由去重决定。
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests
		WHERE finding_id=$1 AND status IN ('pending','running')
		ORDER BY id DESC LIMIT 1`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	agentKey, label := FindingRetestAgentKey, "复测"
	if automatic {
		agentKey, label = FindingReviewAgentKey, "自动复核"
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,llm_profile_id) VALUES ($1,$2,$3) RETURNING `+convCols,
		agentKey, fmt.Sprintf("%s #%d · %s", label, findingID, title), profileID))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests
		(finding_id,conversation_id,notes,snapshot,automatic,target_version_id,target_version_label,target_version_digest)
		VALUES ($1,$2,$3,$4,$5,NULLIF($6,''),$7,$8) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot, automatic, targetVersionID, targetLabel, targetDigest))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, agentKey, fmt.Sprintf("%s漏洞 #%d", label, findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (r *FindingRetest) InitialMessage() string {
	if r.Automatic {
		return fmt.Sprintf("请复核漏洞 #%d。应用已加载的 PUA 方法审查原报告的证据、外部暴露面和影响分级，然后提交复核结论。", r.FindingID)
	}
	if r.TargetVersionLabel != "" {
		msg := fmt.Sprintf("请对漏洞 #%d 做「版本修复核验」，目标版本：%s。\n"+
			"先调用 get_finding_retest_context 读取原漏洞快照、原基线源码与目标版本源码位置，再调用 get_finding_version_changes 查看两版本的源码差异，回到目标版本源码逐项核对原漏洞是否仍然成立。\n"+
			"只能保存以下结论之一：fixed（原漏洞在目标版本已不成立）、still_vulnerable（仍可达/仍存在）、partial（部分入口已修、部分仍存在）、inconclusive（缺源码或证据不足，无法判断）。不要修改原漏洞报告。", r.FindingID, r.TargetVersionLabel)
		if r.Notes != "" {
			msg += "\n\n本次核验补充说明：\n" + r.Notes
		}
		return msg
	}
	msg := fmt.Sprintf("请复核漏洞 #%d。先调用 get_finding_retest_context 读取本会话关联的漏洞快照（原证据、报告、锚定资产、推演报文与任务约束），再回到源码逐项核对这个漏洞是否真实成立，最后调用 record_finding_retest_result 保存结论。", r.FindingID)
	if r.Notes != "" {
		msg += "\n\n本次复核补充说明：\n" + r.Notes
	}
	return msg
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TaskFindingRetest 是任务维度复核会话的一行：复核本身 + 漏洞展示字段。
// 任务「会话」页用它在不打开对话页的情况下列出该任务的漏洞复核。
type TaskFindingRetest struct {
	*FindingRetest
	FindingName string `json:"finding_name"`
	Severity    string `json:"severity"`
}

// ListTaskFindingRetests 返回任务下所有漏洞的复核会话（含已结束的），新的在前。
func (d *DB) ListTaskFindingRetests(taskID int64, limit int) ([]*TaskFindingRetest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT r.id, r.finding_id, r.conversation_id, r.status, r.verdict, r.notes,
		r.summary, r.evidence, r.error, r.created_at, r.started_at, r.finished_at, r.automatic,
		COALESCE(r.snapshot #>> '{finding,severity}', ''), r.reviewed_severity,
		COALESCE(r.target_version_id, ''), r.target_version_label, r.target_version_digest, r.target_version_purged,
		COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), '未分类'), f.severity
		FROM finding_retests r JOIN findings f ON f.id = r.finding_id
		WHERE f.task_id = $1
		ORDER BY r.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskFindingRetest{}
	for rows.Next() {
		r := &FindingRetest{}
		item := &TaskFindingRetest{FindingRetest: r}
		if err := rows.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
			&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt,
			&r.Automatic, &r.OriginalSeverity, &r.ReviewedSeverity,
			&r.TargetVersionID, &r.TargetVersionLabel, &r.TargetVersionDigest, &r.TargetVersionPurged,
			&item.FindingName, &item.Severity); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FindingRetestByID loads one retest without its snapshot for server-side
// completion checks (for example verifying the reviewed version's digest).
func (d *DB) FindingRetestByID(ctx context.Context, id int64) (*FindingRetest, error) {
	return scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE id=$1`, id))
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing 复测中 and
// every later 发起复测 is deduped against a run that is not happening, with only
// a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	return d.recordFindingRetestResult(ctx, conversationID, verdict, summary, evidence, "", false, false)
}

// RecordFindingVersionRetestResult stores the verdict of a version repair check
// (fixed / still_vulnerable / partial / inconclusive). Only rows created against
// a candidate target version accept these values; baseline and automatic review
// rows keep their original three-state vocabulary.
func (d *DB) RecordFindingVersionRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	return d.recordFindingRetestResult(ctx, conversationID, verdict, summary, evidence, "", false, true)
}

func (d *DB) RecordFindingReviewResult(ctx context.Context, conversationID int64, verdict, summary, evidence, severity string) error {
	if (verdict == VerdictConfirmed && !ValidSeverity(severity)) || (verdict != VerdictConfirmed && severity != "") {
		return errors.New("已确认的漏洞必须给出有效等级，其他结论须省略等级")
	}
	return d.recordFindingRetestResult(ctx, conversationID, verdict, summary, evidence, severity, true, false)
}

func (d *DB) recordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence, severity string, automatic, versioned bool) error {
	if versioned {
		if verdict != VerdictFixed && verdict != VerdictStillVulnerable && verdict != VerdictPartial && verdict != VerdictInconclusive {
			return errors.New("版本修复核验的 verdict 必须为 fixed / still_vulnerable / partial / inconclusive")
		}
	} else if verdict != VerdictConfirmed && verdict != VerdictRefuted && verdict != VerdictInconclusive {
		return errors.New("verdict 必须为 confirmed / refuted / inconclusive")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary 与 evidence 不能为空；无法确认时说明实际检查及阻塞原因")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("复测结论过长（summary ≤ 16KB，evidence ≤ 128KB）")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4,reviewed_severity=$5
	WHERE conversation_id=$1 AND status='running' AND automatic=$6
	AND (($7 AND target_version_label <> '') OR (NOT $7 AND target_version_label = ''))
	AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4 AND reviewed_severity=$5))`,
		conversationID, verdict, summary, evidence, severity, automatic, versioned)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully
// confirmed. Only a newly completed confirmed/refuted verdict updates triage,
// in the same transaction.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	return d.finishFindingRetest(id, status, reason, "")
}

// FinishFindingRetestUnapplied seals a completed version retest while keeping
// its raw verdict for history and recording why triage was not updated. The
// server uses this when the target source no longer matches its registered
// digest, so a changed tree can never produce a "fixed" annotation.
func (d *DB) FinishFindingRetestUnapplied(id int64, status, reason, unappliedReason string) error {
	if strings.TrimSpace(unappliedReason) == "" {
		return errors.New("未应用原因不能为空")
	}
	return d.finishFindingRetest(id, status, reason, unappliedReason)
}

func (d *DB) finishFindingRetest(id int64, status, reason, unappliedReason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var findingID int64
	var currentStatus string
	err = tx.QueryRow(`SELECT f.id, COALESCE(f.status, '')
		FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID, &currentStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/retest already deleted.
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, severity string
	var targetVersionID, targetVersionLabel, targetVersionDigest string
	var automatic, targetVersionPurged bool
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent 未保存复测结论，请查看会话后重新复测' ELSE $3 END,
		finished_at=now() WHERE id=$1 AND status IN ('pending','running')
		RETURNING status,verdict,automatic,reviewed_severity,
		COALESCE(target_version_id,''),target_version_label,target_version_digest,target_version_purged`,
		id, status, reason).Scan(&finalStatus, &verdict, &automatic, &severity,
		&targetVersionID, &targetVersionLabel, &targetVersionDigest, &targetVersionPurged)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	if finalStatus == "completed" {
		if targetVersionLabel != "" {
			if unappliedReason != "" {
				if _, err := tx.Exec(`UPDATE finding_retests SET error=$2 WHERE id=$1`, id, unappliedReason); err != nil {
					return err
				}
				return tx.Commit()
			}
			if err := finishVersionRetestTx(tx, id, findingID, verdict, currentStatus, targetVersionID, targetVersionLabel, targetVersionDigest, targetVersionPurged); err != nil {
				return err
			}
			return tx.Commit()
		}
		// 复核结论联动处置状态：confirmed → 已确认；refuted → 误报。
		// inconclusive 不动状态（无法判定就不该改处置）。
		// 关联线索处置台账的 confirmed → refuted 同步由 findings.status 触发器完成
		// （db/schema.sql 的 trg_findings_sync_lead_disposition），覆盖这里的自动
		// 复核 refuted 与人工改状态两条路径。
		var triage string
		switch verdict {
		case VerdictConfirmed:
			triage = FindingConfirmed
		case VerdictRefuted:
			triage = FindingFalsePositive
		}
		if triage != "" {
			if automatic {
				var current bool
				if err := tx.QueryRow(`SELECT
					f.status = (r.snapshot #>> '{finding,status}') AND
					f.severity = (r.snapshot #>> '{finding,severity}') AND
					to_jsonb(f) -> 'task_id' = r.snapshot #> '{finding,task_id}' AND
					to_jsonb(f) -> 'evidence_version' = r.snapshot #> '{finding,evidence_version}'
					FROM findings f JOIN finding_retests r ON r.finding_id=f.id WHERE r.id=$1`, id).Scan(&current); err != nil {
					return err
				}
				if !current {
					if _, err := tx.Exec(`UPDATE finding_retests SET error='复核期间漏洞证据或处置已更新，结论已留存，未更新漏洞' WHERE id=$1`, id); err != nil {
						return err
					}
					return tx.Commit()
				}
				if severity != "" {
					if _, err := tx.Exec(`WITH updated AS (UPDATE findings SET severity=$2 WHERE id=$1 RETURNING node_id)
						UPDATE exploration_nodes n SET payload=jsonb_set(n.payload,'{severity}',to_jsonb($2::text))
						FROM updated WHERE n.id=updated.node_id`, findingID, severity); err != nil {
						return err
					}
				}
			}
			// 走带通知的版本，与人工在详情页改状态共用同一套语义。
			//
			// 此前这里是裸的 UPDATE：复测判「已修复」时状态确实变了，但配了
			// on_status_change 的渠道完全收不到推送——状态在界面上悄悄变了，
			// 运维要打开平台才知道。状态更新与推送事件必须一起落库，
			// SetFindingStatusTx 内部处理了「状态没变就不登记」等细节。
			//
			// 用 context.Background()：本函数整条都是无 ctx 的旧风格（d.Begin()/
			// tx.QueryRow/tx.Exec），没有可传递的取消信号，硬加一个 ctx 参数会
			// 牵动 server 侧调用点与多处测试，超出本次改动的范围。
			if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, triage); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// finishVersionRetestTx applies a version repair verdict to the finding inside
// the sealing transaction. The original report/evidence is never modified.
//
//   - fixed: status → fixed, with the target version recorded in structured columns;
//   - still_vulnerable / partial: never fixed; status → confirmed and any previous
//     "fixed at version X" annotation is cleared (e.g. regression in a newer version);
//   - inconclusive: no triage change.
//
// A finding currently triaged as false positive / ignored / duplicate cannot be
// declared fixed by a newer version: "absent in R1" would not prove a fix. In that
// case the conclusion is kept for the record but triage is left untouched with an
// explanatory error. Likewise a version whose source was purged mid-review cannot
// be used to mark anything fixed.
//
// currentStatus is read from the locked findings row at sealing time, not from
// the snapshot captured when the review started. A human may have triaged the
// finding while the review was running; that newer decision must win.
func finishVersionRetestTx(tx *sql.Tx, retestID, findingID int64, verdict, currentStatus, targetVersionID, targetVersionLabel, targetVersionDigest string, targetVersionPurged bool) error {
	if verdict == VerdictInconclusive || verdict == "" {
		return nil
	}
	unchangedReason := ""
	switch currentStatus {
	case FindingFalsePositive, FindingIgnored, FindingDuplicate:
		unchangedReason = fmt.Sprintf("漏洞当前处置状态为「%s」，版本结论仅留存，未更新漏洞", currentStatus)
	}
	if unchangedReason == "" && verdict == VerdictFixed && (targetVersionPurged || targetVersionID == "") {
		unchangedReason = "目标版本源码已清理，结论仅留存，未将漏洞标记为已修复"
	}
	if unchangedReason != "" {
		_, err := tx.Exec(`UPDATE finding_retests SET error=$2 WHERE id=$1`, retestID, unchangedReason)
		return err
	}
	switch verdict {
	case VerdictFixed:
		if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
			return err
		}
		// SetFindingStatusTx is a no-op when the finding was already fixed (for
		// example manually, or by an earlier version). The annotation must still
		// bind to the version that actually proved the fix.
		if _, err := tx.Exec(`UPDATE findings SET fixed_version_id=$2, fixed_version_label=$3, fixed_version_digest=$4 WHERE id=$1`,
			findingID, targetVersionID, targetVersionLabel, targetVersionDigest); err != nil {
			return err
		}
	case VerdictStillVulnerable, VerdictPartial:
		if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingConfirmed); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE findings SET fixed_version_id=NULL, fixed_version_label='', fixed_version_digest='' WHERE id=$1`, findingID); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported version retest verdict %q", verdict)
	}
	return nil
}

func (d *DB) RecoverFindingRetests() error {
	_, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='服务重启，复测已中断，请重新发起', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}

// ListFindingsNeedingAutomaticReview 返回需要补跑自动复核的漏洞 id，供启动时使用。
//
// 只收两类，避免把历史积压全量复核一遍（大库启动风暴）：
//   - 上一轮服务期内落库（created_at > since）却还没有当前证据版本结论的——它们可能是
//     重启时还排在内存队列里、从未建的；
//   - 上一轮被重启打断的复核（status='stopped'）——行已建但结论没了。
//
// 判据与 HasFreshAutomaticReview 一致：在飞，或 completed 且快照 evidence_version 仍等于
// 当前值，都算"已有结论"；区间发现直接排除——复核 Agent 只看期末 tip，对区间证据会得出
// 错误结论（见 server.runFindingReview 的同名判断）。
//
// severities 可选：传入时只返回这些严重等级的漏洞（自动复核范围配置），不传则不按
// 等级过滤。范围过滤放在 SQL 里而不是取回后再筛，避免范围外的漏洞占满补跑名额。
func (d *DB) ListFindingsNeedingAutomaticReview(since time.Time, limit int, severities ...string) ([]int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	severityFilter := ""
	args := []any{limit, sourcehistory.RangeMode, since}
	if len(severities) > 0 {
		severityFilter = ` AND f.severity = ANY($4::text[])`
		args = append(args, severities)
	}
	rows, err := d.Query(`SELECT f.id FROM findings f
		WHERE COALESCE(f.history_impact->>'mode','') <> $2
		  AND (f.created_at > $3 OR EXISTS (
			SELECT 1 FROM finding_retests i WHERE i.finding_id=f.id AND i.automatic AND i.status='stopped'))
		  `+severityFilter+`
		  AND NOT EXISTS (
			SELECT 1 FROM finding_retests r
			WHERE r.finding_id=f.id AND r.automatic AND (
				r.status IN ('pending','running')
				OR (r.status='completed' AND r.verdict<>''
					AND COALESCE((r.snapshot #>> '{finding,evidence_version}')::bigint, 0) = f.evidence_version)
			))
		ORDER BY f.id DESC LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
