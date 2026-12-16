package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// InterrogatorAgentKey 是「拷打者」（目标完成后的自动验收 agent）的 key。
//
// 它必须是一个真实的 agents 行（而不是只存在于代码里的伪 key），原因有两条：
//   - 提示词要能在 Agent 管理里编辑（PromptOverride 按 agent key 查 agent_prompts）；
//   - skill 可见性按 agents.id 绑定（agent_skill_visibility），不建行就绑不上 pua。
const InterrogatorAgentKey = "interrogator"

// goalInterrogationKey 是目标节点 payload 里记录拷打状态的字段名。
//
// 存在节点 payload 而不是新表：拷打次数天然属于「这个目标被盖章了几次」，和目标的
// 生命周期同生共死（目标被删，计数自然消失），也没有跨表一致性要维护。
const goalInterrogationKey = "interrogations"

// MaxFreeInterrogationRounds 是「预算已经用尽、但上一轮判了未通过」时仍允许的补验轮
// 上限（每目标累计）。
//
// 为什么必须有这一档：预算默认 1 轮，而 reject 本身就要花掉这一轮。若 reject 之后
// 再次盖章直接采纳，那规划者的修修补补就**从来没有被复核过**——reject 只买到了"再点
// 一次按钮"，拷打作为验收闸门等于空转。允许一轮不计预算的补验，让"补的东西到底补上
// 没有"一定被检查一次，同时总成本仍是 2 轮/目标的有界值。
const MaxFreeInterrogationRounds = 1

// GoalInterrogationState 是一个目标已累积的拷打状态。
type GoalInterrogationState struct {
	Runs        int    `json:"runs"`         // 已完成的拷打轮数（不含失败的尝试）
	LastVerdict string `json:"last_verdict"` // 最近一轮的判定：pass / reject / insufficient
	LastSummary string `json:"last_summary"` // 最近一轮的一句话结论（供下一轮避免重复拷同一处）
	LastRound   int    `json:"last_round"`   // 最近一轮是第几轮（=Runs 的冗余，便于对账）
	// GapFactID 是最近一次判 reject 时写下的「缺口事实」节点 id（0=没有未消化的退回）。
	//
	// 它同时是一道关卡：节点 id 单调递增，所以 prove_goal 只要要求证据 id > GapFactID，
	// 就等于要求"退回之后必须产出过新东西"。少了这一条，规划者什么都不补、拿同一个证据
	// 再 prove 一次就能盖章通过（那轮预算已用尽，服务端会采纳它的结论）——拷打就退化成
	// "多按一次按钮"，而不是真的要它回去干活。
	GapFactID int64 `json:"gap_fact_id,omitempty"`
	// FreeRounds 是已经用掉的补验轮数（见 MaxFreeInterrogationRounds）。它单独记而不是
	// 混进 Runs：Runs 是"问了几次"，这个是"其中有几次是超预算的"，两者混在一起会让
	// 预算判定和界面上的「第 N/M 轮」同时失真。
	FreeRounds int `json:"free_rounds,omitempty"`
	// Unverified 表示这个目标的最后一次落地是「未通过验收但被放行」：预算用尽后仍未通过，
	// 或拷打给了 insufficient（无法判定）。它不改目标状态（目标仍是 met，任务照常收尾），
	// 但任务完成时必须显式说出来——把"没查"洗成"通过"，是这套机制最坏的失败方式。
	Unverified       bool   `json:"unverified,omitempty"`
	UnverifiedReason string `json:"unverified_reason,omitempty"`
	// Pending 表示这个目标有一轮拷打已入队/在跑但还没出结论。
	//
	// 落库而不是只放内存：拷打队列是内存的，进程重启会把排队中的轮次全部丢掉，而目标
	// 已经是 met ——谁也不会再问一次，图里也没有任何痕迹能看出"这个完成没被验收过"。
	// 启动时按这个标记重新排队（见 DB.PendingInterrogations）。
	Pending   bool  `json:"pending,omitempty"`
	PendingAt int64 `json:"pending_at,omitempty"` // 入队时间（unix 秒），便于排查卡死的轮次
}

// GoalInterrogation 读某个目标已累积的拷打状态（无记录时返回零值，nil error）。
//
// 只有"确实没有这一行/这个键"才返回零值：零值意味着 Runs=0、GapFactID=0，也就是预算
// 复位 + 旧证据关卡消失。若把任何查询错误都解释成"没有记录"，一次瞬时故障就能把这两道
// 门一起拆掉，而且失败方向是**放行**——所以这里 fail-closed，错误往上抛，由调用方决定
// 是跳过这轮还是拒绝盖章。
func (s *ExplorationStore) GoalInterrogation(goalID int64) (GoalInterrogationState, error) {
	var st GoalInterrogationState
	if s == nil || goalID <= 0 {
		return st, nil
	}
	var raw []byte
	err := s.db.QueryRow(`SELECT payload->$2::text FROM exploration_nodes WHERE id=$1 AND exploration_id=$3`,
		goalID, goalInterrogationKey, s.expID).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return GoalInterrogationState{}, nil
	case err != nil:
		return GoalInterrogationState{}, err
	case len(raw) == 0 || string(raw) == "null":
		return GoalInterrogationState{}, nil
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		// payload 是库内 JSON，写坏只可能来自手改/极旧数据：当作"没有记录"而不是让整个
		// 目标再也无法被盖章。这里与上面的查询错误不同——它是数据问题，不是读不到数据。
		return GoalInterrogationState{}, nil
	}
	return st, nil
}

// BumpGoalInterrogation 记录一轮预算内的拷打结果（runs+1 并写入最近结论）。
func (s *ExplorationStore) BumpGoalInterrogation(goalID int64, verdict, summary string) (GoalInterrogationState, error) {
	return s.BumpGoalInterrogationRound(goalID, verdict, summary, false)
}

// BumpGoalInterrogationRound 记录一轮拷打结果；clearing=true 表示这是预算用尽后的
// 补验轮（计入 FreeRounds，不计入预算判定）。
func (s *ExplorationStore) BumpGoalInterrogationRound(goalID int64, verdict, summary string, clearing bool) (GoalInterrogationState, error) {
	st, err := s.GoalInterrogation(goalID)
	if err != nil {
		return st, err
	}
	st.Runs++
	if clearing {
		st.FreeRounds++
	}
	st.LastRound = st.Runs
	st.LastVerdict = strings.TrimSpace(verdict)
	st.LastSummary = truncRunes(strings.TrimSpace(summary), 240)
	// 通过就摘掉「未经复审」的帽子：未验收描述的是"最后一次落地的性质"，不是历史污点。
	if st.LastVerdict == "pass" {
		st.Unverified = false
		st.UnverifiedReason = ""
	}
	// 一轮落地就说明它不再是 pending：状态写回和 pending 清除必须是同一次写，
	// 否则重启会看到"pending 且已有结论"的自相矛盾记录。
	st.Pending = false
	st.PendingAt = 0
	raw, err := json.Marshal(st)
	if err != nil {
		return st, err
	}
	return st, s.saveGoalInterrogation(goalID, raw)
}

// SetGoalGapFact 记下本轮 reject 写出的「缺口事实」节点 id（见 GapFactID 的说明）。
//
// 与 BumpGoalInterrogation 分两步而不是合并：事实节点必须在结论落地时才创建（要先有
// 退回后的 open 状态可挂靠），而轮数记账要独立于"事实写成功与否"——写事实失败不该让
// 这一轮拷打白跑。
func (s *ExplorationStore) SetGoalGapFact(goalID, factID int64) error {
	if s == nil || goalID <= 0 || factID <= 0 {
		return nil
	}
	st, err := s.GoalInterrogation(goalID)
	if err != nil {
		return err
	}
	st.GapFactID = factID
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.saveGoalInterrogation(goalID, raw)
}

// MarkGoalInterrogationUnverified 标记「未通过验收但被放行」（见 GoalInterrogationState.Unverified）。
func (s *ExplorationStore) MarkGoalInterrogationUnverified(goalID int64, reason string) error {
	if s == nil || goalID <= 0 {
		return nil
	}
	st, err := s.GoalInterrogation(goalID)
	if err != nil {
		return err
	}
	st.Unverified = true
	st.UnverifiedReason = truncRunes(strings.TrimSpace(reason), 240)
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.saveGoalInterrogation(goalID, raw)
}

// SetGoalInterrogationPending 标记/清除「有一轮拷打在排队或运行」（见 Pending 的说明）。
func (s *ExplorationStore) SetGoalInterrogationPending(goalID int64, pending bool) error {
	if s == nil || goalID <= 0 {
		return nil
	}
	st, err := s.GoalInterrogation(goalID)
	if err != nil {
		return err
	}
	if st.Pending == pending && !pending {
		return nil // 已经是 false：省掉一次无意义的写
	}
	st.Pending = pending
	if pending {
		st.PendingAt = time.Now().Unix()
	} else {
		st.PendingAt = 0
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.saveGoalInterrogation(goalID, raw)
}

// saveGoalInterrogation 把整份拷打状态写回目标 payload 的同一个键。
//
// 用 jsonb_set 原地改一个键，不重写整个 payload：目标文本、vulnclass 等由其它路径维护，
// 整份覆盖会把并发写入的字段抹掉（updateGoalPayload 就是一例）。
func (s *ExplorationStore) saveGoalInterrogation(goalID int64, raw []byte) error {
	_, err := s.db.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(payload, ARRAY[$2::text], $3::jsonb, true)
WHERE id=$1 AND exploration_id=$4`, goalID, goalInterrogationKey, string(raw), s.expID)
	return err
}

// PendingInterrogation 是一条重启后需要重新排队的拷打。
type PendingInterrogation struct {
	TaskID string
	GoalID int64
}

// PendingInterrogations 列出所有「已入队/在跑但没出结论」的拷打（跨任务）。
//
// 只给启动恢复用：队列本身是内存的，重启后这些轮次没有任何 goroutine 记得。
func (d *DB) PendingInterrogations() ([]PendingInterrogation, error) {
	if d == nil {
		return nil, nil
	}
	rows, err := d.Query(`SELECT t.id::text, n.id
FROM exploration_nodes n
JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind = 'goal'
  AND COALESCE(n.payload->'interrogations'->>'pending', 'false') = 'true'
ORDER BY n.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingInterrogation
	for rows.Next() {
		var p PendingInterrogation
		if err := rows.Scan(&p.TaskID, &p.GoalID); err != nil {
			return out, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ClearGoalInterrogationPending 按目标 id 清掉 pending 标记（不限定 exploration）：
// 供启动恢复清理「任务已不在内存里」的残留标记，避免它被永久计入未出结论。
func (d *DB) ClearGoalInterrogationPending(goalID int64) error {
	if d == nil || goalID <= 0 {
		return nil
	}
	_, err := d.Exec(`UPDATE exploration_nodes
SET payload = jsonb_set(jsonb_set(payload, '{interrogations,pending}', 'false'::jsonb, true), '{interrogations,pending_at}', '0'::jsonb, true)
WHERE id=$1 AND kind='goal' AND jsonb_typeof(payload->'interrogations')='object'`, goalID)
	return err
}

// PendingInterrogationGoalIDs 列出本探索图里「已入队但没出结论」的目标 id（恢复排队用）。
func (s *ExplorationStore) PendingInterrogationGoalIDs() ([]int64, error) {
	if s == nil {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='goal'
  AND COALESCE(payload->'interrogations'->>'pending', 'false') = 'true'
ORDER BY id`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return out, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// GoalVerificationSummary 是本任务所有目标的验收状态汇总（用于任务收尾时把
// 「有 N 个目标没被验收过」说出来，而不是让它们静默混进"已完成"）。
type GoalVerificationSummary struct {
	Goals      int `json:"goals"`      // 目标总数
	Met        int `json:"met"`        // 已 met 的目标数
	Verified   int `json:"verified"`   // 拷打判过 pass 的目标数
	Unverified int `json:"unverified"` // 未通过验收却被放行的目标数（见 Unverified）
	Pending    int `json:"pending"`    // 仍有拷打在排队/运行的目标数
}

// VerificationSummary 扫描本任务全部目标节点的拷打状态。
func (s *ExplorationStore) VerificationSummary() (GoalVerificationSummary, error) {
	var sum GoalVerificationSummary
	if s == nil {
		return sum, nil
	}
	rows, err := s.db.Query(`SELECT state, payload->'interrogations'
FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, s.expID)
	if err != nil {
		return sum, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			state string
			raw   []byte
		)
		if err := rows.Scan(&state, &raw); err != nil {
			return sum, err
		}
		sum.Goals++
		if state == "met" {
			sum.Met++
		}
		var st GoalInterrogationState
		if len(raw) > 0 && string(raw) != "null" {
			_ = json.Unmarshal(raw, &st) // 坏数据按"没有拷打记录"算，不算通过
		}
		switch {
		case st.Pending:
			sum.Pending++
		case st.Unverified:
			sum.Unverified++
		case st.LastVerdict == "pass":
			sum.Verified++
		}
	}
	return sum, rows.Err()
}

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
