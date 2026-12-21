package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sourcehistory"
	actool "github.com/Autumn-27/norma/tool"
)

// findingReviewRecorder 是「漏洞落库」与「自动黑盒复核」之间唯一的接线点。
//
// 为什么必须包在 evidence store 外面：报告的落库是 agent 触发的，但复核会话必须由
// **服务端**在写事务提交之后另起——如果让 worker 自己"写完顺手调一下复核"，模型就
// 能靠少写一次来逃过复核，而且写事务未提交时会话已经读到半截数据。这里包一层，
// 只有 Record 真正返回成功（且不是命中已存在的重复漏洞）才入队。
type findingReviewRecorder struct {
	agent.FindingRecorder
	server *Server
}

func (r findingReviewRecorder) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	out, err := r.FindingRecorder.Record(ctx, in, refs)
	if err != nil {
		return out, err
	}
	if out == nil || r.server == nil || ctx.Err() != nil {
		return out, nil
	}
	// Deduped=true 表示这次是命中已存在的漏洞（同一份证据重复上报）。重复上报不该
	// 重复复核：worker 反复 report 同一条会把队列排满，而结论不会因此更可信。
	if !out.Deduped {
		r.server.enqueueFindingReview(out.FindingID)
	}
	return out, nil
}

// 自动复核的系统配置。三项都落在 settings 表，每次入队/调度/开跑时现读，
// 因此保存后立即生效，无需重启或重建 Agent：
//   - finding_review_enabled：总开关，默认开（保持引入配置前的行为）；
//   - finding_review_max_agents：同时运行的自动复核 Agent 上限，默认 3（最多同时三条）；
//   - finding_review_severities：允许自动复核的严重等级，逗号分隔，默认全部四档。
const (
	settingFindingReviewEnabled    = "finding_review_enabled"
	settingFindingReviewMaxAgents  = "finding_review_max_agents"
	settingFindingReviewSeverities = "finding_review_severities"

	defaultFindingReviewMaxAgents = 3
	maxFindingReviewAgents        = 32
)

// findingReviewAllSeverities 是合法的自动复核范围，按严重程度从高到低排列。
// 配置、接口回显与日志都使用这一顺序，避免不同入口给出不同排列。
var findingReviewAllSeverities = []string{
	db.SeverityCritical, db.SeverityHigh, db.SeverityMedium, db.SeverityLow,
}

// findingReviewEnabled 读自动复核总开关。缺省为开；只有明确写入关闭值才关闭，
// 读配置出错也按默认开启处理——不能把一次读库抖动解释成"功能被关掉了"。
func (s *Server) findingReviewEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	v, ok, err := s.m.pg.GetSetting(settingFindingReviewEnabled)
	if err != nil || !ok {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "false", "0", "off", "no":
		return false
	default:
		return true
	}
}

// findingReviewMaxAgents 读同时运行的自动复核 Agent 上限。缺省或写坏时回落到 3
// （默认最多同时三条），超过硬上限时按硬上限截断，避免手改数据库把并发打穿。
func (s *Server) findingReviewMaxAgents() int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return defaultFindingReviewMaxAgents
	}
	v, ok, err := s.m.pg.GetSetting(settingFindingReviewMaxAgents)
	if err != nil || !ok {
		return defaultFindingReviewMaxAgents
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 {
		return defaultFindingReviewMaxAgents
	}
	if n > maxFindingReviewAgents {
		return maxFindingReviewAgents
	}
	return n
}

// findingReviewSeverities 读自动复核范围（严重等级）。未配置或整行都写坏时回落到
// 全部四档：范围配置损坏不应让自动复核静默消失。
func (s *Server) findingReviewSeverities() []string {
	all := slices.Clone(findingReviewAllSeverities)
	if s == nil || s.m == nil || s.m.pg == nil {
		return all
	}
	v, ok, err := s.m.pg.GetSetting(settingFindingReviewSeverities)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return all
	}
	selected := map[string]bool{}
	for _, raw := range strings.Split(v, ",") {
		sev := strings.ToLower(strings.TrimSpace(raw))
		if db.ValidSeverity(sev) {
			selected[sev] = true
		}
	}
	out := make([]string, 0, len(selected))
	for _, sev := range findingReviewAllSeverities {
		if selected[sev] {
			out = append(out, sev)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

// normalizeFindingReviewSeverities 校验并规范化接口传入的复核范围：只接受四档
// 合法等级，去重并按固定顺序返回；空集合或未知等级直接拒绝，避免"保存成功但
// 永远不复核"的歧义配置。
func normalizeFindingReviewSeverities(in []string) ([]string, error) {
	selected := map[string]bool{}
	for _, raw := range in {
		sev := strings.ToLower(strings.TrimSpace(raw))
		if !db.ValidSeverity(sev) {
			if sev == "" {
				return nil, errors.New("严重等级不能为空")
			}
			return nil, fmt.Errorf("未知的严重等级 %q", raw)
		}
		selected[sev] = true
	}
	if len(selected) == 0 {
		return nil, errors.New("至少选择一个严重等级")
	}
	out := make([]string, 0, len(selected))
	for _, sev := range findingReviewAllSeverities {
		if selected[sev] {
			out = append(out, sev)
		}
	}
	return out, nil
}

// findingReviewSeverityAllowed 判断某个严重等级是否在自动复核范围内。
func (s *Server) findingReviewSeverityAllowed(severity string) bool {
	sev := strings.ToLower(strings.TrimSpace(severity))
	return slices.Contains(s.findingReviewSeverities(), sev)
}

// findingReviewQueueDepth 是自动复核队列的容量。满了直接丢弃并记日志——丢掉一条
// 复核只是漏复核一次（还能人工发起），而阻塞 report_finding 会把 agent 的写回链路
// 卡死在最不该卡的地方。
const findingReviewQueueDepth = 1024

// enqueueFindingReview 把一条漏洞放进自动复核队列。非阻塞：调用方是 agent 的工具
// 调用路径，绝不能在这里等。
func (s *Server) enqueueFindingReview(findingID int64) {
	if findingID <= 0 || s == nil || s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	// 总开关关闭时不入队、不建会话；已在跑的复核不会被中断。
	if !s.findingReviewEnabled() {
		return
	}
	s.ensureFindingReviewScheduler()
	select {
	case s.reviewQ <- findingID:
	default:
		log.Printf("[review] 队列已满（%d），漏洞 #%d 本次未自动复核；可在漏洞详情手动发起", findingReviewQueueDepth, findingID)
	}
}

// ensureFindingReviewScheduler 懒初始化自动复核队列、唤醒信号与调度协程。
// 没有任何漏洞被发现时零开销。
func (s *Server) ensureFindingReviewScheduler() {
	s.reviewOnce.Do(func() {
		s.reviewQ = make(chan int64, findingReviewQueueDepth)
		s.reviewWake = make(chan struct{}, 1)
		go s.drainFindingReviews(s.reviewQ)
	})
}

// wakeFindingReviewScheduler 叫醒正在等空位的调度协程。保存并发数/开关后调用，
// 让"调大上限立即补位、关闭后立即停止派发"无需等下一次轮询。
func (s *Server) wakeFindingReviewScheduler() {
	if s == nil || s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	s.ensureFindingReviewScheduler()
	select {
	case s.reviewWake <- struct{}{}:
	default:
	}
}

// drainFindingReviews 是自动复核的调度协程：从队列取漏洞，拿到并发名额后
// 另起 goroutine 执行，从而最多同时运行 findingReviewMaxAgents 条复核。
//
// 默认上限为 3：允许少量漏洞并行复核以缩短排队等待，同时用硬上限兜住并发——一个任务
// 动辄几十条漏洞，每条都触发一次完整 Agent 会话，无节制并发会把 provider 的额度/限流
// 打穿。需要更高吞吐时由管理员在系统配置里显式调大上限，并自行承担额度消耗；设为 1
// 即逐条串行。上限调小时不打断在跑的会话，只是不再派发新任务，直到在跑数量回落到新上限以下。
func (s *Server) drainFindingReviews(q chan int64) {
	for {
		select {
		case <-s.ctx.Done():
			return
		case id := <-q:
			if !s.acquireFindingReviewSlot() {
				// 服务关闭或自动复核已关闭：丢弃尚未开始的排队项。
				continue
			}
			go func(id int64) {
				defer s.releaseFindingReviewSlot()
				s.runFindingReviewSafely(id)
			}(id)
		}
	}
}

// acquireFindingReviewSlot 阻塞等待一个并发名额。返回 false 表示服务正在关闭或
// 自动复核被关闭，调用方应丢弃当前排队项。开关与上限每次现读，配置修改即时生效。
func (s *Server) acquireFindingReviewSlot() bool {
	for {
		if s.ctx == nil || s.ctx.Err() != nil {
			return false
		}
		if !s.findingReviewEnabled() {
			return false
		}
		limit := s.findingReviewMaxAgents()
		s.reviewMu.Lock()
		if s.reviewActive < limit {
			s.reviewActive++
			s.reviewMu.Unlock()
			return true
		}
		s.reviewMu.Unlock()
		select {
		case <-s.ctx.Done():
			return false
		case <-s.reviewWake:
			// 有名额释放或配置变更，回到循环重新读取上限/开关。
		case <-time.After(500 * time.Millisecond):
			// 兜底：外部直接改库（绕过系统配置接口）时也能在短时间内感知。
		}
	}
}

// releaseFindingReviewSlot 归还并发名额并唤醒调度协程补位。
func (s *Server) releaseFindingReviewSlot() {
	s.reviewMu.Lock()
	if s.reviewActive > 0 {
		s.reviewActive--
	}
	s.reviewMu.Unlock()
	select {
	case s.reviewWake <- struct{}{}:
	default:
	}
}

// runFindingReviewSafely 给消费循环兜住 panic。
//
// 复核跑的是完整 Agent 会话，panic 可能来自 SDK 或服务端任意一层；Go 里未 recover 的
// panic 在任意 goroutine 都会终止整个进程，不是"静默停掉自动复核"。conversations.go 的
// runTriggeredRun 早就这么做了，这条队列不能漏。
func (s *Server) runFindingReviewSafely(id int64) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[review] 漏洞 #%d 自动复核 panic: %v\n%s", id, r, debug.Stack())
		}
	}()
	s.runFindingReview(id)
}

// findingReviewToolKeys 是复核会话要绑定的工具清单。种子、迁移与绑定都按它走，改名
// 要同步；**硬前置**只有其中两个，见 findingReviewRequiredToolKeys。
func (s *Server) findingReviewToolKeys() []string {
	return []string{"get_finding_retest_context", "record_finding_retest_result", saveFindingPacketTool}
}

// findingReviewRequiredToolKeys 是**硬前置**：缺了它们复核根本跑不完（读不到证据、
// 交不出结论）。save_finding_packet 不在此列——它只用来补复测报文，人工复核里也是可选的；
// 把它当硬前置，用户关掉一个可选工具就会让自动复核全部静默停摆。
func (s *Server) findingReviewRequiredToolKeys() []string {
	return []string{"get_finding_retest_context", "record_finding_retest_result"}
}

// reviewAgentReady 检查复核 Agent 是否具备跑起来的最小条件。缺任何一项就**不建会话**
// ——会话建出来也跑不完，只会把 finding_retests 那条 automatic 记录占住。
func (s *Server) reviewAgentReady(agentKey string) (string, bool) {
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil {
		return "读取复核 Agent 失败：" + err.Error(), false
	}
	if a == nil {
		return "复核 Agent 不存在（" + agentKey + "）", false
	}
	if !a.Enabled {
		return "复核 Agent 未启用（" + agentKey + "）", false
	}
	for _, key := range s.findingReviewRequiredToolKeys() {
		t, err := s.m.pg.GetTool(key)
		if err != nil {
			return "读取工具 " + key + " 失败：" + err.Error(), false
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, agentKey) {
			return "工具 " + key + " 未启用或未绑定到复核 Agent", false
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: agentKey}) == nil {
		return s.chatUnavailableReason(), false
	}
	return "", true
}

// runFindingReview 真正跑一轮自动复核。调度器已保证同时运行的数量不超过配置上限。
func (s *Server) runFindingReview(findingID int64) {
	ctx := s.ctx
	if ctx == nil || ctx.Err() != nil {
		return
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		log.Printf("[review] 漏洞 #%d 读取失败：%v", findingID, err)
		return
	}
	if f == nil {
		return
	}
	// 总开关与范围在这里再判一次：从入队到真正开跑之间，管理员可能已经关掉开关或
	// 收窄了范围，排队中的漏洞不能绕过最新配置。已在跑的复核不受影响。
	if !s.findingReviewEnabled() {
		log.Printf("[review] 漏洞 #%d 跳过自动复核：自动复核已在系统配置中关闭", findingID)
		return
	}
	if !s.findingReviewSeverityAllowed(f.Severity) {
		log.Printf("[review] 漏洞 #%d 跳过自动复核：严重等级 %s 不在当前复核范围（%s）内",
			findingID, f.Severity, strings.Join(s.findingReviewSeverities(), ","))
		return
	}
	// 区间模式的证据是「两个固定提交之间的改动」，而复核 Agent 只能看到期末 tip 那棵树。
	// 对区间中途已修复的发现，看 tip 会得出"漏洞不存在"的结论，而结论会直接改写漏洞
	// 状态（refuted → 误报）。人工复核早就用 409 挡掉了这条路径，自动复核必须同样跳过。
	if f.HistoryImpact != nil && f.HistoryImpact.Mode == sourcehistory.RangeMode {
		log.Printf("[review] 漏洞 #%d 是区间发现，跳过自动复核（需按固定提交的区间证据人工复核）", findingID)
		return
	}
	if reason, ok := s.reviewAgentReady(db.FindingReviewAgentKey); !ok {
		log.Printf("[review] 漏洞 #%d 跳过自动复核：%s", findingID, reason)
		return
	}
	// 已经有一条与**当前证据版本**一致的自动复核，就不再重复跑：既不重花 token，
	// 也不会出现两条结论互相打架。证据变过（evidence_version 变了）才允许重跑。
	fresh, err := s.m.pg.HasFreshAutomaticReview(findingID)
	if err != nil {
		log.Printf("[review] 漏洞 #%d 读取历史复核失败：%v", findingID, err)
		return
	}
	if fresh {
		return
	}
	retest, conv, created, err := s.m.pg.CreateFindingReview(ctx, findingID, nil)
	if errors.Is(err, sql.ErrNoRows) {
		return // 漏洞已被删除
	}
	if err != nil {
		log.Printf("[review] 漏洞 #%d 创建复核会话失败：%v", findingID, err)
		return
	}
	if !created {
		// 已有一条在飞的复核（人工发起或上一轮自动），让它先跑完。
		return
	}
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	// 同步跑完本轮；并发上限由调度器按配置控制，每个名额对应一个这样的 goroutine。
	s.runConversationSync(conv, retest.InitialMessage(), busyKey)
}

// settingFindingReviewerPuaBound 标记 pua skill 已绑给自动复核 agent。
//
// 单独打标而不是每次启动都补绑：用户如果主动把 pua 从该 agent 上解绑（比如觉得
// 提示词里的强硬口吻不适合自己的团队），下次重启不该把人的决定推翻。
const settingFindingReviewerPuaBound = "finding_reviewer_pua_v1"

// puaSkillName 是让复核 Agent 做蓝军自攻击的那个 skill 的目录名。
const puaSkillName = "pua"

// seedFindingReviewer 建立自动复核 Agent（key=finding_reviewer）：agent 行、默认提示词、
// 三个复核工具的绑定、pua skill 的可见性。
//
// 不复用 retester 的原因：两者的入口语义完全不同——retester 是人点进去、只读核对；
// 这个会自动起会话，并且被授予了改等级、改处置状态的权力。共用一个 agent key 会让
// 「人能手动发起」的那条路也带上改等级的权限，也让人无法只关掉自动复核而不影响手动的。
func (s *Server) seedFindingReviewer() error {
	// 工具行已由 seedOrchestrationTools 建好（并绑给 retester）；这里补自动复核的绑定。
	// 必须用追加式绑定：tools 行的种子是 ON CONFLICT DO NOTHING，第二个 agent 加不进去。
	if err := s.m.pg.AddAgentToToolBinding(db.FindingReviewAgentKey, s.findingReviewToolKeys()); err != nil {
		return err
	}
	if err := s.migrateReviewResultToolSchema(); err != nil {
		return err
	}
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock(7337741011)`); err != nil {
		return err
	}
	const desc = "自动复核：漏洞落库后由平台自动起会话，加载 PUA 方法对原报告做蓝军自攻击，按黑盒攻击链是否闭合判定真实性与危害等级，可改等级、确认漏洞或标记误报。"
	var id int64
	if err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'漏洞自动复核',$2,'assistant',false,true)
ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingReviewAgentKey, desc).Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id == 0 {
		// 已存在的库：agent 行在，只是 ON CONFLICT 没有返回新 id。
		if err = tx.QueryRow(`SELECT id FROM agents WHERE key=$1`, db.FindingReviewAgentKey).Scan(&id); err != nil {
			return err
		}
	}
	// 提示词不放在"首次种子化"的开关里：agent 存在但没有提示词、或提示词还停在旧系统
	// 正文时，光靠首次写入永远补不上——而缺了这段正文，复核 Agent 会退化成通用助手。
	// ensureReviewPrompt 自身幂等，重复启动不会产生冗余版本。
	var knownHash string
	if v, ok, err := s.m.pg.GetSetting(settingReviewerPromptHash); err == nil && ok {
		knownHash = v
	}
	newHash, err := ensureReviewPrompt(tx, id, knownHash)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,$2)
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, settingReviewerPromptHash, newHash); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if err := s.applyReviewerTurnBudget(); err != nil {
		return err
	}
	return s.bindPuaToReviewer()
}

// settingReviewerPromptHash 记录"系统最后一次写入的正文"的 sha256。
//
// 用它而不是在提示词里塞版本标记：这样才能区分"这段文字还是系统写的、可以直接升级"
// 和"用户改过了、必须原样保留"。塞标记的做法要么污染模型的输入，要么一旦忘记改标记
// 就静默失去升级能力。
const settingReviewerPromptHash = "finding_reviewer_prompt_hash"

// ensureReviewPrompt 保证自动复核 Agent 有一条可用的提示词，并在它仍是系统正文时
// 跟上代码里的最新默认值。
//
// 规则：
//   - 没有 current_prompt_id → 写入默认正文；
//   - 正文已等于默认值 → 什么都不做；
//   - updated_by='system' 且（没有记录过哈希，或当前正文的哈希与记录一致）→ 说明这行
//     自上次系统写入后没人改过，可以安全升级；
//   - 其余情况（用户编辑过）→ 一个字都不动。
func ensureReviewPrompt(tx *sql.Tx, agentID int64, knownHash string) (string, error) {
	return ensureBuiltinPrompt(tx, agentID, agent.FindingReviewerDefaultPrompt, knownHash)
}

// ensureBuiltinPrompt 是内置提示词的通用维护逻辑（finding_reviewer / interrogator 共用）：
//   - 没有 current_prompt_id → 写入默认正文；
//   - 正文已等于内置默认值 → 什么都不做；
//   - updated_by='system' 且（没有记录过哈希，或当前正文的哈希与记录一致）→ 说明这行
//     自上次系统写入后没人改过，可以安全升级；
//   - 其余情况（用户编辑过）→ 一个字都不动。
//
// 返回本次应记录的系统正文哈希（调用方写回 settings）。
func ensureBuiltinPrompt(tx *sql.Tx, agentID int64, tmpl, knownHash string) (string, error) {
	if agentID <= 0 {
		return knownHash, nil
	}
	var current *int64
	if err := tx.QueryRow(`SELECT current_prompt_id FROM agents WHERE id=$1`, agentID).Scan(&current); err != nil {
		return knownHash, err
	}
	const insert = `INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
VALUES ($1, COALESCE((SELECT max(version) FROM agent_prompts WHERE agent_id=$1), 0) + 1, $2, $3, 'system') RETURNING id`
	if current == nil {
		var pid int64
		if err := tx.QueryRow(insert, agentID, tmpl, "内置默认").Scan(&pid); err != nil {
			return knownHash, err
		}
		if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
			return knownHash, err
		}
		return hashPrompt(tmpl), nil
	}
	var text string
	var by sql.NullString
	err := tx.QueryRow(`SELECT template_text, updated_by FROM agent_prompts WHERE id=$1`, *current).Scan(&text, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return knownHash, nil
	}
	if err != nil {
		return knownHash, err
	}
	if text == tmpl {
		return hashPrompt(tmpl), nil
	}
	if by.String != "system" {
		return knownHash, nil // 用户改过，保留
	}
	if knownHash != "" && knownHash != hashPrompt(text) {
		return knownHash, nil // 系统写过之后又被人改过，只是 updated_by 没跟着变
	}
	var pid int64
	if err := tx.QueryRow(insert, agentID, tmpl, "升级为最新内置版").Scan(&pid); err != nil {
		return knownHash, err
	}
	if _, err := tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID); err != nil {
		return knownHash, err
	}
	return hashPrompt(tmpl), nil
}

func hashPrompt(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func reviewPromptHash() string { return hashPrompt(agent.FindingReviewerDefaultPrompt) }

// settingReviewResultSeverity = 给 record_finding_retest_result 的 tools 行补 severity 参数。
const settingReviewResultSeverity = "review_result_severity_v1"

// migrateReviewResultToolSchema 给已存在的库补上 severity 参数。
//
// 为什么必须单独迁移：tools 表的种子是 ON CONFLICT DO NOTHING，老库那行一直是
// 三参数的旧 schema；而 ToolResolve 会用 **DB 里的 schema 覆盖代码里的**。只改 Go 里的
// objSchema 的话，模型永远看不到 severity，自动复核就永远交不出等级——这正是这套功能
// 最容易"看起来做完了、实际不生效"的地方。
//
// 只补缺失的 properties 与仍是最初系统文案的 description，用户改过的一律不动。
func (s *Server) migrateReviewResultToolSchema() error {
	if v, ok, err := s.m.pg.GetSetting(settingReviewResultSeverity); err == nil && ok && v == "1" {
		return nil
	}
	var tool actool.CoreTool
	for _, t := range s.findingRetestTools() {
		if t.Name() == "record_finding_retest_result" {
			tool = t
		}
	}
	if tool == nil {
		return nil
	}
	raw, err := json.Marshal(tool.InputSchema())
	if err != nil {
		return err
	}
	var obj struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	if prop, ok := obj.Properties["severity"]; ok && len(prop) > 0 {
		if _, err := s.m.pg.Exec(`UPDATE tools
SET schema=jsonb_set(schema,ARRAY['properties','severity'],$1::jsonb,true), updated_at=now()
WHERE key='record_finding_retest_result' AND system
  AND NOT (COALESCE(schema->'properties','{}'::jsonb) ? 'severity')`, string(prop)); err != nil {
			return err
		}
	}
	// 描述只在这行仍是种子原值时替换（同时带上 severity 的用法），避免覆盖用户的改写。
	if _, err := s.m.pg.Exec(`UPDATE tools
SET description=$1, updated_at=now()
WHERE key='record_finding_retest_result' AND system
  AND description LIKE '为当前复核会话保存唯一结论；原漏洞证据与报告保持不变。会话成功结束%'`,
		tool.Description()); err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingReviewResultSeverity, "1")
}

// bindPuaToReviewer 把 pua skill 加进自动复核 Agent 的可见 skill。一次性：用户后来
// 主动解绑的决定会被保留。
func (s *Server) bindPuaToReviewer() error {
	a, err := s.m.pg.GetAgentByKey(db.FindingReviewAgentKey)
	if err != nil || a == nil {
		return err
	}
	// 开关记录的是**绑给哪个 agent id**，不是布尔值。只记"绑过"不够：删掉 agent 后
	// agent_skill_visibility 会 CASCADE 删行，重建的 agent 是新 id，而开关还是旧值——
	// 那时必须补绑，否则复核 Agent 永远看不到 pua，提示词 §1 变成空话。
	// 反过来，用户主动解绑时 id 没变：开关与当前 id 相同就直接返回，尊重人的决定。
	if v, ok, err := s.m.pg.GetSetting(settingFindingReviewerPuaBound); err == nil && ok && v == strconv.FormatInt(a.ID, 10) {
		return nil
	}
	if err := s.m.pg.ToggleSkillVisibility(a.ID, puaSkillName, true); err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingFindingReviewerPuaBound, strconv.FormatInt(a.ID, 10))
}

// settingReviewerTurnBudget 记录"已给复核 Agent 设过轮次上限"。
const settingReviewerTurnBudget = "finding_reviewer_turn_budget_v1"

// applyReviewerTurnBudget 把复核 Agent 的 max_turns 从「不设上限」收到 32。
//
// 复核链路默认最多同时运行 3 条（并发上限默认 3）：max_turns=0 的 SDK 语义是不设限，
// 配 run_seconds=1200，一条漏洞最坏能占住一个名额 20 分钟，几十条漏洞就会长期堵在队列里。
// 32 轮足够"读证据 + 看报文 + 交结论"。只做一次：之后用户改成别的值（包括改回 0）都保留，
// 不再覆盖。
func (s *Server) applyReviewerTurnBudget() error {
	if v, ok, err := s.m.pg.GetSetting(settingReviewerTurnBudget); err == nil && ok && v == "1" {
		return nil
	}
	a, err := s.m.pg.GetAgentByKey(db.FindingReviewAgentKey)
	if err != nil || a == nil {
		return err
	}
	if a.MaxTurns == 0 {
		if err := s.m.pg.SetAgentMaxTurns(db.FindingReviewAgentKey, 32); err != nil {
			return err
		}
	}
	return s.m.pg.SetSetting(settingReviewerTurnBudget, "1")
}

// reviewBacklogLimit 是启动补跑的上限：重启后最多补 50 条，避免大库启动风暴。
const reviewBacklogLimit = 50

// settingReviewBootAt 记录上一次服务启动时间（RFC3339）。补跑只收"上一轮服务期内产生的"
// 漏洞：没有这个水位的话，第一次升级就会把全部历史漏洞复核一遍。
const settingReviewBootAt = "finding_review_boot_at"

// ResumePendingFindingReviews 在服务真正开始对外服务前把上一轮丢掉/打断的复核重新入队。
// 队列在内存里，进程重启会让排着的漏洞永久没有自动复核；这里补一次，且跳过区间发现
// （它们的证据不是 tip，见 runFindingReview）。
//
// 由进程入口（cmd/artex）在 New 之后显式调用，而不是塞进 New：New 也被测试与嵌入方
// 使用，自动起真实复核会话必须只发生在真正启动服务的时候。
func (s *Server) ResumePendingFindingReviews() {
	if s == nil || s.m == nil || s.m.pg == nil || s.ctx == nil || s.ctx.Err() != nil {
		return
	}
	now := time.Now().UTC()
	if prev, ok, err := s.m.pg.GetSetting(settingReviewBootAt); err == nil && ok && prev != "" {
		if since, perr := time.Parse(time.RFC3339, prev); perr == nil {
			if !s.findingReviewEnabled() {
				log.Printf("[review] 自动复核已在系统配置中关闭，跳过启动补跑")
			} else {
				// 范围在查询里就过滤掉：补跑名额有限，不能让范围外的漏洞把名额占满。
				ids, err := s.m.pg.ListFindingsNeedingAutomaticReview(since, reviewBacklogLimit, s.findingReviewSeverities()...)
				if err != nil {
					log.Printf("[review] 读取待补跑漏洞失败：%v", err)
				} else if len(ids) > 0 {
					log.Printf("[review] 启动补跑自动复核 %d 条（自 %s 起）", len(ids), since.Format(time.RFC3339))
					for _, id := range ids {
						s.enqueueFindingReview(id)
					}
				}
			}
		}
	}
	// 无论是否有补跑都推进水位：本轮之后产生的漏洞由下一轮启动负责。
	if err := s.m.pg.SetSetting(settingReviewBootAt, now.Format(time.RFC3339)); err != nil {
		log.Printf("[review] 记录启动水位失败：%v", err)
	}
}
