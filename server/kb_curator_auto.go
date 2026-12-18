package server

import (
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// kbCuratorAgentKey 是「入库员」的 agent key。它在 skill 库里恒有定义，
// 这里只做字符串复用，避免拼写漂移。
const kbCuratorAgentKey = "kb_curator"

// kbCuratorFiredSetting 记录"哪些 finding 已经派过入库员"。
//
// 用 settings 存一行逗号分隔的 id 集合，而不是内存 map：验证完成可能发生在
// 任意一次服务重启前后，内存集合一重启就清空，会把同一批漏洞重新派一遍，
// 白白烧一堆 LLM 调用。集合只增不减，量与漏洞数同阶（几千个 id ≈ 几十 KB）。
const kbCuratorFiredSetting = "kb_curator_fired_findings"

// maybeDispatchKBCurator 在漏洞**验证通过**之后派一次「入库员」，把这条 POC
// 沉淀进跨标靶知识库。
//
// 当前平台没有独立 finding_checks 表；验证通过的等价时刻是：
//   - finding_retests 复核结论 confirmed（自动复核或人工复核）；
//   - 或人工在发现详情页把处置状态改为 confirmed（该路径只做直接回填，不派 Agent）。
//
// 每个 finding 只派一次：同一漏洞被反复验证不该反复入库。
func (s *Server) maybeDispatchKBCurator(findingID int64) {
	if findingID <= 0 || s.m == nil || s.m.pg == nil || s.kb == nil {
		return
	}

	// 2) 去重：这个 finding 已经派过就不再来一次
	if !s.markKBCuratorFired(findingID) {
		return
	}

	// 3) agent 不在（被用户删了）就别建会话
	agent, err := s.m.pg.GetAgentByKey(kbCuratorAgentKey)
	if err != nil || agent == nil {
		log.Printf("[kb_curator] agent 不存在，跳过 finding %d 的自动入库", findingID)
		return
	}

	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil {
		log.Printf("[kb_curator] 读取 finding %d 失败: %v", findingID, err)
		return
	}

	// 4) 拼一条自足的消息：入库员只有 kb_search/kb_get/kb_add，读不到 findings 表，
	//    所以 POC 的要素必须在消息里给全，否则它只能瞎猜或拒绝落库。
	var taskID int64
	var taskDesc, taskGoal string
	if f.TaskID != nil {
		taskID = *f.TaskID
		if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
			taskDesc = t.Description
			taskGoal = t.Goal
		}
	}

	msg := kbCuratorIngestMessage(f, taskID)
	title := "自动入库 · finding#" + strconv.FormatInt(findingID, 10)
	log.Printf("[kb_curator] 派发自动入库：finding %d（%s / %s）", findingID, f.VulnClass, f.Severity)
	s.StartTriggeredRun(kbCuratorAgentKey, title, msg, taskID, true, taskDesc, taskGoal)
}

// kbCuratorIngestMessage 把一条已验证漏洞整理成入库员能直接执行的材料。
//
// 三件套（category / engagement / asset_target）必须显式给出 —— kb_add 缺项直接拒，
// 让 agent 自己去猜等于白跑一轮。
func kbCuratorIngestMessage(f *db.DBFinding, taskID int64) string {
	var b strings.Builder
	b.WriteString("【自动入库任务】下面这条漏洞已经过验证（复核结论 verdict=confirmed，")
	b.WriteString("findings.status=confirmed）。请把它沉淀进知识库，供以后审计同类代码时复用。\n\n")

	b.WriteString("漏洞要素：\n")
	b.WriteString("- finding_id: " + strconv.FormatInt(f.ID, 10) + "\n")
	if taskID > 0 {
		b.WriteString("- 来源任务: task#" + strconv.FormatInt(taskID, 10) + "\n")
	}
	if f.Name != "" {
		b.WriteString("- 名称: " + f.Name + "\n")
	}
	b.WriteString("- 类别(vuln_class): " + f.VulnClass + "\n")
	b.WriteString("- 严重度: " + f.Severity + "\n")
	if f.Summary != "" {
		b.WriteString("- 摘要: " + clip(f.Summary, 1200) + "\n")
	}
	if f.Evidence != "" {
		b.WriteString("- 证据: " + clip(f.Evidence, 6000) + "\n")
	}
	if f.Report != "" {
		b.WriteString("- 详细报告: " + clip(f.Report, 6000) + "\n")
	}

	b.WriteString("\n落库要求：\n")
	b.WriteString("1. 先用 kb_search 查重（同 vuln_class + 同产品/组件 + 相似利用点就算重复）。")
	b.WriteString("   真重复就说明哪条已有、差异在哪，然后结束，不要硬塞新条目。\n")
	b.WriteString("2. 不重复就 kb_add，且必须显式给出：\n")
	b.WriteString("   · category：从既有分类里选最贴的一个，不能是 other\n")
	b.WriteString("   · asset_target：本次被打的目标（域名/IP/产品名）\n")
	b.WriteString("   · verified: true\n")
	b.WriteString("   · verified_note：写清「哪次验证、看到什么现象、为什么判定成立」\n")
	b.WriteString("   · engagement_id / engagement_name：沿用本条发现所属的任务标识\n")
	b.WriteString("3. 正文要写成「以后照着能复现」的形式：前置条件、请求/命令、判据、")
	b.WriteString("   失败时的常见原因。技术内容保留，客户名和无关资产名去掉。\n")
	b.WriteString("4. 落完把 kb 条目 id 和一句话结论回给我。\n")

	return b.String()
}

// clip 截断过长文本，并在截断处留标记 —— 免得 agent 以为内容就这么短。
func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…（已截断，完整内容见漏洞详情）"
}

// markKBCuratorFired 把 findingID 记进已派集合；已存在返回 false。
func (s *Server) markKBCuratorFired(findingID int64) bool {
	if findingID <= 0 {
		return false
	}
	s.kbCuratorMu.Lock()
	defer s.kbCuratorMu.Unlock()

	if s.kbCuratorFired == nil {
		s.kbCuratorFired = map[int64]bool{}
		if raw, _, err := s.m.pg.GetSetting(kbCuratorFiredSetting); err == nil && raw != "" {
			for _, part := range strings.Split(raw, ",") {
				if id, e := strconv.ParseInt(strings.TrimSpace(part), 10, 64); e == nil {
					s.kbCuratorFired[id] = true
				}
			}
		}
	}
	if s.kbCuratorFired[findingID] {
		return false
	}
	s.kbCuratorFired[findingID] = true

	// 回写。集合量小（每 finding 一个整数），整串重写比逐条 INSERT 简单可靠。
	ids := make([]string, 0, len(s.kbCuratorFired))
	for id := range s.kbCuratorFired {
		ids = append(ids, strconv.FormatInt(id, 10))
	}
	if err := s.m.pg.SetSetting(kbCuratorFiredSetting, strings.Join(ids, ",")); err != nil {
		log.Printf("[kb_curator] 记录已派集合失败（下次可能重复派发）: %v", err)
	}
	return true
}

// fixKBCuratorToolBinding 给「入库员」补上 kb_search 绑定。
//
// 为什么需要单独补：seedSubAgent 创建 agent 时会调 AddAgentToToolBinding，
// 但那要求 tools 表里已经有对应行。老库升级上来时，kb_search 那行的 agents
// 列表是更早一次 seed 写死的，不含 kb_curator —— 结果是入库员有 kb_get/kb_add，
// 唯独缺 kb_search，查重只能靠 kb_get 逐个 key 去猜，效率极低而且容易漏。
// 这里幂等地补一次，老库新库都安全。
func (s *Server) fixKBCuratorToolBinding() {
	const flag = "kb_curator_kbsearch_bind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if a, _ := s.m.pg.GetAgentByKey(kbCuratorAgentKey); a == nil {
		return // agent 不在，等它 seed 出来再说
	}
	if err := s.m.pg.AddAgentToToolBinding(kbCuratorAgentKey, []string{"kb_search"}); err != nil {
		log.Printf("[kb_curator] 补绑 kb_search 失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[kb_curator] 已补绑 kb_search（查重不再只靠 kb_get 猜 key）")
}

// seedKBCuratorAgent 预置「入库员」agent：把用户投喂的材料整理成 KB 条目并落库。
// 只在对话里手动点名运行（不挂触发器）——它不是流水线岗位，是给操作者用的录入助手。
//
// 幂等 + 不覆盖用户改动：settings flag 守卫，只跑一次；key 已被占用就整段跳过。
func (s *Server) seedKBCuratorAgent() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "kb_curator_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 无论成败只尝试一次

	if exist, _ := s.m.pg.GetAgentByKey(kbCuratorAgentKey); exist != nil {
		return // key 已被占用（用户手建过）——不覆盖
	}
	a, err := s.m.pg.CreateAgent(kbCuratorAgentKey, "入库员",
		"把投喂的脚本/请求/复盘/CVE 说明整理成知识库条目：查重、归类、规范化字段、落库（manual 模式）。")
	if err != nil {
		log.Printf("[kb_curator] 创建 agent 失败: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.KBCuratorDefaultPrompt); err != nil {
		log.Printf("[kb_curator] seed prompt 失败: %v", err)
	}
	// 它只负责整理知识库条目：只绑 kb 工具。代码审计平台不出网，不打开 web search / shell。
	if err := s.m.pg.AddAgentToToolBinding(kbCuratorAgentKey, []string{"kb_search", "kb_get", "kb_add"}); err != nil {
		log.Printf("[kb_curator] 绑定工具失败: %v", err)
	}
	log.Printf("[kb_curator] 已预置「入库员」agent（工具 kb_search / kb_get / kb_add）")
}

// afterFindingRetestFinished 是复核结束后的知识库接线：只有本轮确实把漏洞
// 置为「已确认」时才回填武器库，并派入库员做二次沉淀。
//
// 必须等 FinishFindingRetest 成功之后调用：结论写入与状态更新在同一事务，
// 提前回填可能读到还没被确认的漏洞，甚至把未更新状态（自动复核期间证据已变）
// 的结论当成 verified。
func (s *Server) afterFindingRetestFinished(retestID int64) {
	if retestID <= 0 || s == nil || s.m == nil || s.m.pg == nil || s.kb == nil {
		return
	}
	var (
		findingID int64
		verdict   string
		errText   string
	)
	err := s.m.pg.QueryRow(`SELECT finding_id, COALESCE(verdict,''), COALESCE(error,'')
		FROM finding_retests WHERE id=$1`, retestID).Scan(&findingID, &verdict, &errText)
	if err != nil || findingID <= 0 || verdict != db.VerdictConfirmed || strings.TrimSpace(errText) != "" {
		return
	}
	s.scheduleKBBackfill(findingID)
	s.maybeDispatchKBCurator(findingID)
}
