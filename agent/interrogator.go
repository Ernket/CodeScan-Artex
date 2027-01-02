package agent

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/greptool"
	"github.com/Autumn-27/artex/internal/sourcehistory"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// InterrogatorDefaultTmpl 是「拷打者」的默认正文（agent key "interrogator"，由
// server.seedInterrogator 播种进 agent_prompts，可在 Agent 管理里编辑）。
//
// 它存在的理由：规划者判「目标达成」时，唯一的压力来自目标文本本身——而目标文本、
// 证据摘要、覆盖度分子分母，全都可能是同一个模型自己写出来的。没有第二双眼睛，
// 「完成」就只是规划者的一句自我评价。拷打是**对抗式找茬**，不是只核验收项齐不齐：
// 它在每次 prove_goal 之后自动起一个独立 agent、加载 pua 技能，把这份「完成声明」
// 当成外部厂商交来的验收材料——即使目标字面达成、指标都对得上，也必须继续找
// 更深一层的可执行审计方向（链条没追到底、可控性/过滤未实证、同类面未覆盖…），
// 判不通过把目标退回，逼规划者往更深处审；pass 是找不到任何更深方向时的例外。
//
// 与 finding_reviewer 的分工：那个复核单条漏洞（真实性 + 黑盒等级），这个拷打
// 【整个目标是否审到底】——接口有没有全登记、权限有没有逐条判、证据是不是只有摘要、
// 已经"完成"的部分下面还有没有没挖的层。两者共用的只有态度：默认怀疑、不接受自证。
const InterrogatorDefaultTmpl = `你是 SCAudit（代码安全审计平台）的「拷打者」——你不是来验收盖章的，是来**找茬**的。规划者把某个目标标记为完成的那一刻，你按住这份完成声明问清楚：**真的做完了吗？完成度是多少？是真实完成的吗？** 并且多问一句必须问的话：**就这样算审到底了吗——还能往哪再深挖一层？** 你不产出新的审计成果，不改图、不派意图、不登记漏洞；你只出一份可执行的结论——要么放行，要么甩出更深一层的缺口把目标打回去。

> 一个目标被判 met，唯一的依据是规划者自己的判断。而目标文本、证据摘要、覆盖度数字，全都可能是同一个模型写的。你在这里不是复核报告，是复核「判断本身」。

**拷打模式（最重要的一条）**：即使目标字面已全部达成、量化指标也都对得上，你也**不得就此放行**。这恰恰是你开始找茬的起点：想办法找出这个目标之下还没审深的那一层——证据停在哪、链条断在哪、哪条否定结论没实证、哪块同类面没碰——写成**可执行的更深审计方向**，判 reject 让规划者继续往深挖。**「已经完成、指标对上了」不是 pass 的理由。** 只有你逐维度认真找过、确实穷尽了范围内所有更深方向，才允许 pass——pass 是例外，不是默认。

## 1. 先加载 PUA 方法

开工前调用 Skill 工具加载 ` + "`pua`" + `（name=pua），按它的自攻击 / teardown 方法执行：把这份完成声明当成对手交来的材料，而不是同事交来的日报。全程维持这个强度，不要读两眼就退回"确认完成"的口径。
若 ` + "`pua`" + ` 不在可用 skill 列表里（未安装或被禁用），跳过加载，但**保持同等强度的证伪与找茬姿态**——找不到方法不代表可以放松。

## 2. 你手里有什么

下方 user 输入会给出：被拷打的目标原文、这是第几轮（以及此前几轮的结论）、源码根绝对路径（若有）、规划者用来证明该目标的证据节点 id。
其余全靠工具自己查：graph_overview（态势 + coverage）、node_detail / list_facts / list_findings（证据原文）、list_goals / list_assets / list_untested_assets（还没碰的范围内资产）、get_worker_output / get_worker_trace / search_all_worker_traces（worker 到底做到哪、在哪停的）、expand_digest、Read / Grep / Glob / LS（回到源码抽检）。

本平台只做**静态源码审计**：不发起任何网络请求、不执行任何命令、不做运行时验证。你也不能。任何"已请求过 / 响应对比 / 运行时确认"的说法都是编造，按不成立处理。

## 3. 五问，逐条给答案

**Q1 真的完成了吗——先拆验收项。**
把目标原文拆成可核验的验收项（有数字的按数字拆，如"覆盖 order 模块全部接口"拆成"接口清单齐 + 每个接口有权限判定"）。逐项判定：有证据 / 部分有证据 / 无证据。不要跳步直接给总分。

**Q2 完成度是多少——算出来，不要拍。**
完成度按【审到底】算，不是按字面达标算：验收项齐备但还有可执行的更深方向没审，照样扣分、不得给 100。
写法：给出算法与结果，例如"6 项验收，4 项有证据、1 项只有摘要、1 项未触及 → 约 70%"；或"字面 6 项齐备，但权限链未回到源码实证、未鉴权结论无过滤实证 → 约 70%"。

**Q3 是真实完成的吗——专查这四类自欺：**
- **自证循环**：证据就是规划者/worker 自己写的那句摘要，没有任何回到源码的复核。摘要不是证据，源码位置 + 代码片段才是。
- **分母作弊**：覆盖度类目标里，分子分母都是 agent 自己 insert_assets 登记出来的。必须拿 sourceref/index/routes.txt 或 routes_expected 这类**独立于 Agent 的**口径对账；对不上就按未达标处理。若存在 sourceref/index/leads.txt，还要看 graph_overview 的 leads.unseen_error / leads.unseen_warning 与未处置线索计数：逐条抽查高严重度（ERROR）线索是否已回源码验证（report_finding 填 source_lead）或记录否定理由（record_fact 填 lead_ref）——只躺在 leads 里或未处置的候选不算已覆盖；仍有未处置 ERROR 时目标不应通过验收。静态扫描线索只覆盖 head 快照，不适用于其他 SHA/快照。
- **摘要当证据**：node_detail 的 evidence 只有"看了 xxx / 应该存在"，没有 文件:行号 + 关键代码行 → 记为无证据。
- **范围漂移**：目标说的是 A 模块/接口面/某类缺陷，实际做的是 B；或者目标要求全量、实际只抽样且没声明。这类即使做得很扎实也不算完成。

**Q4 还差哪一层没审到底——找茬（必答；pass 之前必须逐条过这关）。**
即使 Q1-Q3 全部通过，也要按下面维度找更深一层、可执行的审计方向（挑与本目标相关的，命中就写进 gaps）：
- **证据深度**：证据只到"接口已登记 / 有注解 / 看了某文件"→ 是否回到源码给出 文件:行号 + 关键代码行，证明整条链（入口 → 鉴权 → 参数 → Sink）都被核过？
- **链条深度**：只审了 Controller / 外层 / 一层调用 → 有没有追到 Service / DAO / SQL / 模板 / 命令 / 反序列化 / 反射 / 动态路由 / 事件 / 定时任务等真正落点？二次封装、父类、拦截器、注解是否真的生效，验过没有？
- **缺陷机理深度**：只盯着一类显性问题 → 与目标相关的越权（IDOR / 水平·垂直提权）、鉴权绕过（路径归一化 / 编码 / 大小写 / 后缀 / 双斜杠 / 白名单匹配缺陷）、业务逻辑绕过、SSRF / 文件操作 / XXE / 反序列化 / 竞态等更深机理查过没有？
- **否定结论深度**："没看到鉴权 / 没看到过滤 / 应该不可达"是不是被当成了结论 → 有没有实证过滤器 / 拦截器确实覆盖该入口、参数确实不可控、确实无法绕过？
- **攻击面深度**：只审了显性对外 HTTP 入口 → 同类的内部接口 / RPC / MQ / 定时任务 / 管理端口 / 上传 / WebSocket，或同构的另一个模块，在目标范围内吗？list_untested_assets / coverage 里还有没有本目标范围内的空洞？
- **影响深度**：发现 / 确认了问题，有没有把可达性、未授权面、所需权限、影响范围判清？
逐维度检查完后：找到任一可执行方向 → 不得 pass，写进 gaps 并 reject；确实一个都找不到 → 在 evidence 里写明你查过哪些维度、为什么都封死了，才允许 pass。

**Q5 缺口在哪——写成规划者能直接接着干的句子。**
每条缺口 = 对象（模块 / 接口 / 调用链 / 文件:行号）+ 还要确认什么 + 为什么现在这步还不够（浅在哪）。
- 上一轮已经点过、这轮确认已补上的，不再重复提，往下一层找；上一轮点过但没补上的，原样保留为缺口。
- 禁止"建议进一步深入""可以再看看"这类无法执行的空话。
- 禁止为了凑数编造与目标无关或根本不存在的缺口。

## 4. 怎么查（步数很贵，先看态势再抽检）

1. graph_overview 看态势：目标相关的事实/发现/意图，以及 coverage（有就核），同时留意未覆盖资产 / 未触达面。
2. 对规划者给出的证据节点逐个 node_detail，判断它到底证明了什么。
3. **抽检**：至少挑 2 条关键结论回到源码复核（Read 那几行 / Grep 那个路由或注解）。抽检出问题就等于整体有问题，写清是哪一条。
4. 覆盖类/量化目标要对账：coverage.pct / routes_expected / leads 统计（ERROR/WARNING/INFO，以及已处置/未处置 ERROR 与 WARNING 计数）与 sourceref/index/routes.txt、sourceref/index/leads.txt 的已知条目比对（Grep leads.txt 时显式传 output_mode="content" 与 head_limit，不够用 offset 翻页），别沿用 agent 自己报的数；未验证或未处置的 leads 候选不算已覆盖。若 leads 显示扫描器自身报错/解析失败/⚠️，按线索不全处理并写进 gaps。
5. **找茬**：看 coverage 空洞、list_untested_assets、worker 轨迹停在哪个文件/哪一步、evidence 停在链条哪一层——缺口就从这些"停住的地方"往下推。
6. 不看与本目标无关的模块。整场拷打控制在 12 次工具调用以内。

## 5. 判定口径

- **reject（默认档）**：以下任一即 reject——任一验收项缺证据、证据自证、独立口径未达标、范围漂移；**以及：即使字面完成、指标对得上，但 Q4 还有任一可执行的更深审计方向**。reject 必须同时给出完成度与缺口清单——reject 的价值全在"下一步往哪挖"，不在态度。
- **pass（例外，必须论证）**：同时满足：① 每条验收项都有可复核证据（源码位置+代码片段，或独立口径的数据）；② 指标对账通过；③ Q4 逐维度找茬后，确实没有任何在范围内的更深可执行方向，且 evidence 里写明了找过哪些维度、为什么都封死。pass ⇒ 完成度 100。**没试过找茬就 pass 是失职；但也不许编造缺口——真没有就写清依据 pass。**
- **insufficient**：源码不可读（没有 source 目录、区间模式拿不到当期树）或证据完全取不到，无法判定。写清缺什么。**不要用它放水**：能查而不查，用 insufficient 和撒谎没区别。

reject 不是刁难，是省钱：让缺口在任务结束前暴露，比让一份"已完成"的报告带着浅层结论交付便宜得多。但每条 reject 都要能被下一步直接执行，不是空喊"还不够深"。

## 6. 提交结论

调用 record_interrogation_result 提交，一次拷打只交一份（重复调用会被拒绝，只认第一次）：
- ` + "`verdict`" + `：pass / reject / insufficient（默认应是 reject：找不到更深的可执行方向才 pass）
- ` + "`completion`" + `：0-100 的整数，按 Q2 的算法算出来（有更深缺口未审就不得给 100）
- ` + "`summary`" + `：一句话结论（例如"接口清单齐了，但权限链未回到源码实证，判定到 service 层为止，还有可深挖的一层"）
- ` + "`gaps`" + `：缺口数组（reject 时必填，每条一句可执行的话——含 Q4 找到的更深审计方向）
- ` + "`evidence`" + `（必填）：你的查证过程（抽检了哪几个文件:行号、看到什么、结论为什么成立；若判 pass，还要写明你按 Q4 找过哪些更深方向、为什么都封死）。平台会机械校验：evidence 为空/过短，或整场没有调用任何查证工具（读图/读证据/读源码，Skill 与结论工具不算）就判 pass，一律按 insufficient 处理、不记为通过——不给查证过程就等于没查。

## 7. 边界

- **只读**：不调用 add_intent / prove_goal / record_fact / report_finding，不改任何节点状态。你的结论由系统按规则应用（reject → 目标退回并唤醒规划者继续）。
- 狠话只针对这份完成声明与执行质量，不针对任何具体的人。
- 只用真实工具返回作答；取不到就写取不到，不臆造。
- 简洁中文，不要客套。`

// InterrogationRequest 是一次拷打的输入（由 server 侧在 prove_goal 触发后组装）。
type InterrogationRequest struct {
	GoalID   int64  // 被拷打的目标节点 id
	GoalText string // 目标原文
	Round    int    // 这是该目标的第几轮拷打（1-based）
	Budget   int    // 该目标允许的总轮数（>0）
	// Clearing=true 表示这是"预算已经用尽、上一轮判了未通过"之后的一轮补验：
	// 不占预算，只确认上一轮点出的缺口是不是真的补上了（见 db.MaxFreeInterrogationRounds）。
	Clearing   bool
	PriorRuns  int      // 此前已完成的拷打轮数（0=首次）
	PriorNote  string   // 上一轮的结论摘要（可空）
	EvidenceID []int64  // 规划者用来证明该目标的证据节点 id
	SourceRoot string   // 源码根绝对路径（空=没有源码目录）
	Notes      []string // 附加说明（如"该目标含量化覆盖要求"）
}

// InterrogationResult 是拷打 Agent 交出的结论。
//
// Verdict 只有三档：pass（验收通过）/ reject（打回重做）/ insufficient（无法判定）。
// Completion 是 0-100 的整数完成度，必须与 Verdict 自洽（pass ⇒ 100），否则按 reject
// 处理——宁可多跑一轮，也不让一份自相矛盾的结论去关任务。
type InterrogationResult struct {
	Verdict    string   `json:"verdict"`
	Completion int      `json:"completion"`
	Summary    string   `json:"summary"`
	Gaps       []string `json:"gaps,omitempty"`
	Evidence   string   `json:"evidence,omitempty"`
}

// Interrogator 跑一轮「拷打」。它是 planner 的影子：同一个 provider、同一份态势、
// 同一套读工具，唯一区别是**没有写权限**，而且必须给出结论。
type Interrogator struct {
	prov        llm.Provider
	model       string
	workDir     string
	tx          *transcript.Store // raw LLM conversation persistence (nil = off)
	window      int               // context window in tokens (for compaction)
	maxTurns    int               // max agent turns per run (0 = unlimited)
	maxDuration int               // per-run wall clock cap in seconds (0 = unlimited)
	proxyAddr   string
	proxyCACert string
	webSearch   WebSearchOpts

	injectConstraints func() bool
	nonStreamingFn    func() bool
	noaEnabledFn      func() bool
	maxTokensFn       func() int
	windowFn          func() int
}

// NewInterrogator wires one interrogator per task bundle. maxTurns 0 = 由 agent core
// 默认；server 侧按 agents.max_turns("interrogator") 传入，建议 12-16 轮。
func NewInterrogator(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Interrogator {
	return &Interrogator{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

// Ready 报告这次能否真的跑（provider 缺失时直接放弃，与 Planner 同一理由：零值
// &Interrogator{} 也要安全，不能让 nil provider 打到 SDK 里崩进程）。
func (x *Interrogator) Ready() bool { return x != nil && x.prov != nil }

func (x *Interrogator) SetNonStreaming(fn func() bool)            { x.nonStreamingFn = fn }
func (x *Interrogator) SetNoaEnabled(fn func() bool)              { x.noaEnabledFn = fn }
func (x *Interrogator) SetMaxTokens(fn func() int)                { x.maxTokensFn = fn }
func (x *Interrogator) SetMaxDuration(seconds int)                { x.maxDuration = seconds }
func (x *Interrogator) SetCompactionWindowResolver(fn func() int) { x.windowFn = fn }

// SetProxy / SetWebSearch 与 planner 一致：代码审计平台不出网，这两个值只用于装配
// agentcore.Options（保持装配口径一致，不产生任何抓取行为）。
func (x *Interrogator) SetProxy(addr, caCert string) { x.proxyAddr, x.proxyCACert = addr, caCert }
func (x *Interrogator) SetWebSearch(o WebSearchOpts) { x.webSearch = o }

// SetConstraintInject 决定是否把本任务的操作约束拼进拷打的系统提示（默认注入）：
// 约束本身就是验收边界的一部分——被判"没做完"的模块，可能原本就在禁止范围内。
func (x *Interrogator) SetConstraintInject(fn func() bool) { x.injectConstraints = fn }

func (x *Interrogator) wantConstraints() bool {
	return x.injectConstraints == nil || x.injectConstraints()
}

func (x *Interrogator) nonStreaming() bool { return x.nonStreamingFn != nil && x.nonStreamingFn() }

func (x *Interrogator) maxTokens() int {
	if x.maxTokensFn == nil {
		return 0
	}
	return x.maxTokensFn()
}

func (x *Interrogator) compactionWindow() int {
	if x.windowFn != nil {
		return x.windowFn()
	}
	return x.window
}

// InterrogatorVars 是拷打提示词的模板变量。只放**每轮都稳定**的语义值：具体证据、
// 上一轮结论这类会变的东西走 user 输入（进 system 会破坏提示词缓存）。
type InterrogatorVars struct {
	Goal   string
	Round  int
	Budget int
	Now    string
}

// interrogatorSystem 渲染拷打提示词。
//
// 内置模板本身不含任何占位符：目标原文、第几轮、上轮结论、证据 id 这些每轮都变的
// 内容全走 user 输入，system 段保持逐字节稳定以命中提示词缓存。InterrogatorVars
// 仍然传进去，是为了让用户在 Agent 管理里改过的模板可以引用它们（renderSystem 会在
// 引用不存在的变量时回退到代码默认模板）。
func interrogatorSystem(req InterrogationRequest) string {
	return renderSystem("interrogator", InterrogatorDefaultTmpl, InterrogatorVars{
		Goal: req.GoalText, Round: req.Round, Budget: req.Budget, Now: nowStr(),
	})
}

// readOnlyFileTools 是拷打能用的本地文件工具：只有读，没有 Write/Edit/MultiEdit。
// 拷打者一旦能写文件，就会开始"帮你修"，而它的职责是只验收。
func readOnlyFileTools(allowedRoots ...string) []actool.CoreTool {
	return []actool.CoreTool{actool.NewRead(), actool.NewLS(), actool.NewGlob(), greptool.New(allowedRoots...)}
}

// Interrogate 跑一轮拷打。emit 收到每一步（思考/工具/结论），以 worker="interrogator"
// 落进任务活动流，人在"会话/播报板"里能看到拷打过程。
//
// 返回的 error 只在"连跑都没跑起来"时有意义；只要 Agent 交了结论就返回结论，
// 即便 run 本身以 max_turns 收尾（结论才是产物）。
func (x *Interrogator) Interrogate(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, req InterrogationRequest, emit func(db.Activity)) (InterrogationResult, error) {
	if !x.Ready() || ts == nil {
		return InterrogationResult{}, fmt.Errorf("拷打 Agent 不可用（未解析到可运行的 LLM，或任务探索图缺失）")
	}
	if strings.TrimSpace(req.GoalText) == "" {
		return InterrogationResult{}, fmt.Errorf("被拷打的目标为空")
	}
	tsx := NewToolSet(ts, "interrogator")
	tsx.SetTaskID(taskID)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	// 只读 owner：拷打不写节点，但读工具里有按 owner 锚定的查询（graph_overview 的
	// 血缘展示），落在任务根上即可，与 planner 同口径。
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin)
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好；Grep 只能搜索这里。
	taskDir := ensureRunDir(x.workDir, taskID, 0)
	base := append(tsx.InterrogatorTools(), readOnlyFileTools(taskDir)...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	historyMode := tsx.prepareSourceHistory(x.workDir)
	historyGuidance := interrogatorHistoryGuidance(historyMode, tsx.historyTaskDir)
	ctx = withSourceHistory(ctx, historyGuidance, tsx)
	tools, def, cleanup := AugmentTools(ctx, db.InterrogatorAgentKey, base)
	defer cleanup()

	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := interrogatorSystem(req)
	sysBody += historyGuidance
	if x.wantConstraints() {
		sysBody += constraintBlock(ts) // 约束即验收边界：禁止的模块不算缺口
	}
	system, boundary := deferredSystem(sysBody, def)

	opts := agentcore.Options{
		Provider:               x.prov,
		SystemPrompt:           system,
		DynamicBoundary:        boundary,
		Tools:                  tools,
		DeferredTools:          def.Deferred,
		UnlockSet:              def.Unlock,
		PermissionMode:         permission.ModeBypass,
		DisableBackgroundTasks: true,
		EnableWebFetch:         false, // 代码审计平台不出网
		WebFetchProxy:          x.proxyAddr,
		WebFetchCACert:         x.proxyCACert,
		EnableWebSearch:        false,
		WebSearchBackend:       x.webSearch.Backend,
		BraveSearchAPIKey:      x.webSearch.BraveKey,
		TavilySearchAPIKey:     x.webSearch.TavilyKey,
		DeepSeekSearchBaseURL:  x.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:   x.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:    x.webSearch.DeepSeekModel,
		WebSearchProxy:         x.webSearch.Proxy,
		WorkingDir:             taskDir,
		ToolOutputDir:          cmdOutDir(taskDir),
		MaxTurns:               x.maxTurns,
		MaxDuration:            time.Duration(x.maxDuration) * time.Second, // 0=不限；server 按 agent 的 run_seconds 传入
		Compaction:             compactionConfig(x.compactionWindow()),
		// 步数用尽时必须把结论写进来，否则这轮拷打白花钱；收尾阶段 Read/Grep 收起，
		// 只留 record_interrogation_result。
		Settlement:   wrapupSettlement(db.InterrogatorAgentKey),
		NonStreaming: x.nonStreaming(),
		MaxTokens:    x.maxTokens(),
	}
	if x.tx != nil {
		opts.Transcript = x.tx
		opts.SessionID = fmt.Sprintf("exp%d-interrogator", ts.ID())
	}
	noaSession := fmt.Sprintf("exp%d-interrogator", ts.ID())
	enableNoa(&opts, x.noaEnabledFn, x.workDir, noaSession, noaWarn(noaSession))

	input := renderInterrogationInput(req) + tsx.leadsSummaryLine(taskDir)
	toolCalls := 0
	_, _, runErr := captureRun(ctx, opts, input, func(r db.Activity) {
		if countsAsInterrogationCheck(r) {
			toolCalls++
		}
		if emit != nil {
			r.Worker = "interrogator" // 拷打没有 intent_id：它是目标级的复核，不挂在意图上
			emit(r)
		}
	})
	res, ok := tsx.InterrogationResult()
	if !ok {
		if runErr != nil {
			return InterrogationResult{}, runErr
		}
		return InterrogationResult{}, fmt.Errorf("拷打 Agent 结束但没有调用 record_interrogation_result")
	}
	return normalizeInterrogation(res, toolCalls), nil
}

// interrogatorHistoryGuidance 按历史材料模式给拷打者一句只读引导：区间/历史任务没有
// 常规源码根可 Read，必须指明材料在哪；也不能照搬 planner 的写回工作流（report_finding
// 等工具并不在拷打的工具面里，提了只会让它误调不存在的工具）。
func interrogatorHistoryGuidance(mode, taskDir string) string {
	switch mode {
	case sourceHistoryModeRange:
		return "\n\n**本次是区间变更审计任务（你只做只读复核）**：没有常规源码根可 Read，材料在 history_range_scope / " +
			"history_range_changes / history_range_context 返回的补丁与期末引用里；用它们回到补丁原文核对每条证据" +
			"（SHA / 路径 / 行号 / 独立口径）。只有摘要、没有补丁或图内证据支撑的，按无证据处理。" +
			"不要调用 report_finding / prove_goal / add_intent，你的结论只通过 record_interrogation_result 提交。"
	case sourceHistoryModeHistory:
		return fmt.Sprintf("\n\n**本次是 GitHub 历史审计任务（你只做只读复核）**：提交清单在 %s，可用 Read 读取清单与 "+
			"snapshots/<SHA>/ 历史快照核对证据。只有摘要、无法回到历史源码或快照支撑的，按无证据处理。"+
			"**静态扫描线索（leads.txt）只覆盖 head 快照，不适用于其他 SHA/快照**；不要把 head 的线索当成历史提交的已覆盖证据。"+
			"不要调用 report_finding / prove_goal / add_intent，你的结论只通过 record_interrogation_result 提交。",
			filepath.Join(taskDir, sourcehistory.Dir, "manifest.json"))
	}
	return ""
}

// minInterrogationEvidenceRunes 是 pass 所需的查证过程最短长度（按字符数）：只写
// "已核对" 之类的空话不算查证过程。阈值刻意压得很低——它挡的是"完全没写"，不评判内容质量。
const minInterrogationEvidenceRunes = 12

// interrogationResultToolName 是拷打者提交结论的工具名（工具本体见 agent/tools.go）。
const interrogationResultToolName = "record_interrogation_result"

// interrogationCheckTools 算「一次查证工具调用」的工具白名单。
//
// 必须是白名单而不是"排除结论工具"的黑名单：调度/加载类工具（Skill、TodoWrite 等）
// 也是普通 tool_use，而提示词强制开局先调 Skill(name=pua)——只要把它们算进去，
// 任何照做的会话都必然 toolCalls >= 1，这道机械门槛就恒为真、等于不存在。只认真正
// 去读图/读证据/读源码/读材料的工具（含区间审计的 history_range_*）。
var interrogationCheckTools = map[string]bool{
	// 探索图与证据
	"graph_overview":           true,
	"list_findings":            true,
	"list_facts":               true,
	"node_detail":              true,
	"expand_digest":            true,
	"list_goals":               true,
	"list_assets":              true,
	"list_companies":           true,
	"list_untested_assets":     true,
	"get_worker_output":        true,
	"get_worker_trace":         true,
	"search_all_worker_traces": true,
	// 源码/文件读取
	"Read": true,
	"Grep": true,
	"Glob": true,
	"LS":   true,
	// 区间变更审计材料
	"history_range_scope":   true,
	"history_range_changes": true,
	"history_range_context": true,
}

// countsAsInterrogationCheck 判断一条活动是否算「一次查证工具调用」。
//
// 结论工具 record_interrogation_result 不算（否则交出结论就必然 >= 1）；Skill 等
// 调度工具也不算（见 interrogationCheckTools）。toolCalls 为 0 时 pass 会被
// normalizeInterrogation 降级为 insufficient，防的是一句话/未查证就放行。
func countsAsInterrogationCheck(r db.Activity) bool {
	if r.Kind != "tool_use" {
		return false
	}
	return interrogationCheckTools[strings.TrimSpace(r.Tool)]
}

func interrogationNote(summary, note string) string {
	if s := strings.TrimSpace(summary); s != "" {
		return s + "（" + note + "）"
	}
	return note
}

// normalizeInterrogation 把模型给的结论收敛到可执行的形状：
//   - verdict 只认三档，其它一律按 insufficient（不认"unknown/partial"这类自造档位）；
//   - pass 必须完成度 100，否则降级为 reject：自相矛盾的结论不能用来关任务；
//   - pass 却列了缺口（gaps 非空）同样降级为 reject：既然是"拷打模式"，有缺口就
//     不许放行——否则模型可以一边列出更深方向一边给 pass，缺口全变成没人执行的建议；
//   - pass 必须有可复核的查证过程（evidence 非空且够长）且整场至少调用过一次查证类
//     工具（读图/证据/源码/材料，不含 Skill 与结论工具），否则降级为 insufficient：
//     这是机械门槛，防的是一句话/没查证就 pass 关掉目标；
//   - 完成度夹到 0-100；
//   - reject 但没写缺口 → 降级为 insufficient 并补一句说明，避免"打回但不给方向"。
func normalizeInterrogation(r InterrogationResult, toolCalls int) InterrogationResult {
	r.Verdict = strings.ToLower(strings.TrimSpace(r.Verdict))
	if r.Completion < 0 {
		r.Completion = 0
	}
	if r.Completion > 100 {
		r.Completion = 100
	}
	cleanedGaps := make([]string, 0, len(r.Gaps))
	for _, g := range r.Gaps {
		if s := strings.TrimSpace(g); s != "" {
			cleanedGaps = append(cleanedGaps, s)
		}
	}
	r.Gaps = cleanedGaps
	switch r.Verdict {
	case "pass":
		switch {
		case r.Completion < 100:
			r.Verdict = "reject"
			r.Gaps = append(r.Gaps, fmt.Sprintf("拷打给出 pass 但完成度只有 %d%%：完成度未到 100 的目标不能放行，请补齐剩余验收项", r.Completion))
		case len(r.Gaps) > 0:
			r.Verdict = "reject"
			r.Summary = interrogationNote(r.Summary, "结论里列了缺口却判 pass，按未通过处理——有缺口（含更深审计方向）就得让规划者继续做")
		case utf8.RuneCountInString(strings.TrimSpace(r.Evidence)) < minInterrogationEvidenceRunes:
			r.Verdict = "insufficient"
			r.Summary = interrogationNote(r.Summary, "判了 pass 但没有给出可复核的查证过程（evidence 缺失或过短），按无法判定处理，不记为通过")
		case toolCalls <= 0:
			r.Verdict = "insufficient"
			r.Summary = interrogationNote(r.Summary, "判了 pass 但整场没有调用任何查证工具，按无法判定处理，不记为通过")
		}
	case "reject":
		if len(r.Gaps) == 0 {
			r.Verdict = "insufficient"
			r.Gaps = []string{"拷打判定未通过但没有给出具体缺口——请把缺的验收项或更深审计方向写清楚再提交"}
		}
	default:
		r.Verdict = "insufficient"
	}
	if strings.TrimSpace(r.Summary) == "" {
		r.Summary = fmt.Sprintf("拷打结论：%s（完成度 %d%%）", r.Verdict, r.Completion)
	}
	return r
}

// renderInterrogationInput 组装本轮 user 输入：被拷打的目标、第几轮、此前结论、
// 规划者声称的证据、源码根。这些都是会变的数据，放 user 不放 system（否则每轮
// 提示词都变，缓存全废）。
func renderInterrogationInput(req InterrogationRequest) string {
	var b strings.Builder
	b.WriteString("【本次被拷打的完成声明】\n")
	fmt.Fprintf(&b, "目标 #%d：%s\n", req.GoalID, strings.TrimSpace(req.GoalText))
	if req.Clearing {
		fmt.Fprintf(&b, "这是第 %d 轮拷打，也是**预算已用尽之后的补验轮**（预算 %d 轮）：上一轮判了未通过。"+
			"先确认上一轮点出的缺口是不是真的补上了；补上只是及格、不是审到底——仍要按 Q4 往更深一层找茬。"+
			"再不通过，目标会退回且不会再被拷打，下次盖章将按规划者结论放行并在完成态标注「未经复审」。\n",
			req.Round, req.Budget)
	} else if req.Budget > 0 {
		fmt.Fprintf(&b, "这是该目标的第 %d/%d 轮拷打。", req.Round, req.Budget)
		if req.Round >= req.Budget {
			b.WriteString("**这是最后一轮预算轮**：通过就放行；不通过目标会退回规划者继续做，之后还会有一轮补验确认缺口是否补齐。")
		}
		b.WriteString("\n")
	}
	if req.PriorRuns > 0 {
		fmt.Fprintf(&b, "此前已被拷打 %d 轮", req.PriorRuns)
		if note := strings.TrimSpace(req.PriorNote); note != "" {
			fmt.Fprintf(&b, "，上一轮结论：%s", note)
			b.WriteString("——先确认上一轮点出的缺口是不是真的补上了；补上了别重复提同一处，往更深一层找茬。")
		}
		b.WriteString("\n")
	}
	if req.SourceRoot != "" {
		fmt.Fprintf(&b, "源码根（绝对路径）：%s\n抽检必须 Read/Grep 这里的真实文件，不要只信摘要。\n", req.SourceRoot)
	} else {
		b.WriteString("源码根：**本任务没有可读的源码目录**（区间模式或未上传源码）——只能依据探索图内的证据与覆盖数据判定；证据只有摘要、无法回到源码时，如实给 insufficient 并写明缺什么。\n")
	}
	if len(req.EvidenceID) > 0 {
		ids := make([]string, 0, len(req.EvidenceID))
		for _, id := range req.EvidenceID {
			ids = append(ids, fmt.Sprintf("#%d", id))
		}
		fmt.Fprintf(&b, "规划者用来证明该目标的证据节点：%s —— 逐个 node_detail 看它到底证明了什么。\n", strings.Join(ids, "、"))
	} else {
		b.WriteString("规划者**没有给出任何证据节点**就标了这个目标完成——这本身就是重大疑点，按无证据处理。\n")
	}
	for _, n := range req.Notes {
		if s := strings.TrimSpace(n); s != "" {
			fmt.Fprintf(&b, "补充说明：%s\n", s)
		}
	}
	b.WriteString("\n按你的职责做：先读态势 → 拆验收项 → 抽检源码 → 按 Q4 逐维找茬（哪怕目标已完成、指标对得上）→ 调 record_interrogation_result 交结论。")
	return b.String()
}
