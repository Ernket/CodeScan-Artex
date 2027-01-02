// CodeScan Artex domain model — types used across the UI.
// Derived from the functional spec (section 7: 关键数据形状).

export type TaskStatus = "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout";
export type EngineMode = "exploring" | "paused" | "stalled" | "idle";

// ---- 对外只读 MCP 接入（个人访问令牌，不是审计 Agent 的入站 MCP 配置）----
export interface MCPAccessCatalogItem {
  code: string;
  label: string;
  group?: string;
}

export interface MCPAccessProject {
  id: number;
  display_name: string;
  status: string;
  archived: boolean;
}

export type MCPAccessTokenStatus = "active" | "expired" | "revoked";

export interface MCPAccessToken {
  id: number;
  name: string;
  prefix: string;
  project_ids: number[];
  status: MCPAccessTokenStatus;
  expires_at: string;
  created_at: string;
  last_used_at?: string;
  revoked_at?: string;
  owner?: string;
  owner_name?: string;
}

export interface MCPAccessAudit {
  id: number;
  tool: string;
  success: boolean;
  duration_ms: number;
  result_count: number;
  created_at: string;
  project_id?: number;
  error_code?: string;
  username?: string;
}

export interface MCPAccessTool {
  name: string;
  title: string;
}

export interface MCPAccessOverview {
  enabled: boolean;
  endpoint_path: string;
  transport: string;
  token_limit: number;
  default_expiry_days: number;
  max_expiry_days: number;
  tokens: MCPAccessToken[];
  audit: MCPAccessAudit[];
  projects: MCPAccessProject[];
  projects_truncated: boolean;
  issue_type_catalog: MCPAccessCatalogItem[];
  access_value_catalog: MCPAccessCatalogItem[];
  tools: MCPAccessTool[];
  is_admin: boolean;
  view_all: boolean;
}

export interface MCPIssuedToken {
  token: string;
  item: MCPAccessToken;
  notice: string;
}

export interface Task {
  id: string;
  name?: string; // 可选任务名称;空/缺省=未命名,展示时回退到描述
  category_id?: number;
  category_name?: string;
  pinned?: boolean;
  pinned_at?: string | null;
  description: string;
  goal: string;
  status: TaskStatus;
  created_at: string;
  created_unix?: number; // created_at as unix seconds (run-duration calc)
  completed_at?: string; // RFC3339 finish time (done/failed); "" if unfinished
  completed_unix?: number; // completed_at as unix seconds (0/undef if unfinished)
  last_activity_unix?: number; // unix seconds of the last activity (0/undef if none)
  paused?: boolean;
  queued?: boolean;
  active?: boolean;
  in_flight?: number;
  findings?: { critical: number; high: number; medium: number; low: number }; // 已登记漏洞数(按严重度分档)
  last_activity?: string;
  stalled?: boolean;
  goals_total?: number;
  goals_met?: number;
  engine_mode?: EngineMode;
  tokens?: TokenTotal; // whole-task token consumption
  llm_profile_id?: number; // LLM profile used; absent = default profile
  llm_profile_ids?: number[]; // ordered task-level failover chain
  active_llm_profile_id?: number; // profile used by the next LLM call
  llm_failover_state?: "default" | "ready" | "chain_exhausted" | string;
  llm_failover_reason?: string;
  source_task_ids?: string[]; // directly related tasks inherited as read-only context
  archive_blocked_by_task_id?: string; // live direct dependent that must be archived first
  company_ids?: number[]; // associated company scopes; current company assets join the task at creation
  coverage_enabled?: boolean; // 资产覆盖度功能开关(创建时定,默认开)；false=不计算/不展示覆盖度
  department_id?: number | null; // 任务归属部门（普通用户只看得见自己部门的任务）
  department_name?: string;
  created_by?: number | null; // 创建者账号 id
  source_path?: string; // 上传源码包解压后的目录（相对数据根），如 tasks/12/source
  // 源码来源（仅 GitHub 导入时返回）：审计结论要能回溯到具体提交。
  source_origin?: string;
  source_url?: string;
  source_ref?: string;
  source_commit?: string;
  source_history?: SourceHistory;
  can_write?: boolean; // 当前账号对该任务是否有写权限（部门访客=false，前端据此只读）
  // 本任务「拷打次数」覆盖值：null/缺省=跟随系统配置(settings.interrogation_rounds)，
  // 0=本任务关闭「目标盖章后自动拷打」，1..5=每个目标最多被拷打几轮。
  interrogation_rounds?: number | null;
}

export interface TaskCategory {
  id: number;
  name: string;
  task_count: number;
  created_at: string;
  updated_at: string;
}

// TaskVersion 是任务下用户上传的候选源码版本；baseline=true 表示受保护的原始版本。
export interface TaskVersion {
  id: string;
  label: string;
  digest: string;
  uploaded_filename: string;
  file_count: number;
  size_bytes: number;
  uploaded_by?: number;
  uploaded_by_name: string;
  created_at: string;
  source_purged: boolean;
  in_use: boolean;
  source_available: boolean;
  is_baseline?: boolean;
}

export interface TaskVersionList {
  baseline: TaskVersion;
  versions: TaskVersion[];
}

export interface TaskTemplate {
  id: number;
  name: string;
  description: string;
  goal: string;
  category_id?: number | null; // 预设分类；null/缺省=无
  intercept_rules?: AssetInterceptRuleInput[]; // 预设的任务级拦截/允许规则
  created_at: string;
  updated_at: string;
}

export interface DeleteTaskOptions {
  delete_assets: boolean;
  delete_traffic: boolean;
  delete_files: boolean;
  delete_findings: boolean;
  delete_llm_records: boolean;
}

export interface DeleteTaskResult {
  deleted: string;
  assets_deleted: number;
  assets_detached: number;
  traffic_deleted: number;
  files_deleted: boolean;
  findings_deleted: number;
  llm_records_deleted: number;
  cleanup_warning?: string;
}

export type TaskArchiveState =
  | "archive_queued"
  | "archiving"
  | "archive_failed"
  | "ready"
  | "restore_queued"
  | "restoring"
  | "restore_failed"
  | "delete_queued"
  | "deleting"
  | "delete_failed";

export interface TaskArchiveTokenStats {
  calls?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export interface TaskArchive {
  id: number;
  task_id: number;
  state: TaskArchiveState;
  phase: string;
  progress: number;
  error?: string;
  warnings?: string[];
  format_version: number;
  sha256?: string;
  original_size: number;
  compressed_size: number;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: TaskStatus;
  category_id?: number;
  category_name?: string;
  source_task_ids: number[];
  remaining_timeout_seconds: number;
  data_counts: Record<string, number>;
  aggregate_stats: {
    tokens?: TaskArchiveTokenStats;
    skills?: Record<string, number>;
    tools?: Record<string, number>;
    findings?: Record<string, number>;
  };
  archived_at?: string;
  requested_at: string;
  created_at: string;
  updated_at: string;
}

export interface TaskArchivePage {
  items: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export interface ArchiveBatchItem {
  id: string;
  archive_id?: number;
  ok: boolean;
  queued: boolean;
  error?: string;
}

// ---- Asset graph (global, shared across tasks) ----
export type AssetType =
  | "company"
  | "domain"
  | "ip"
  | "port"
  | "service"
  | "site"
  | "endpoint"
  | "parameter"
  | "tech"
  | "credential"
  | "data";

export type NodeState = "observed" | "confirmed" | "tombstoned";

export interface AssetNode {
  id: string;
  type: AssetType;
  name: string;
  key: string; // nkey
  value?: string;
  company_id?: string; // 归属公司资产 id；空=未归属
  state: NodeState;
  confidence: number; // 0..1
  attrs?: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export type AssetRel =
  | "owns"
  | "resolves"
  | "exposes"
  | "runs"
  | "serves"
  | "has_endpoint"
  | "has_param"
  | "fingerprinted"
  | "authenticates_as"
  | "reachable"
  | "has_subdomain";

export interface Edge {
  src: string;
  dst: string;
  rel: AssetRel | ExploreRel;
}

// Task asset view — server-side enriched, paginated.
export interface TaskAssetRef {
  id: string;
  name?: string;
  key: string;
  attrs?: Record<string, unknown>;
}

export interface TaskAssetItem extends AssetNode {
  techs?: TaskAssetRef[];
  auth?: TaskAssetRef[];
  params?: TaskAssetRef[];
}

export interface TaskAssetView {
  counts: Record<string, number>;
  total: number;
  items: TaskAssetItem[];
}

// ---- New unified asset model (new backend) ----
export type NewAssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: NewAssetType;
  company_id?: number;
  task_ids: number[];
  domain?: string;
  root_domain?: string;
  ip?: string;
  c_segment?: string;
  port?: number;
  icp?: string;
  bound_domains?: string[];
  open_ports?: { port: number; service?: string }[];
  record_type?: string;
  record_value?: string[] | string;
  bundle_id?: string;
  app_name?: string;
  category?: string;
  app_description?: string;
  app_icp?: string;
  url?: string;
  service_type?: string;
  service_name?: string;
  favicon_mmh3?: string;
  status_code?: number;
  content_length?: number;
  page_title?: string;
  technologies?: string[];
  auth?: Record<string, unknown>[];
  method?: string;
  params?: Record<string, unknown>[];
  /** 接口所需权限（代码审计核心产出）：公开/注册用户/登录用户/管理员权限/内部接口/其他。 */
  permission?: string;
  extra?: Record<string, unknown>;
  last_seen: string;
  task_source?: string;
  task_source_summary?: string;
  task_source_node_id?: number;
}

export interface IntentAsset {
  intent_id: number | string;
  asset_id: number;
  type: NewAssetType;
  label: string;
  source: string;
  source_summary: string;
  source_node_id?: number;
  source_task_id: number;
  inherited: boolean;
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

// ---- Asset coverage graph (per task) ----
// 力导向「资产覆盖图」的一个节点。key 唯一：资产="a:<id>"、公司="c:<id>"、
// 无资产行的根域名="r:<domain>"。in_scope=false 的是仅用于连线的灰色上下文节点。
export interface CoverageGraphNode {
  key: string;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint";
  label: string;
  tested: boolean;
  in_scope: boolean;
  asset_id?: number;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
  page_title?: string;
  status_code?: number;
}

export interface CoverageGraphEdge {
  src: string;
  dst: string;
}

export interface CoverageGraphData {
  nodes: CoverageGraphNode[];
  edges: CoverageGraphEdge[];
}

// 某资产在本任务探索图里关联到的意图/事实/发现（覆盖图节点抽屉用）。
export interface CoverageAssetRef {
  id: number;
  kind: string;
  state: string;
  summary: string;
  source_task_id?: string;
  inherited?: boolean;
}
export interface CoverageAssetRefs {
  intents: CoverageAssetRef[];
  facts: CoverageAssetRef[];
  findings: CoverageAssetRef[];
}

// ---- Workspace file manager (workDir) ----
export interface WorkspaceEntry {
  name: string;
  path: string; // workspace-relative, forward slashes
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}
export interface WorkspaceListing {
  path: string;
  entries: WorkspaceEntry[];
}
export interface WorkspaceFile {
  path: string;
  size: number;
  binary: boolean;
  too_large?: boolean;
  content?: string;
}

// 任务测试范围的一条（覆盖度分母 + 授权边界）。
export interface TaskScopeRow {
  id: number;
  task_id: number;
  kind: "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
  company_id?: number;
  company_name?: string; // 后端 JOIN companies 解析，仅 kind=company 有值
  domain?: string;
  net?: string;
  value?: string;
  source: "auto" | "agent" | "manual";
  reason?: string;
}

export type CompanyScopeKind = "domain" | "ip" | "cidr" | "icp" | "keyword";

// 新增企业时提交的结构化资产范围规则。
export interface CompanyScopeRule {
  kind: CompanyScopeKind;
  value: string;
}

// 资产范围写入的结果。errors 是本次提交里不合法的行；warnings 是与本次提交无关、
// 但会让归属结果不符合预期的既有数据问题（如 ip 字段存了主机名的资产）。
export interface CompanyScopeMutation {
  added: number;
  skipped: number;
  invalid: number;
  errors?: string[];
  warnings?: string[];
}

// 公司资产范围规则的一条（归属唯一真值来源）。
export interface ScopeRow {
  id: number;
  company_id: number;
  kind: CompanyScopeKind;
  domain?: string; // kind=domain 时有值
  net?: string; // kind=ip|cidr 时有值
  value?: string; // kind=icp|keyword 时可能由后端直接返回
  raw: string; // 原始用户输入，用于显示和回填
  reason?: string;
}

// 企业：type=company 的资产节点 + 图标 + 资产计数 + 资产范围规则。
export interface Company {
  id: number;
  name: string;
  logo?: string; // 远程图标 URL；空则前端用名称首字母
  asset_count: number;
  scope?: ScopeRow[];
}

// ---- Exploration graph (per task) ----
export type ExploreKind = "task" | "begin" | "goal" | "intent" | "fact" | "finding" | "hint" | "digest";
export type GoalState = "open" | "met" | "abandoned";
export type IntentState = "open" | "running" | "paused" | "done" | "blocked" | "exhausted" | "stopped";
export type FindingState = "confirmed" | "dismissed";
export type HintState = "active" | "consumed";
export type ExploreRel = "spawns" | "derived_from" | "yields" | "proves" | "covers";

export interface TaskNode {
  id: string;
  type: ExploreKind;
  payload?: string;
  priority: number; // 0..10
  state: string; // GoalState | IntentState | FindingState | HintState
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string; // 意图假删除(state='deleted')时的删除原因
}

// 播报板一页:按创建顺序分页的节点 + 这一页涉及的边 + 边另一端的节点(refs,按 id 索引),
// 这样每条播报都能说清「从哪来、产出了什么」,而不用把整张图拉下来。
export interface ExplorationNodePage {
  items: TaskNode[];
  total: number;
  page: number;
  size: number;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  // 节点 id → 该节点锚定的资产(播报板展开时顺带展示,含本页节点与其邻居)。
  assets: Record<string, FindingAsset[]>;
}

export interface ExplorationNodeQuery {
  page?: number;
  size?: number;
  kinds?: ExploreKind[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
}

// 目标管理卡片用的目标(后端已把 payload 拆成 text/vulnclass)。
export interface TaskGoal {
  id: string;
  text: string;
  vulnclass?: string;
  state: string; // GoalState
  origin?: string;
  ts: string;
}

// 约束管理卡片用的操作约束(allow=允许 / deny=禁止)。
export type ConstraintKind = "allow" | "deny";
export interface TaskConstraint {
  id: string;
  kind: ConstraintKind;
  text: string;
  origin?: string;
  ts?: string;
}

// ---- Findings ----
export type Severity = "critical" | "high" | "medium" | "low";

// 漏洞处置状态:待处理 / 处理中 / 已确认 / 已处理 / 已修复 / 误报 / 忽略 / 重复 / 风险接受。
export type FindingStatus =
  | "pending"
  | "in_progress"
  | "confirmed"
  | "resolved"
  | "fixed"
  | "false_positive"
  | "ignored"
  | "duplicate"
  | "risk_accepted";

// FindingAsset 是一个漏洞绑定的资产(已在后端预渲染 label)。
export interface FindingAsset {
  id: string;
  type: string;
  label: string;
}

export interface Finding {
  history_impact?: FindingHistoryImpact;
  traffic_count?: number;
  packet_coverage?: { generated: number; total: number };
  evidence_version?: number;
  report_evidence_version?: number;
  report_stale?: boolean;
  id: string;
  finding_id?: string; // 独立 findings 表的行 id,状态更新的句柄(任务内旧节点可能缺失)
  vulnclass: string;
  name?: string; // 漏洞名称;为空时展示回退到 vulnclass
  severity: Severity;
  status: FindingStatus;
  // fixed_version_* 只在版本修复核验判定已修复后出现；版本名与摘要是快照。
  fixed_version_id?: string;
  fixed_version_label?: string;
  fixed_version_digest?: string;
  summary: string;
  evidence: string;
  report?: string; // 详细报告(Markdown);仅详情接口返回,列表为空
  intent_id?: string;
  param_id?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAsset[];
  // permission 是复现该漏洞所需的权限，取自漏洞锚定的接口资产（公开/注册用户/登录用户/
  // 管理员权限/内部接口/其他）；interface 是该接口的 "METHOD URL" 标签。未锚定接口的
  // 漏洞（如纯代码审计结论、TCP 类）两者都为空。
  permission?: string;
  interface?: string;
  // 静态扫描线索溯源：source_rule_id=规则 id；source_lead=rule_id@path:line（可选，旧数据为空）。
  source_rule_id?: string;
  source_lead?: string;
  ts: string;
}

// FindingsPage 是发现列表的服务端分页响应。
export interface FindingsPage {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
}

export interface FindingGroup {
  task_id: string | number | null;
  task_name?: string; // 可选任务名称;空/缺省=未命名
  task_description: string;
  task_status: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingGroupsPage {
  items: FindingGroup[];
  total: number;
  finding_total: number;
  page: number;
  page_size: number;
}

export interface FindingDeepenResponse {
  task_id: string;
  intent_id: string;
  state: IntentState;
  queued: boolean;
}

// FindingStats 是发现全表聚合(统计卡 + 漏洞类型下拉),服务端计算,不受分页影响。
export interface FindingStats {
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

// FindingTaskOption 是发现页「按任务」筛选下拉的一项:有漏洞的任务(描述为空表示任务已删除,
// 前端回退展示 id)及其漏洞条数。
export interface FindingTaskOption {
  id: string | number;
  name?: string; // 可选任务名称;空/缺省=未命名
  description: string;
  count: number;
}

// FindingQuery 是发现列表分页/筛选/排序参数。
export interface FindingQuery {
  page: number;
  pageSize: number;
  severity?: "all" | Severity;
  status?: "all" | FindingStatus;
  vulnclass?: string;
  task?: string; // 任务 id;"all"/空 = 不按任务筛选
  query?: string;
  sort?: "severity" | "time";
  // 资产树节点 key;选中一个节点 = 选中它的整棵子树。空 = 不按资产筛选。
  assetScope?: string;
}

// ---- Findings by asset (资产视图) ----
export type FindingAssetKind = "company" | "root_domain" | "subdomain" | "ip" | "service" | "app" | "endpoint" | "none";

// FindingAssetNode 是资产树的一个节点。key 形如 a:<id>(资产)、c:<id>(企业)、
// r:<domain>(库里没有资产行的根域名)、__none__(未关联资产)。
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: FindingAssetKind;
  label: string;
  asset_id?: number;
  company_id?: number;
  self: number; // 直接挂在该资产上的发现数
  total: number; // 含子孙、按发现去重
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: string;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

// FINDING_UNASSIGNED_ASSET 与后端 db.FindingUnassignedAsset 对应。
export const FINDING_UNASSIGNED_ASSET = "__none__";

// ---- Activity / sessions ----
export type ActivityKind =
  | "tool_use"
  | "tool_result"
  | "text"
  | "thinking"
  | "result"
  | "user"
  | "intent" // LLM-generated exploration objective leading a worker session (UI-synthesized)
  | "round" // planner round boundary marker (engine-emitted)
  | "usage" // live cumulative token usage (per model turn); not rendered
  | "llm_switch" // automatic/manual task-level LLM switch
  | "llm_failover" // task-level provider switch / chain exhaustion audit event
  | "intercept_request"; // user-approval request from the intercept layer

// ChatAttachment 是一次上传的文件:path 相对该会话/任务工作目录(即 agent 的 CWD)。
export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string; // 绝对路径(scope=staging 暂存上传时返回;建任务前把它写进描述)
}

export interface Activity {
  seq: number;
  intent_id?: string;
  worker: string; // session owner: planner | mainagent | work#1 ...
  ts: string;
  kind: ActivityKind;
  tool?: string;
  tool_use_id?: string;
  is_error?: boolean;
  summary: string;
  detail?: string;
  metadata?: {
    llm_transition?: LLMTransition;
  };
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number; // main-agent conversation segment (present only on worker="mainagent" rows)
  // task_id/task_description 只在跨任务的「最近事件」接口（activity/recent）返回，
  // 供仪表盘活动流为每条事件标注所属任务。
  task_id?: string;
  task_description?: string;
  // token usage (present only on kind='result')
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

// FindingRawPacket 是漏洞绑定的原始 HTTP 报文（可直接复制粘贴复测）。
export interface FindingRawPacket {
  side: "request" | "response";
  method: string;
  url: string;
  status: number;
  content_type?: string;
  captured_at: number;
  raw: string;
  bytes: number;
  head_bytes: number;
  body_bytes: number;
  binary: boolean;
  truncated: boolean;
}

// FindingPacketValidation 是服务端对推演报文的校验结果：errors 表示不可信之处，
// warnings 表示需要人工确认之处（例如 Host 不在企业范围、参数未在接口资产登记）。
export interface FindingPacketValidation {
  valid: boolean;
  errors?: string[];
  warnings?: string[];
  method?: string;
  path?: string;
  host?: string;
  bytes?: number;
  checked_at?: string;
}

// FindingPacket 是「由模型依据源码推演」的复测报文：平台不抓包时用它填详情页的
// 原始数据包。它**不是抓包证据**——不参与证据版本，也不能作为漏洞成立依据。
// 有真实流量绑定时，页面优先展示真实抓包。
// 报文按接口一份（asset_id 标明它属于哪个接口），因为报文里写死了 Host、路径与参数，
// 一份报文只可能覆盖一个接口；asset_id 为 "0" 表示「未指定接口」。
export interface FindingPacket {
  finding_id: string;
  asset_id: string;
  source: "llm" | "manual";
  raw_request: string;
  raw_response?: string;
  grounded_refs: string[];
  assumptions: string[];
  validation: FindingPacketValidation;
  valid: boolean;
  generator?: string;
  prompt_version?: string;
  revision: number;
  created_at: string;
  updated_at: string;
}

// FindingPacketInterface 是详情页「原始数据包」卡片里的一个接口槽位：漏洞锚定的一个接口
// （type=endpoint 的资产），以及它是否已经有报文。has_packet=false 的槽位也要展示，
// 否则一份报文看起来像覆盖了全部涉及资产——这正是复测最容易踩的坑。
export interface FindingPacketInterface {
  asset_id: string;
  label: string;
  has_packet: boolean;
}

// FindingPackets 是详情页一次性拿到的报文集合：全部报文 + 全部接口槽位。
export interface FindingPackets {
  packets: FindingPacket[];
  interfaces: FindingPacketInterface[];
}

export interface LLMAuditProfile {
  id: number;
  name: string;
  format: string;
  model: string;
}

export interface LLMTransition {
  mode: "automatic" | "manual" | "exhausted";
  reason: string;
  previous?: LLMAuditProfile;
  next?: LLMAuditProfile;
}

export interface TaskLLMResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "task_chain" | "agent_binding" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

export interface TaskLLMResolutions {
  mainagent: TaskLLMResolution;
  planner: TaskLLMResolution;
  worker: TaskLLMResolution;
}

// ---- Agent triggers (P3 调度，仅自定义 agent) ----
export interface AgentTrigger {
  id: number;
  agent_key: string;
  enabled: boolean;
  interval_sec: number; // 定时:每 N 秒(0=不定时)
  on_finding: boolean; // 任意任务发现 finding 时触发
  on_goal_met: boolean; // 任意任务达成目标时触发
  on_task_timeout: boolean; // 任意任务超时时触发
  on_tool_call: boolean; // 选中工具被调用(执行完成)时触发
  on_task_create: boolean; // 任意任务被创建时触发
  interval_message: string; // 各触发条件的独立用户消息
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[]; // on_tool_call 选中的工具 key(至少一个)
  last_fire?: string;
}

// ---- Conversations (chat page) ----
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: "pending" | "running";
}

export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  // 原基线复核三态：confirmed/refuted/inconclusive；reproduced/fixed 是旧版复测历史值。
  // 版本修复核验四态：fixed/still_vulnerable/partial/inconclusive（target_version_label 非空）。
  verdict:
    | ""
    | "confirmed"
    | "refuted"
    | "inconclusive"
    | "reproduced"
    | "fixed"
    | "still_vulnerable"
    | "partial";
  // target_version_* 非空 = 本轮选择了任务下的候选源码版本进行修复核验。
  target_version_id?: string;
  target_version_label?: string;
  target_version_digest?: string;
  target_version_purged?: boolean;
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  // automatic = 由平台在漏洞落库后自动发起的「黑盒复核」（agent finding_reviewer）。
  // 只有它会改漏洞等级，并可能把漏洞改成已确认/误报；人工复核只给结论。
  automatic?: boolean;
  // 原等级来自复核开始时的漏洞快照，复核等级是 Agent 判定后写回的值。
  // 两者不同 = 这次复核改了等级（降级很常见：黑盒攻击链串不起来）。
  original_severity?: string;
  reviewed_severity?: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface TaskFindingRetest extends FindingRetest {
  // 任务「会话」页展示用：复核所属漏洞的名称与等级。
  finding_name: string;
  severity: Severity;
}

export interface Conversation {
  id: number;
  running?: boolean; // live server state, returned with the conversation list
  agent_key: string;
  title: string;
  llm_profile_id?: number;
  pinned?: boolean;
  pinned_at?: string | null;
  created_at: string;
  updated_at: string;
}

// ---- Backend logs (/logs page) ----
export interface LogLine {
  seq: number;
  db_id?: number; // server_logs.id; present for DB-persisted lines
  ts: string;
  level: "info" | "warn" | "error";
  tag: string;
  text: string;
}

export type SessionRole = "mainagent" | "planner" | "worker" | "system" | "interrogator";
export type SessionStatus = "running" | "paused" | "done" | "blocked" | "exhausted" | "pending" | "stopped" | "deleted";

// Daily token aggregate bucket (GET /api/tokens/daily).
export interface DailyTokenBucket {
  date: string; // "YYYY-MM-DD"
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Per-worker token usage (GET /api/exploration/tokens).
export interface TokenUsage {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsage {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface BatchControlItem {
  id: string;
  ok: boolean;
  status?: string;
  queued?: boolean;
  error?: string;
}

// 批量改分类的逐任务结果。失败只可能是任务已被删除，分类本身的写入是原子的。
export interface BatchCategoryItem {
  id: string;
  ok: boolean;
  error?: string;
}

// Whole-task (all agents) token aggregate.
export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Global per-profile token spend from the llm_usage ledger (GET /api/tokens/usage).
export interface ProfileUsage {
  profile_name: string;
  calls: number;
  tasks: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// One (profile, UTC day) token bucket for the dashboard's daily chart (new source).
export interface ProfileDayUsage {
  profile_name: string;
  date: string; // YYYY-MM-DD
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
}

// Response of GET /api/tokens/usage — the dashboard's "new" (llm_usage) token view.
export interface UsageStats {
  by_profile: ProfileUsage[];
  daily: ProfileDayUsage[];
}

// Per-model token usage for one task (GET /api/llm/records/by-model), from the
// always-on llm_usage metering ledger. calls = number of LLM calls on this model.
export interface ModelTokenStat {
  model: string;
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface Session {
  id: string;
  role: SessionRole;
  title: string;
  status: SessionStatus;
  live: boolean;
  last_activity: string;
  intent_id?: string;
  source_task_id?: string;
  inherited?: boolean;
  seg?: number; // main-agent session: which conversation segment (0 = original)
}

// ---- Security ----
export interface AuditEntry {
  ts: string;
  tool: string;
  action: "allow" | "block";
  reason?: string;
  command?: string;
}

export interface Audit {
  entries?: AuditEntry[];
  attributions?: Record<string, number>;
}

// ---- Traffic ----
export interface TrafficExchange {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

export interface TrafficResp {
  enabled: boolean;
  proxy?: string;
  count?: number; // global total (unfiltered)
  total?: number; // rows matching the current filter (for pagination)
  page?: number;
  size?: number;
  exchanges?: TrafficExchange[];
}

// Full raw request/response of one exchange (lazy-loaded on row select).
export interface TrafficDetail {
  req: string;
  resp: string;
}

// One distinct recorded host with its exchange count (target picker).
export interface TrafficHost {
  host: string;
  count: number;
}

// ---- App settings (runtime toggles) ----
export interface Settings {
  traffic_capture: boolean;
  agent_traffic_binding: boolean; // Agent 自动绑定流量证据，默认关闭；不影响人工绑定
  llm_record: boolean; // LLM 录制开关（默认关）；关闭时不记录任何 LLM 调用
  // Web search. brave_key_set / tavily_key_set reflect whether a key is stored
  // (the values are never returned). On PUT, send the corresponding field to set/clear.
  web_search_enabled: boolean;
  web_search_backend: string; // "ddgs" | "brave-free" | "tavily" | "deepseek"
  brave_key_set: boolean;
  tavily_key_set: boolean;
  // write-only: only sent on PUT to store/clear the key.
  brave_search_api_key?: string;
  tavily_search_api_key?: string;
  // 独立出口代理(http/https/socks5)，用于访问搜索端点；与记录流量的 MITM 代理无关。空=直连。
  web_search_proxy?: string;
  // 全局出口代理(http/https/socks5，可带 user:pass)，所有目标流量走它。开启流量捕获时作为
  // MITM 上游；关闭捕获时直接注入 agent 的 bash/WebFetch。空=直连。
  global_proxy?: string;
  python_interpreter?: string; // 自定义脚本工具的 python 解释器路径(空=运行时检测)
  // 可选外部路由识别器(OWASP Noir)。不随包分发：noir_bin 是系统设置里的覆盖值(空=未覆盖/关闭)，
  // noir_config_bin 是 config.json 里的值，noir_effective_bin 是当前实际会执行的路径。
  noir_bin?: string;
  noir_config_bin?: string;
  noir_effective_bin?: string;
  noir_timeout_seconds?: number;
  // 可选静态扫描引擎（Semgrep）。同样不随包分发：semgrep_bin 是系统设置里的覆盖值
  // （空=未覆盖），semgrep_config_bin 是 config.json/env 的值，semgrep_effective_bin
  // 是当前生效的可执行文件；semgrep_disabled 对应 semgrep.disabled / ARTEX_SEMGREP=off。
  semgrep_bin?: string;
  semgrep_config_bin?: string;
  semgrep_effective_bin?: string;
  // 当前生效的可执行文件是否真的可用（后端实时探测；未配置/已关闭时为 false）。
  semgrep_available?: boolean;
  semgrep_timeout_seconds?: number;
  semgrep_disabled?: boolean;
  // 可选的自定义规则目录（.yml/.yaml，可含子目录）。semgrep_rules_dir 是系统设置里的覆盖值
  // （空=未覆盖）；semgrep_config_rules_dir 是 config.json/env 的值；
  // semgrep_effective_rules_dir 非空表示当前使用该目录，空 = 使用二进制内置规则包。
  semgrep_rules_dir?: string;
  semgrep_config_rules_dir?: string;
  semgrep_effective_rules_dir?: string;
  // 规则目录/配置非法时的固定中文错误文案；空/缺省表示无错。
  semgrep_config_error?: string;
  workers?: number; // 并发工作 agent 数(默认3)；对之后启动的任务生效
  // 任务并发上限:同时「运行中」的任务数上限。关闭=不限;开启后新建任务超限则排队,有空位自动启动。
  task_concurrency_enabled?: boolean; // 默认 false
  task_concurrency_limit?: number; // 开启后默认 5
  // LLM 轮询(故障转移)。默认关；开启后「未指定模型」的 agent 在当前配置不可用
  // （余额不足/key 失效/限流/服务异常）时自动切到下一个配置。
  llm_pool_enabled?: boolean; // 默认 false
  // 绑定了指定配置的 agent/任务失败时是否也回落到轮询链。默认 false = 绑定即独占。
  llm_pool_bind_fallback?: boolean;
  // 操作约束注入范围(默认都开):把任务的 allow/deny 约束拼进对应 agent 的系统提示。
  constraints_inject_planner?: boolean;
  constraints_inject_worker?: boolean;
  // 实验功能:noa 模型驱动上下文压缩(默认关)。开启后平台接入的四类 agent(planner/
  // worker/主 agent/对话)由 noa 接管上下文压缩,取代内置 compaction;每 run 读一次,对
  // 之后启动的 run 生效。
  noa_compaction?: boolean;
  // 拷打次数（全局默认）：目标被规划者标记完成后，后台拷打 agent 复核几轮。
  // 0=关闭，1..5；任务详情页可对单个任务覆盖（tasks.interrogation_rounds）。
  interrogation_rounds?: number;
  // 漏洞自动复核：漏洞落库后是否由平台自动发起复核（默认开）。
  finding_review_enabled?: boolean;
  // 同时运行的自动复核 Agent 上限：1..32，默认 3（最多同时三条；设为 1 即逐条串行）。
  finding_review_max_agents?: number;
  // 自动复核范围：只自动复核这些严重等级的漏洞（默认全部四档）。
  finding_review_severities?: Severity[];
  // ---- 漏洞 IM 推送（渠道本身是独立资源，见 /api/notify/*，这里只有三项全局配置）----
  notify_enabled?: boolean; // 推送总开关，默认开；用于维护期一键止血
  notify_public_base_url?: string; // 漏洞详情回链的外部访问地址；空=消息不带回链
  notify_digest_interval_min?: number; // 汇总模式周期（分钟），默认 30
}

// ---- 漏洞 IM 推送 ----

// NotificationFilter 是渠道的过滤条件，字段全部可选，缺省即不过滤。
// 后端对所有字段都不加校验：配置畸形时按「命中」处理（宁可多推不可漏推）。
export interface NotificationFilter {
  min_severity?: string; // "" | low | medium | high | critical
  task_ids?: number[]; // 空=不限；非空则要求与漏洞所属任务有交集
  asset_ids?: number[]; // 空=不限；非空则要求与漏洞锚定资产有交集
  vulnclass_include?: string[]; // 空=全收；非空则要求漏洞类型命中任一关键词（大小写不敏感子串）
  vulnclass_exclude?: string[]; // 命中任一关键词即排除（排除优先于包含）
  on_status_change?: boolean; // 是否也接收漏洞处置状态变更事件
}

// NotificationChannel 是一个渠道实例。config 的字段随 kind 而异，
// 且凭据字段在读取时被替换成 "__masked__" 开头的掩码值——原样回传即表示「不改」。
export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  mode: "realtime" | "digest";
  config: Record<string, unknown>;
  filter: NotificationFilter;
  rate_per_min: number;
  created_at: string;
  updated_at: string;
  // secret_keys 由后端按渠道类型给出，前端据此渲染密码框与「留空即不改」提示，
  // 不硬编码任何渠道知识。
  secret_keys: string[];
}

// NotificationKind 是 /api/notify/meta 返回的渠道类型元数据。
export interface NotificationKind {
  kind: string;
  default_rate_per_min: number;
  secret_keys: string[];
}

export interface NotificationMeta {
  kinds: NotificationKind[];
  enabled: boolean;
  public_base_url: string;
  digest_interval_min: string;
  defaults: { digest_interval_min: number };
  stats: {
    channels: number;
    channels_on: number;
    pending: number;
    failed: number;
    sent_today: number;
    backlog_age_ms: number;
  };
}

// NotificationDelivery 是一条投递记录，用于投递历史与失败重发。
export interface NotificationDelivery {
  id: number;
  finding_id: string;
  event_kind: string; // finding_created | finding_status_changed
  channel_id: number;
  channel_name: string;
  channel_kind: string;
  state: "pending" | "sending" | "sent" | "failed" | "skipped";
  attempts: number;
  last_error: string;
  batch_id?: number;
  created_at: string;
  sent_at?: string;
  next_attempt_at: string;
  title: string;
  severity: string;
}

// ---- LLM config ----
export interface LLMProfile {
  id: string;
  name: string;
  format: "openai" | "anthropic" | "openai-responses";
  base_url?: string;
  proxy?: string;
  model: string;
  api_key_hint?: string;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k?: number;
  // 思考开关(thinking.type): ""=不发送(默认) | "disabled"=关闭 | "enabled"=开启
  thinking_type?: string;
  // 思考强度: ""=不发送(默认) | "low"/"medium"/"high"/"xhigh"/"max"
  reasoning_effort?: string;
  is_default: boolean;
  // 轮询顺位：越大越先被选中。激活配置恒为链首，与本值无关。
  priority?: number;
  // true = 不作为故障转移目标（仍可被 agent/任务显式绑定使用）。
  pool_exclude?: boolean;
  // true（默认）= 流式(SSE) | false = 真·非流式(stream:false，一次性返回)。
  streaming?: boolean;
  // 单次回复的输出上限(token)。0 = 不发送该字段，由服务端默认值决定。
  // 注意与 context_window_k 区分：后者是模型总容量，只在本地用于压缩阈值。
  max_tokens?: number;
  // 上限用哪个请求字段名，仅 format="openai" 有意义：
  // ""=max_tokens(默认) | "max_completion_tokens"(OpenAI 推理模型只认它)
  max_tokens_field?: string;
  // 自定义会话头名：非空时每次请求带该 HTTP 头，头值=当前会话/意图的 session id。
  // ""=不发送。用于按 session-id 头做提示缓存/粘性路由的网关。
  session_header_key?: string;
  // 本配置对重试的覆盖（建连/空响应/同 provider 安全窗口）。留空/全 0 = 跟随全局策略。
  retry?: LLMRetryOverride;
}

// ---- LLM 重试策略 ----
// 一层重试的两个旋钮。两者都是「0 = 未配置」：
//   attempts    0=用默认次数 | -1=关闭该层重试 | >0=重试次数
//   interval_ms 0=用默认的指数退避 | >0=改用这个固定毫秒间隔
export interface LLMRetryRule {
  attempts: number;
  interval_ms: number;
}

// 单个 LLM 配置能覆盖的三层（都是「跟着端点走」的重试）。
export interface LLMRetryOverride {
  connect: LLMRetryRule; // 建连重试：连接重置/超时/429/5xx，流开始前
  empty: LLMRetryRule; // 空响应重试：完成但没有任何内容（仅 openai 格式）
  stream: LLMRetryRule; // 同 provider 安全窗口重试：未交付输出前的断流重放
}

// 全局策略 = 上面三层的默认值 + 两层只有全局的：
//   breaker 轮询熔断（attempts=连续几次瞬时失败熔断，interval_ms=固定冷却时长）
//   intent  意图重跑（worker 以 model_error 收场后整条意图重跑）
export interface LLMRetryPolicy extends LLMRetryOverride {
  breaker: LLMRetryRule;
  intent: LLMRetryRule;
}

// ---- LLM 轮询（故障转移）----
// 一个配置在轮询链中的位置与健康状态。state:
//   ok       正常
//   degraded 有连续失败但未达熔断阈值
//   tripped  已熔断，冷却期内被跳过（cooldown_secs 为剩余秒数）
export interface LLMPoolMember {
  profile_id: string;
  name: string;
  model: string;
  format: string;
  priority: number;
  active: boolean; // 是否为当前激活配置（恒为链首）
  excluded: boolean; // pool_exclude：不参与轮询
  state: "ok" | "degraded" | "tripped";
  fails: number;
  trips: number;
  cooldown_secs: number;
  last_error?: string;
  last_at?: string;
}

export interface LLMPoolStatus {
  enabled: boolean;
  bind_fallback: boolean;
  chain: LLMPoolMember[];
}

// ---- Agents ----
export interface Agent {
  id: string;
  key: string; // 内置为 goals/planner/mainagent/worker；自定义为用户自定 key
  name: string;
  description?: string;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id?: number | null; // 绑定的 LLM 配置；null/absent = 跟随任务/会话/全局
  max_turns?: number; // 0 = 无限制
  run_seconds?: number; // worker 单次运行墙钟上限(秒)；0 = 无限制
  web_search?: boolean; // 是否启用网络搜索(受系统全局开关门控)
  interactive_shell?: boolean; // 是否启用交互式 shell(持久 PTY 会话工具族)
  // P3 触发后处理策略(仅自定义 agent 有意义)
  trigger_run_mode?: "serial" | "parallel"; // 串行排队 / 每次触发各自并发一个会话
  trigger_merge_mode?: "by_task" | "all" | "none"; // 仅 serial：同任务合并 / 全部合并 / 不合并
  trigger_max_parallel?: number; // 仅 parallel：每 agent 并发上限；0=不限
  // 绑定数量(仅列表接口返回)：可见 MCP / 可见 Skill / 绑定工具
  mcp_count?: number;
  skill_count?: number;
  tool_count?: number;
}

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface PromptVersion {
  version: number;
  ts: string;
  note: string;
  template_text: string;
}

export interface AgentDetail {
  agent: Agent;
  prompt: string;
  variables: PromptVar[];
  versions: PromptVersion[];
  visibility: { mcp: number[]; skill: string[] };
  // 可绑定的 LLM 配置候选(供「默认模型」下拉)；当前绑定见 agent.llm_profile_id
  llm_profiles?: { id: number; name: string; model: string; is_default: boolean }[];
  wrapup_prompt?: string; // 已保存的收尾提示词(空=用内置默认)
  wrapup_default?: string; // 内置默认收尾提示词(占位/恢复默认)
  wrapup_max_turns?: number; // 已保存的收尾轮数(0=用内置默认)
  wrapup_max_turns_default?: number; // 内置默认收尾轮数(供 "0=默认N" 提示)
  // 任务级超时收尾词(仅 worker/planner，task_timeout_wrapup_supported=true 时才显示该分区)
  task_timeout_wrapup_supported?: boolean;
  task_timeout_wrapup_prompt?: string;
  task_timeout_wrapup_default?: string;
  task_timeout_wrapup_max_turns?: number;
  task_timeout_wrapup_max_turns_default?: number;
}

// ---- MCP ----
export interface MCPServer {
  id: number;
  name: string;
  transport: "stdio" | "http" | "sse";
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  enabled: boolean;
  insecure?: boolean; // http: skip TLS cert verification (self-signed servers)
  tools?: string[]; // mcp_tools_cache (names only, for the count)
}

export interface MCPTool {
  name: string;
  description: string;
}

// ---- Skills ----
// Fields align with the agentskills.io open specification.
// description covers both "what the skill does" and "when to use it".
export interface SkillItem {
  name: string; // unique key = directory name
  description?: string; // required per spec; covers what + when to use
  license?: string; // optional: SPDX identifier or free text
  compatibility?: string; // optional: environment requirements
  mcps?: string[]; // MCP server names this skill unlocks on load
  files: string[]; // files in the skill directory
  // 调用统计（skill_usage 账本）。从未被调用过的 skill：calls=0、last_used 缺省。
  calls: number;
  tasks: number; // 加载过它的任务数（chat 会话不计入）
  usage_agents: string[]; // 加载过它的 agent key
  last_used?: string;
}

// SkillCall 是一次 Skill() 调用（单个 skill 的最近调用列表）。
export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number; // 0 = 非任务场景（对话会话）
  session_id: string;
  args_len: number;
}

// MissingSkill 是被点名但不存在的 skill —— "想用但没有"的缺口。
export interface MissingSkill {
  skill: string;
  calls: number;
  agents: string[];
  last_used?: string;
}

// ---- 知识库（跨靶标武器库，/system/kb 只读浏览）----
// 浏览不记复用：hit_count 只由 agent 的 kb_get 递增，人翻看不算取用。
export interface KbStats {
  total: number;
  verified: number;
  reused: number;
  negative: number;
}

export interface KbStatus extends Partial<KbStats> {
  enabled: boolean;
  hint?: string; // 未配置时的启用指引
  dir?: string;
  categories?: string[];
  kinds?: string[];
  polarities?: string[];
}

// 知识库导入的结果回执（POST /api/kb/import）
export interface KbImportResult {
  ok: boolean;
  dry_run: boolean;
  overwrite: boolean;
  total: number;
  created: number;
  updated: number;
  skipped: number;
  failed: number;
  errors?: string[] | null;
  schema?: string;
  version?: number;
  exported_at?: string;
}

export interface KbEntry {
  id: number;
  code: string;
  title: string;
  kind?: string;
  category?: string;
  polarity?: string; // positive | context | negative（有效极性：sidecar > 存储 > 推断）
  cve?: string;
  component?: string;
  versions?: string;
  severity?: string;
  language?: string;
  source?: string;
  description?: string;
  usage?: string;
  path?: string;
  verified: boolean;
  verified_note?: string;
  hit_count: number;
  used_on?: string;
  engagement_id?: string;
  engagement_name?: string;
  asset_target?: string;
  found_by_agent?: string;
  tags?: string;
  created_by?: string;
  created_at?: string;
  updated_at?: string;
  has_content?: boolean;
  content?: string; // 仅条目详情接口返回
}

export interface KbSearchResult {
  q: string;
  ammo: KbEntry[];
  playbook: KbEntry[];
  negative: KbEntry[];
  stats: KbStats;
  hint: string;
}

export interface KbSearchParams {
  q?: string;
  category?: string; // 逗号分隔多值
  kind?: string;
  verified?: boolean;
  tag?: string;
  component?: string;
  cve?: string;
  polarity?: string; // 逗号分隔多值
  content?: boolean; // 默认 true：检索正文/脚本
  limit?: number;
}

// ---- Tools (内置工具目录) ----
// key + handler live in Go; only these fields are page-editable. system tools lock
// the key and the parameter *structure* (name/type/required) — the per-param
// description/default and the agent binding are what move.
export interface Tool {
  key: string;
  system: boolean;
  description: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  schema: Record<string, any>; // full JSON-Schema (object with properties)
  agents: string[]; // bound agent keys
  enabled: boolean;
  kind?: "builtin" | "shell" | "command" | "script" | "http"; // 自定义工具类型
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  exec?: Record<string, any>; // 自定义工具执行规格(kind!=builtin)
  deferred?: boolean; // schema 延迟(SearchExtraTools/ExecuteExtraTool)
  calls?: number; // persistent runtime invocation count (older APIs may omit it)
  // 与 calls 同源（tool_usage 账本）：失败次数与成功调用平均耗时。老 API / 无历史
  // 数据时可能是 undefined，页面要显示 "—" 而不是 0（0 次失败 ≠ 没有数据）。
  errors?: number;
  outcome_calls?: number;
  avg_latency_ms?: number;
}

export interface ToolUsageStat {
  calls: number;
  outcome_calls: number;
  errors: number;
  avg_latency_ms?: number;
}

// ---- Stats ----
export interface Stats {
  assets: number;
  engine_mode: EngineMode;
  llm_configured: boolean;
  roe_enabled: boolean;
  findings_confirmed: number;
  active_task?: Partial<Task>;
}

// ---- Intercept Rules ----
export type InterceptAction = "allow" | "deny" | "ask";
export type InterceptMatchTarget = "tool_name" | "tool_input";
export type InterceptMatchType = "string" | "regex";

export interface InterceptRule {
  id: number;
  name: string;
  enabled: boolean;
  priority: number;
  match_target: InterceptMatchTarget;
  match_type: InterceptMatchType;
  pattern: string;
  action: InterceptAction;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: "deny" | "allow";
  created_at: string;
  updated_at: string;
}

// ---- Asset Intercept Rules（资产拦截：全局黑名单） ----
export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

// action 仅用于任务级规则：block=拦截(禁止测试) allow=允许(白名单)。
export type AssetInterceptAction = "block" | "allow";

// 任务级资产拦截/允许规则的录入项（创建任务、任务详情编辑使用）。
export interface AssetInterceptRuleInput {
  action: AssetInterceptAction;
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  enabled: boolean;
}

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  action?: AssetInterceptAction; // 全局规则不带此字段（恒为拦截）；任务级规则区分 block/allow
  kind: AssetInterceptKind;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface InterceptPending {
  decision_source?: "rule" | "model" | "unknown" | "";
  id: number;
  rule_id?: number;
  conversation_id?: number;
  task_id?: string;
  agent_name: string;
  tool_name: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  tool_input: Record<string, any>;
  status: "pending" | "allowed" | "denied" | "timeout";
  reason: string; // 规则 message 或模型判定理由(模型判定带 [模型] 前缀)
  decided_at?: string;
  created_at: string;
}

// JudgeConfig: 模型兜底审批(仅当没有任何拦截规则命中时由模型判断)的全局配置。
export interface JudgeConfig {
  enabled: boolean;
  profile_id: number; // 0 = 跟随激活/默认配置
  prompt: string; // 判定提示词;GET 未设置时后端回填内置模板全文
  timeout_seconds: number; // 模型调用超时
  fail_action: "allow" | "ask" | "deny"; // 模型出错/超时/不可解析时的回退
  ask_timeout_seconds: number; // 模型判 ask 转人工后的审批等待超时
  ask_timeout_action: "allow" | "deny"; // 审批超时后的默认动作
}

// JudgeUsage: 模型兜底审批(judge 通道)的累计 token 用量 + 近 N 天每日序列。
export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}
export interface JudgeUsage {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

export interface InterceptApprovalFilter {
  status?: InterceptPending["status"];
  decision_source?: "rule" | "model" | "unknown";
}

// InterceptApprovalRow enriches InterceptPending with conversation/task and rule context.
export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string; // "" if no linked conversation
  conv_agent_key: string; // "" if no linked conversation
  rule_name: string; // "" if rule was deleted
}

// ── 资产同步 (ScopeSentry 数据源) ──────────────────────────────────────────────
export interface SSProject {
  id: string; // MongoDB ObjectID — used as filter.project
  name: string;
  logo?: string;
  AssetCount?: number;
  tag?: string;
}

export interface SSTask {
  id: string;
  name: string; // used as filter.task
  status?: number;
  progress?: number;
  creatTime?: string;
  endTime?: string;
}

// ConvTokenSummary — one conversation's token total (+ profile/date) for merging
// chat usage into the dashboard token stats. GET /api/tokens/conversations.
export interface ConvTokenSummary {
  llm_profile_id: number | null;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// ---- Command recording (Bash execution history) ----
export interface CommandRecord {
  id: number;
  exploration_id: number;
  worker: string;
  tool: string;
  command: string; // raw tool input (JSON)
  output: string;
  is_error: boolean;
  created_at: string;
}

// 单个工具的调用统计（/commands/stats）；errors 为其中失败的次数。
export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

// ---- LLM recording ----
export interface LLMRecordItem {
  id: number;
  ts: string;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error?: string;
}

export interface LLMRecordDetail extends LLMRecordItem {
  request_body: string;
  response_body: string;
  // provider 实际收发的 HTTP 原文：请求为 buildBody() 发出的完整 body（含工具
  // schema），响应为原始 SSE 帧。上面的 request_body/response_body 是归一化视图，
  // 丢弃了工具 schema 与 tool_use 块。旧记录为空。
  raw_request?: string;
  raw_response?: string;
}

// One distinct task with its LLM-record count (task picker on the records page).
export interface LLMTask {
  task_id: string;
  count: number;
}

// The exact JSON sent to the review model, retained for all model verdicts.
export interface InterceptReviewInput {
  version: number;
  background?: {
    // worker_summary is retained only for immutable v2/v3 snapshots.
    source: "user_message" | "worker_summary";
    text: string;
    truncated?: boolean;
  };
  // Version 1 snapshots are immutable and remain readable in historical audits.
  task?: {
    task_id: number;
    description: string;
    goal: string;
    constraints: { id: number; kind: string; text: string; origin: string; created_at: number }[];
    truncated?: boolean;
  };
  working_directory?: string;
  worker_intent?: string;
  turn_input?: string;
  background_truncated?: boolean;
  // Legacy v1/v2 snapshots only; v3 never sends execution history.
  history?: {
    tool_use_id: string;
    tool: string;
    arguments_preview: string;
    result: string;
    status: "succeeded" | "failed";
    truncated?: boolean;
  }[];
  history_truncated?: boolean;
  correlation?: "exact" | "ambiguous" | "unavailable";
  tool_name: string;
  arguments: Record<string, unknown>;
}

// Immutable review snapshot plus separately recorded execution outcome.
export interface InterceptAudit {
  model_input?: InterceptReviewInput;
  model_input_digest?: string;
  run_id?: string;
  tool_use_id?: string;
  correlation: "exact" | "ambiguous" | "unavailable";
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context:
    | { kind: string; tool?: string; tool_use_id?: string; text: string; is_error?: boolean; truncated?: boolean }[]
    | null;
  context_truncated?: boolean;
  captured_at: string;
  model_fallback?: boolean;
  initial_action: "allow" | "ask" | "deny";
  initial_reason: string;
  effective_action?: "allow" | "deny";
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: "not_started" | "not_executed" | "awaiting_result" | "succeeded" | "failed" | "unknown";
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: string;
}
export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export type TrafficEvidenceRole = "baseline" | "proof" | "verification" | "supporting";
export interface TrafficEvidenceRef {
  traffic_id: string;
  role?: TrafficEvidenceRole;
  note?: string;
}
export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head?: string;
  resp_head?: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
}
export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: TrafficEvidenceRole;
  note: string;
  position: number;
  created_at: string;
  snapshot: TrafficEvidenceSnapshot;
}
export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}
export interface EvidenceBodyPreview {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}
export interface FindingTrafficDetail {
  binding: FindingTrafficBinding;
  request: EvidenceBodyPreview;
  response: EvidenceBodyPreview;
}

/** GET /api/update/check —— 当前版本与 GitHub 最新正式版的比较结果。 */
export interface UpdateCheck {
  /** 当前运行的版本；开发构建为 "dev" 或 git describe 的带后缀形式。 */
  current: string;
  /** 运行形态。docker 下换装只作用于容器可写层，重建容器会退回镜像版本。 */
  mode: "docker" | "binary";
  os: string;
  arch: string;
  repo: string;
  /** 是否存在可回滚的上一版本（artex.old）。 */
  has_backup: boolean;
  /** 本次启动时自更新自举的结论（换装失败 / 已回滚等），无事发生时为空。 */
  boot_notice?: string;
  rolled_back?: boolean;
  /** 查询 GitHub 失败时给出原因，此时下面的字段都不会有。 */
  error?: string;
  latest?: string;
  notes?: string;
  html_url?: string;
  published_at?: string;
  /** 当前平台对应的发布包名，以及该 Release 是否真的带了它。 */
  asset?: string;
  asset_available?: boolean;
  size?: number;
  has_update?: boolean;
  /** 双方版本号是否可比较；开发构建为 false，此时禁用一键更新。 */
  comparable?: boolean;
  /** comparable 为 false 时的说明。 */
  reason?: string;
}

/** /api/update/stream 推送的一条更新进度。 */
export interface UpdateProgress {
  phase: "idle" | "downloading" | "verifying" | "extracting" | "staged" | "failed";
  /** 仅下载阶段有意义（0-100）；其余阶段为 -1。 */
  percent: number;
  message: string;
  version?: string;
  error?: string;
}

// Original execution selected from an approval, never submitted to the reviewer.
export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

// ---- 账号 / 部门 / 上传（多用户权限模型）------------------------------------

/** 部门成员角色：owner=部门所有者（可对话/建任务/控制任务），visitor=部门访客（只读）。 */
export type DepartmentRole = "owner" | "visitor";

export interface DepartmentMembership {
  department_id: number;
  department_name: string;
  role: DepartmentRole;
}

/** 后端 /api/auth/* 与 /api/users 返回的账号。 */
export interface UserAccount {
  id: number;
  username: string;
  display_name: string;
  is_admin: boolean;
  enabled: boolean;
  last_login_at?: string | null;
  created_at?: string;
  departments?: DepartmentMembership[];
}

export interface Department {
  id: number;
  name: string;
  nkey?: string;
  description?: string;
  member_count?: number;
  task_count?: number;
  created_at?: string;
  updated_at?: string;
}

export interface DepartmentMember {
  user_id: number;
  username: string;
  display_name: string;
  is_admin: boolean;
  enabled: boolean;
  role: DepartmentRole;
}

/** 分配部门时的入参（可多选）。 */
export interface DepartmentMembershipInput {
  department_id: number;
  role: DepartmentRole;
}

/** 权限集合：前端据此隐藏无权操作，后端仍然独立强制校验。 */
export interface Permissions {
  can_manage_users: boolean;
  can_manage_departments: boolean;
  can_create_task: boolean;
  can_chat: boolean;
  is_visitor_only: boolean;
}

/** 一次源码包上传（后端已解压到 staging，创建任务时消费）。 */
export type TaskUploadState = "fetching" | "awaiting_confirm" | "extracting" | "ready" | "failed";

export interface HistoryWindow {
  from: string;
  to: string;
}

export interface GithubHistoryCommitPage {
  items: { sha: string; date: string; title: string; author: string; token: string }[];
  next_cursor: string;
  selection_limit: number;
}

export interface GithubHistoryRangePreview {
  items: { sha: string; date: string; title: string }[];
  head: string;
  baseline?: string;
  tip: string;
  proof: string;
  selection_limit: number;
}

export interface SourceHistory extends Partial<HistoryWindow> {
  mode?: "change_range";
  baseline?: string;
  tip?: string;
  range_coverage?: {
    files: number;
    empty_files?: number;
    missing: number;
    incomplete_commits: number;
    context_ready: boolean;
    missing_reasons?: {
      no_patch?: number;
      invalid_patch?: number;
      patch_budget?: number;
      invalid_metadata?: number;
      file_limit?: number;
    };
  };
  repo_url: string;
  branch: string;
  head: string;
  commits: { sha: string; parent?: string; date: string; changes_available: boolean; merge?: boolean }[];
  tags: { name: string; sha: string }[] | null;
  snapshots: Record<string, boolean>;
  commits_complete: boolean;
  tags_complete: boolean;
  warnings?: string[];
}

export interface HistoryLocation {
  sha: string;
  path: string;
  line: number;
  side?: "before" | "after";
  revision?: string;
}

export interface FindingHistoryImpact {
  mode?: "change_range";
  period_status?: "fixed" | "open" | "unknown";
  affected?: HistoryLocation;
  at_end?: HistoryLocation;
  symbol?: string;
  repo_url: string;
  observed: HistoryLocation;
  introduced?: HistoryLocation;
  fixed?: HistoryLocation;
  versions: { tag: string; sha: string; status: "affected" | "fixed" | "unaffected" | "unknown"; evidence?: HistoryLocation }[];
  tags_complete: boolean;
}

export interface TaskUpload {
  source_history?: SourceHistory;
  upload_id: string;
  filename: string;
  file_count: number;
  total_bytes: number;
  entries?: string[];
  created_at?: string;
  // 仓库导入（见 docs/github-source-import.md）。全部可选：本地上传与
  // 旧响应都不带这些字段，前端按 undefined 处理。
  // "github" = 从代码托管平台拉取，GitHub 与 GitLab 共用这一个值（落库判别值，
  // 拆分会要数据迁移）；要区分平台看 source_url 的主机名。
  origin?: "upload" | "github";
  state?: TaskUploadState;
  source_url?: string;
  source_ref?: string;
  resolved_commit?: string;
  downloaded_bytes?: number;
  declared_bytes?: number;
  size_confirmed?: boolean;
  error_message?: string;
  /** 归属账号。抽屉恢复时按它过滤，避免接手别人正在下载的导入。 */
  created_by?: number | null;
}

/**
 * importFromGithub 的返回。两个分支靠 needs_confirm 判别：
 * - 前者是「仓库体积超过软上限，请确认」，此时后端未建行、未下载，重发即可；
 * - 后者表示后台已经开始拉取，用 upload_id 轮询状态。
 */
export type ImportGithubResult =
  | {
      needs_confirm: true;
      repo?: string;
      ref?: string;
      /** 仓库在托管平台上的规范地址（GitHub / GitLab 由后端决定）。 */
      web_url?: string;
      estimated_bytes: number;
      limit_bytes: number;
      hard_limit_bytes: number;
      /** 估算值已超硬上限。仅用于文案提示，前端不要据此阻断。 */
      estimate_exceeds_hard?: boolean;
    }
  | {
      upload_id: string;
      state: TaskUploadState;
      repo?: string;
      ref?: string;
      web_url?: string;
      created_at?: string;
    };

/**
 * 第三方依赖（Java jar / .m2）——见 docs/java-m2依赖读取与反编译方案.md。
 *
 * 成本模型：上传只做「清单 + 类名索引」，**默认一个 jar 都不反编译**；
 * source_state 为 none 是常态，不是故障。要看某个依赖的源码，单独点它反编译。
 */
export type DepSourceState = "none" | "original" | "decompiled";

export interface TaskDependency {
  id: number;
  /** 规范坐标 groupId:artifactId:version（无 groupId 时是 artifact:version）。 */
  gav: string;
  group_id: string;
  artifact_id: string;
  version: string;
  classifier?: string;
  /** 坐标来源：pom.properties > repository-path > filename（后者是猜的）。 */
  gav_source: string;
  scope?: string;
  direct: boolean;
  size_bytes: number;
  class_count: number;
  package_count: number;
  multi_release: boolean;
  /** 不是合法 zip，无法反编译。 */
  corrupt: boolean;
  /** 没有 class 文件（本地库/平台包），反编译没有意义。 */
  native_heavy: boolean;
  source_state: DepSourceState;
  /** 已就绪源码的任务相对路径（deps/src/...），source_state=none 时为空。 */
  source_path?: string;
  source_files: number;
  source_bytes: number;
  decompiler?: string;
  error?: string;
  top_packages?: string[];
  /** 后端判定「请求反编译」是否有意义。 */
  can_materialize: boolean;
  materialized_at?: string;
}

export interface TaskDependencyList {
  task_id: string;
  deps: TaskDependency[];
  /** 当前反编译能力，如 "cfr (java 11)" 或 "none (未找到 java…)"。 */
  engine: string;
  /** 无 JRE/反编译器时为 false：清单与类名索引仍然可用。 */
  decompile_available: boolean;
  /** 类名索引总条数（可检索的类有多少）。 */
  total_classes: number;
  /** 已有可读源码的依赖个数。 */
  materialized: number;
  /** 已配置的本地 Maven 仓库路径（如 /root/.m2/repository）；空字符串表示未配置。 */
  local_repo: string;
  /** 本地仓库可用（已配置且目录存在）时为 true。 */
  local_repo_available: boolean;
}

/** 反编译一个依赖后的返回。 */
export interface DepMaterializeResult {
  dependency: TaskDependency;
  from_cache: boolean;
  files: number;
  bytes: number;
  engine: string;
  attempts?: string[];
  duration_ms: number;
}

/**
 * 从服务器本地 Maven 仓库（~/.m2/repository）导入时，单个坐标的处理结果。
 * 这是**逐条**结果，前端据此把「没拉进来的」列出来给用户改坐标重试。
 */
export interface TaskDepsImportEntry {
  gav: string;
  /** imported=本次从本地仓库拉入; already=任务里已有; not_found=本地仓库没有该坐标;
   *  invalid=坐标不合法; unresolved_version=pom 里版本是 ${...} 之类无法解析; error=其它失败 */
  status: "imported" | "already" | "not_found" | "invalid" | "unresolved_version" | "error";
  jar_path?: string;
  /** 同时拿到了原始 -sources.jar（零反编译成本，优先于反编译） */
  sources?: boolean;
  scope?: string;
  error?: string;
}

/** 本地仓库导入的汇总结果（POST /api/tasks/{id}/deps/import）。 */
export interface TaskDepsImportResult {
  imported: number;
  already_present: number;
  not_found: number;
  skipped: number;
  jars: number;
  dependencies: number;
  indexed_class: number;
  engine: string;
  local_repo: string;
  /** 本次扫描到的 pom.xml 个数（scan_source=false 时为 0） */
  scanned_poms: number;
  results: TaskDepsImportEntry[];
  notes?: string[];
}

/**
 * 静态扫描（Semgrep）的一次运行状态。
 *
 * 只存"状态与规模"，线索本身在 `sourceref/index/leads.txt`——Agent 读的就是那一份。
 * 因此 `total > leads` 时说明清单被截断，界面必须显式说出来，否则「400 条」会被
 * 误读成「代码里就这些」。
 */
export type ScanStatus = "running" | "ok" | "failed" | "unavailable" | "skipped";

export interface SemgrepRun {
  task_id: number;
  engine: string;
  status: ScanStatus;
  /** 实际写入 leads.txt 的条数 */
  leads: number;
  /** 截断前的命中总数 */
  total: number;
  /** 扫描到的文件数；-1 表示未知（缺失） */
  files: number;
  errors: number;
  engine_version: string;
  rules_hash: string;
  /** 非 ok 状态下的原因（未安装 / 失败 / 跳过的理由） */
  detail?: string;
  started_at?: string;
  finished_at?: string;
  updated_at?: string;
}

/** 一条静态扫描线索。`hint` 是"怎么否掉它"，不是漏洞描述。 */
export interface ScanLead {
  /** 规范 key：`rule@path:line`；旧后端缺省时前端按同格式拼接 */
  key?: string;
  rule: string;
  severity: "ERROR" | "WARNING" | "INFO" | string;
  path: string;
  line: number;
  sink?: string;
  confidence?: string;
  message?: string;
  hint?: string;
}

/** 一条线索的处置结果（来自处置台账）。 */
export interface ScanLeadDisposition {
  key: string;
  status: "confirmed" | "refuted";
  finding_id?: number;
}

/** 线索处置统计：已处置总数 + 各严重度未处置数。 */
export interface ScanLeadStats {
  disposed: number;
  unseen_error: number;
  unseen_warning: number;
  unseen_info: number;
}

/** GET /api/tasks/{id}/leads */
export interface TaskLeads {
  run?: SemgrepRun | null;
  leads: ScanLead[];
  /** total > leads：清单不全，只保留了按严重度排序的前 N 条 */
  truncated: boolean;
  /** 相对任务目录的线索文件路径，如 sourceref/index/leads.txt */
  leads_path?: string;
  engine: string;
  /** 当前配置的 semgrep 可执行文件是否可用；未配置时恒为 false */
  available: boolean;
  /**
   * 是否已显式配置可执行文件且未被关闭。Semgrep 不随包分发、不会隐式搜索 PATH：
   * false 表示静态扫描未启用，界面应提示如何启用，而不是承诺"有源码后会自动扫一次"。
   */
  configured?: boolean;
  /** running 记录已不可能还有扫描进程在跑（平台重启/远超预算），重扫入口此时应可用 */
  stale?: boolean;
  /** 配置里关闭了静态扫描，不会再自动扫，重扫也会被拒绝 */
  disabled?: boolean;
  /** 当前生效规则集 hash 与扫描时的 run.rules_hash 不一致（规则已变更，线索可能过期） */
  rules_stale?: boolean;
  /** 静态扫描配置无效时的固定中文错误文案；此时 configured=true、available=false，仍返回磁盘线索/run */
  config_error?: string;
  /** 读扫描状态失败（DB 层）。此时 run 为空，界面必须说"读取失败"而不是"尚未扫描" */
  run_error?: string;
  /**
   * 读取线索文件失败（leads.txt 读取失败，或 run.total>0 但文件缺失，不限 status=="ok"）。
   * 存在时必须显示"读取线索失败/线索文件缺失"，不能伪装成"没有命中任何规则"。
   */
  leads_error?: string;
  /** 每条线索的处置状态（confirmed/refuted），按 key 对应 */
  dispositions?: ScanLeadDisposition[];
  /** 处置统计（已处置 + 各严重度未处置） */
  stats?: ScanLeadStats;
  /** 读取处置台账失败时的固定中文提示 */
  dispositions_error?: string;
}
