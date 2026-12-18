# semgrep/ —— 审计线索规则包

这个目录不是"接一个 SAST 工具"，是**给 `srcindex` 换一个高保真的实现**。
它产出的东西和 `source/index/sinks.txt` 是同一种东西：**带 file:line 的候选面**，
不是漏洞。消费方是 LLM Agent，不是 CI 门禁。

---

## 0. 目标函数和 Semgrep Registry 相反

| | Registry 规则（`p/default` 等） | 本目录规则 |
| --- | --- | --- |
| 服务对象 | 阻断 PR 合入 | 给人工/Agent 提供线索 |
| 优化目标 | 低误报 | **高召回** |
| 漏报代价 | 一次补丁 | 整条数据流没人看过 |
| 误报代价 | 开发抱怨 | Agent 一次 `Read`（可承受） |

所以**不要**直接 `--config=p/default`。那套规则为了在 CI 里活下来，模式窄到几乎只认教科书写法，
对真实业务代码的召回极低；同时它报出的东西 90% 是审计计划里根本不关心的问题（风格、加密算法选型、
日志打印敏感字段）。

还有两个不能忽略的理由：

1. **授权**：Registry 规则是 Semgrep Rules License v1.0（internal use only），不能随商业产品分发。
   本目录的规则是自己写的，可以随便打包。
2. **可复算**：Registry 规则随时更新，同一个仓库两次审计的结论就没法对账了。

---

## 1. 三条硬约束

| # | 约束 | 原因 |
| --- | --- | --- |
| 1 | `--metrics=off` 写死在 runner 里 | Semgrep 默认上报匿名使用数据。平台的红线是"审计运行期零出站"，这条没有讨论空间 |
| 2 | 只允许 `--config <本地目录>`，禁止 `p/xxx` | 审计环境常离线；且 `p/xxx` 会把规则拉取变成一次不可控的网络行为 |
| 3 | `engine_version + rules_dir_hash` 写进任务元数据 | 否则"可复算"这句话不成立 |

第 3 条最容易漏。规则改一行，同一个仓库的 lead 集合就变了，复核结论随之对不上。
把 hash 落库，至少能回答"这次审计用的是哪版规则"。

---

## 2. 和 `srcindex` 的分工：不能并存两套

| 能力 | srcindex（正则） | Semgrep | 谁负责 |
| --- | --- | --- | --- |
| routes 清单 | 够用（注册语句基本单行） | 更强但没必要 | **srcindex 保留** |
| auth 标记 | 够用 | 一般 | **srcindex 保留** |
| sinks 清单 | 只到行级，多行调用漏，无法判断可控性 | 结构化 + 单函数污点 | **Semgrep 接管** |
| 单函数污点 | 无 | 有 | **Semgrep 接管** |
| 多函数/跨文件污点 | 无 | **CE 版没有**（付费 Semgrep Code 才有） | **LLM Agent** |
| 硬编码凭证 | 无 | 有 | **Semgrep 接管** |
| 越权 / 业务逻辑 | 无 | 无 | **LLM Agent** |

两条推论：

- **同一份代码不能同时产出两套等价坐标。** 那会让 Agent 对同一处代码验证两次，
  token 直接翻倍，而且两套坐标对不上时它会怀疑自己的结论。
  **当前实现走的是「声明优先级」而不是「互斥生产」**：`srcindex` 仍会产 `sinks.txt`
  （它不感知 Semgrep 是否成功，也不该感知——那会把它从纯函数变成依赖编排的组件），
  两表重叠时以 `leads.txt` 为准，这条规则写死在 `INDEX.md` 的标记块里，由 Agent 遵守。
  代价是重叠的那几行在 `sinks.txt` 里仍然存在；收益是 `srcindex` 保持无状态、扫描失败时
  仍然有一份完整的 regex sink 兜底。**真要互斥，得让 runner 把「本次覆盖了哪些语言」
  传给索引层，那是下一步的事，不是现在。**
- **别在规则里写跨文件假设。** 写不出来 —— CE 的 taint 出不了函数边界。
  跨文件的部分本来就是这个平台 LLM Agent 的活，规则硬凑只会制造误报。

---

## 3. 规则写作契约

**id 命名**：`audit.<语言>.<类别>`。不要占用 Registry 的 id 空间，方便将来混用和统计。

**metadata 必填字段**：

```yaml
metadata:
  category: security        # 固定
  subcategory: sqli         # 决定 leads.txt 的分组列
  confidence: MEDIUM        # HIGH / MEDIUM / LOW，进排序权重
  impact: 数据库数据泄露      # 给人看的
  audit-hint: >-            # 给 agent 看的：怎么判误报
    确认 $SQL 的拼接来源是否为 @RequestParam……若走 PreparedStatement 绑定则判为误报。
```

`audit-hint` 是这个规则包里最重要的字段。它**不是**漏洞描述，是**误报判定指引**。
agent 拿到 lead 时最想知道的是"我该看什么才能否掉它"。写成"这是一个 SQL 注入"没有任何价值 ——
它从规则名就能知道。

**必须配测试文件**：`audit-java.yml` ↔ `audit-java.java`，用 `ruleid:` / `ok:` 标注。
没有测试的规则会在第一次改 cluster 参数时静默失效。

⚠️ 标注写在**被测行的上一行**，不是行尾。写成行尾会让标注错位一行，
表现为 `missed lines: [n+1], incorrect lines: [n]` —— 我第一次就踩了这个坑。

⚠️ **源模式不要写成 `$X.Query(...)` 这种"半截调用形状"。** 它会同时命中 sink
`$DB.query(...)`，于是**调用本身成了污染源**，它的所有子树（包括占位符字符串）
都被判为受污染 —— 用 `?` 占位符的安全写法照样报，而且是每条查询都报。
这条坑在 Go 和 JS/TS 上都复现过（`db.Query`、`db.query`），修法是：源只取
**请求对象上的属性**（`req.query.x`、`$R.FormValue(...)`），不取任何与 sink 同形的调用；
gin 的 `c.Query` 因此让位，改收 `c.GetQuery / c.DefaultQuery / c.QueryArray`，并在
`audit-hint` 里写明要人工看。

同型坑在 PHP 上又踩了一次：把 `file_get_contents("php://input")` 写成源，而路径
规则的 sink 里就有 `file_get_contents` —— 即使 sink 用了 `focus-metavariable`，
那一行依然自命中（`--test` 报 `incorrect lines`）。所以判据要收紧成：**源不能与
任何 sink 同形，哪怕参数是常量字符串**。`php://input` 这类"读取原始请求体"的入口
只能靠 `audit-hint` 提醒 agent 去看，不能进源列表。

即便源和 sink 形状不冲突，多参数 sink 也一定要 `focus-metavariable` 到真正危险的那个参数
（`http.Post($SINK, ...)` 的 URL、`db.Query($SINK, ...)` 的语句文本）。否则"值放在第二个
参数"这种安全写法会因为别的参数被污染而误报。

**禁止项**：
- `pattern-inside` 套超过两层（可读性崩塌，且极易在语法变体上漏匹配）
- 任何需要读第二个文件才能判断的模式
- 输出不带 file:line 的内容（Agent 没法跳转验证的线索等于噪音）

---

## 4. Runner 参数

```bash
semgrep scan \
  --config semgrep/rules \
  --json --output "$OUT/leads.json" \
  --metrics=off \
  --disable-version-check \
  --no-rewrite-rule-ids \
  --disable-nosem \
  --timeout 150 \
  --timeout-threshold 3 \
  --max-target-bytes 2000000 \
  --jobs 4 \
  --exclude node_modules --exclude vendor --exclude .git --exclude dist \
  --quiet
```

| 参数 | 为什么 |
| --- | --- |
| `--metrics=off` | 零出站红线 |
| `--disable-version-check` | 否则每次跑都尝试联网查新版本 |
| `--no-rewrite-rule-ids` | 默认会改写我们的 id，导致 leads 里对不上规则文件 |
| `--disable-nosem` | `// nosemgrep` 是被审代码自己签发的免死金牌。默认生效意味着仓库用一行注释就能删掉自己的线索；更常见的是从别人 CI 里继承下来的注释，非恶意也会漏。与 `.semgrepignore` 同一类问题——那个只能告警（不动证据树），这个能直接关掉 |
| `--timeout-threshold 3` | 允许 3 个文件超时；第 4 个就整体失败，避免"扫了一半说成功" |
| `--timeout 150` | 单文件上限由「总预算/(threshold+1)」推导（默认 600s/4）。写死 300 时 3 个超时文件就吃掉 900s，超过 600s 总预算，扫描会被外层 context 掐死且拿不到任何结果 |
| `--max-target-bytes` | 压缩包/产物文件会让解析器吃满内存 |
| `--jobs 4` | 任务并发跑时留余量，别把机器打满 |

`--config` 之外的联网开关（`--config p/...`、`semgrep ci`）一律不用。

## 4.1 平台内怎么接的（已落地）

这个目录同时是一个 Go 包（`github.com/Autumn-27/artex/semgrep`），`//go:embed rules/*.yml`
把默认规则打进二进制，单文件分发（`artex.exe`）开箱即有内置规则；同时支持在配置里指向用户自己的规则目录，运行时直接读取、不用重新编译。

| 位置 | 作用 |
| --- | --- |
| `semgrep/semgrep.go` | 类型、`Options`、显式配置的可执行文件解析（不自动发现引擎）、内置规则释放到 `<data>/cache/semgrep/<hash>/`、自定义规则目录校验与 hash（`InspectRulesDir`） |
| `semgrep/run.go` | 调 CLI + 解析 JSON + 排序去重 + 截断 |
| `semgrep/write.go` | 写 `sourceref/index/leads.txt`、给 `INDEX.md` 打标记块、回读 |
| `server/semgrep_leads.go` | 系统设置页的 `semgrep_bin` / `semgrep_rules_dir` 覆盖、规则来源选择（自定义目录优先，否则内置）、异步调度（单飞锁 / 超时 / 失败降级）、扫描状态落库、两个 API |
| `db/semgrep.go` + `task_semgrep_runs` | 只存「状态与规模」，线索本身留在文件里 |
| 前端 `扫描线索` Tab | 状态条 + 严重度筛选 + 逐条展开「怎么否掉它」 |

### 引擎不随包分发（需自行安装并显式配置）

Semgrep 引擎**不随发行包分发**（与 OWASP Noir 一致）：发布 zip 里只有 artex 本体等原有资源，
没有 CPython / semgrep；规则包仍 `go:embed` 在二进制里。用户需要这项能力时自行安装 Semgrep，例如：

```bash
pip install semgrep      # 或 pipx install semgrep
semgrep --version
```

然后必须**显式配置**才会启用，三处任选其一（后者可被前者覆盖）：

- 「系统设置 → 静态扫描线索 · Semgrep」填写可执行文件（存 DB 的 `semgrep_bin`，留空则回落到下面两项）；
- `config.json` 的 `semgrep.bin`；
- 环境变量 `ARTEX_SEMGREP_BIN`。

可填：可执行文件本身、包含 `semgrep.exe` / `semgrep` 的目录、虚拟环境根目录（平台会找 `Scripts/` 或
`bin/`），或已装进 PATH 时的命令名 `semgrep`。`bin` 留空 = 关闭：`ResolveRunner` 不会隐式搜索 PATH，
也不会再去可执行文件旁找 `semgrep/` 目录；只有显式配置的命令名才会查 PATH。配置了但路径不存在、
或目录里没有可执行文件时报 `unavailable`，不会降级到其它引擎。`disabled: true` / `ARTEX_SEMGREP=off`
是优先级最高的关闭开关（高于系统设置页的覆盖值）。

- `ResolveRunner` 返回的就是用户自装的普通 CLI 可执行文件，不再有内置解释器与引导参数。
- `childEnv` 仍强制 `PYTHONSAFEPATH=1`：semgrep 通常是 Python 控制台脚本，而扫描的 cwd 正是被审计
  源码根；同时清除继承的 `PYTHONHOME` / `PYTHONPATH`，防止上传包里的 `json.py` / `subprocess.py`
  顶替标准库或在扫描进程里执行（该进程继承平台环境，含 DB DSN）。
- Windows 上 pip 安装的通常是 `<Python 或 venv>\Scripts\semgrep.exe`；Linux / macOS 通常是
  `bin/semgrep` 或 `/usr/local/bin/semgrep`。
- 引擎自带 `semgrep-core`；超时时仍由 `cmd.Cancel` 杀整棵进程树（Windows `taskkill /T`）并设
  `cmd.WaitDelay`，避免留下孤儿进程。
- CI 的 `checks` job 仍单独安装钉死版本的 semgrep（1.157.0）做 `--validate` / `--test`；发布包校验
  则断言 zip 里**不含** `semgrep/` 运行时目录。

### 规则：默认内置，也可以用自己的规则目录（改完无需重编译）

规则来源按下面的优先级决定，和引擎可执行文件相互独立：

1. 「系统设置 → 静态扫描线索 · Semgrep」里的规则目录（存 DB 的 `semgrep_rules_dir`，留空则回落）；
2. 环境变量 `ARTEX_SEMGREP_RULES_DIR`；
3. `config.json` 的 `semgrep.rules_dir`；
4. 以上都为空 → **使用程序内置规则包**（显式 `disabled: true` / `ARTEX_SEMGREP=off` 则整个功能关闭，优先级最高）。

`rules_dir` 留空 = 走内置规则：`PrepareRules()` 把 `rules/*.yml` 释放到 `<data>/cache/semgrep/<rules_hash>/` 并传给 `--config`。配置了非空 `rules_dir` = **只用该目录的规则**，不再加载内置规则包；目录（含子目录）下的 `.yml` / `.yaml` 文件会被递归读取，其它文件忽略。想在内置规则上增改，可以先把 `semgrep/rules/*.yml` 拷到自己的目录再编辑。

- 自定义目录在**每次扫描时原地重新读取**（不拷贝、不嵌入二进制、不缓存副本），并重新计算规则 hash。编辑、新增、删除规则文件后，下一次上传 / 任务启动 / 手动「重新扫描」即生效，不用重新编译二进制、不用重启服务、也不用清缓存目录。
- 规则 hash 会记录到 `task_semgrep_runs.rules_hash` 与 `INDEX.md`；`semgrepLeadsReusable()` 比较的是“当前生效规则集”的 hash（自定义目录取 `InspectRulesDir` 的摘要，未配置取内置 `RulesHash()`）。因此改了规则文件后，旧任务不会拿新规则 hash 去复用旧规则产出的 `leads.txt`。
- 自定义目录在服务端被归一化为绝对路径（相对路径按服务工作目录解析）；`Run` 也会把 `--config` 路径转绝对，因为子进程的 cwd 是被审计源码根。
- 目录校验是严格的：空白 = 使用内置规则；非空但不存在、不是目录、或没有任何 `.yml` / `.yaml` 文件时，扫描记 `failed` 并把原因写进 `detail` / `INDEX.md` 失败块，**绝不静默回退内置规则**（否则扫出来的不是用户要的规则集）。规则 YAML 语法错误由 semgrep 进程报错，同样记 `failed`。
- 系统设置页保存 `semgrep_rules_dir` 时会先在服务端用 `InspectRulesDir` 校验，不合法直接 400；清空则回落 `config.json` / 环境变量，两边都空时用内置规则。

> 不要通过手工编辑 `<data>/cache/semgrep/<hash>/` 来“自定义规则”：那是内置规则的释放缓存，目录名由内置规则内容决定，改了也不会重算 hash，且不属于配置入口。自定义规则请用 `rules_dir`。

**接入点与 `srcindex` 完全一致**：源码上传完成时（`task_upload.go`）与任务启动时
（`goals.go` 的 `launchTask`）各触发一次，异步、幂等（`semgrepInflight` 单飞）。启动那次
先问 `semgrepLeadsReusable`：已有 `ok` 记录、规则 hash 未变、`leads.txt` 还在，就直接复用
——否则默认 web 流程（先建任务、用户再点开启）会把同一棵树完整扫两遍。重扫按钮与重新上传
源码都不走这条短路。扫描在 Agent 启动前**发起**、在平台进程内跑，但它**是异步的**：大仓库
通常要几分钟，所以 planner 第一轮读 `sourceref/INDEX.md` 时不一定已经有「静态扫描线索」
那一节——提示词里因此是条件式引用而不是硬性要求。上传时就扫好的任务命中率明显更高
（`auto_start` 的任务常常整场都拿不到 leads）。**Agent 的工具面一行没变**：它仍然只有 7 个
本地文件工具，只是多了一份 `sourceref/index/leads.txt` 可读。

**覆盖面是会被仓库自己收窄的**（这一点最容易骗到人）：semgrep CE 会自动读取源码根下的
`.semgrepignore`；源码树里若有 `.git`，它还会只扫 git 跟踪的文件（`.gitignore` 因此生效）。
两种情况都可能得到 `files=0 / results=0 / exit 0`，而 `--include` 覆盖不了它们，JSON 里
也没有 skipped 字段可读（1.189.0 实测）。所以 `Run` 在扫描结束后直接看盘（`scanSurfaceWarnings`），
把命中的情况写进 `detail`、`INDEX.md` 的标记块和界面上的黄色告警行，但要**如实上报、绝不改动**
——`source/` 是不可变证据，删掉仓库自带的 ignore 文件就是篡改证据。

**两层并发闸**：`semgrepInflight`（per-task）只防同一任务重复起扫；`semgrepGate`
（全局，容量 `semgrep.concurrency`，默认 2）限制同时跑几个扫描。少了后者，十个任务一起上传
就是十个进程 × 各自 `--jobs`，而扫描是 goroutine、请求早已返回，没有任何东西会拦它。
排队发生在 goroutine 内部（不能阻塞 HTTP 请求），`running` 状态在**入队前**就写入，
否则「排队中」和「没扫过」在界面上无法区分。

**状态机**（`task_semgrep_runs.status`）：

| 状态 | 含义 | 对任务的影响 |
| --- | --- | --- |
| `running` | 扫描中。进程崩溃/重启会把它永远留在这个状态（扫描是 goroutine）：启动时 `RecoverSemgrepRuns` 会把它复位成 `failed`，界面另外按「超时预算×2+5min」把它判为"可能已中断"并放开重扫 | 无 |
| `ok` | 完成，产出线索（可能为空）。`detail` 只在「覆盖面可能被收窄」时写告警 | 无 |
| `failed` | 跑了但失败（含配置了自定义规则目录却不可用 / 规则语法错误），`detail` 写原因；同时把 `INDEX.md` 的线索块改写成「本次扫描未成功 + 原因」，避免 Agent 把上一次的计数当本次结果 | 无 |
| `unavailable` | 已配置的 semgrep 可执行文件当前不可用（路径失效 / 目录里没有可执行文件）—— **配置状态，不是失败**；`bin` 留空是未启用，不写状态行 | 无 |
| `skipped` | 没源码目录，或区间模式没有完整源码树 | 无 |

配置（`config.json` 的 `semgrep` 段，或环境变量）：

```json
"semgrep": { "disabled": false, "bin": "/usr/local/bin/semgrep", "rules_dir": "", "timeout_seconds": 600, "max_leads": 400, "jobs": 4, "concurrency": 2 }
```

`ARTEX_SEMGREP=off` / `ARTEX_SEMGREP_BIN` / `ARTEX_SEMGREP_RULES_DIR` / `ARTEX_SEMGREP_TIMEOUT` /
`ARTEX_SEMGREP_MAX_LEADS` / `ARTEX_SEMGREP_JOBS` / `ARTEX_SEMGREP_CONCURRENCY`
优先于配置文件；系统设置页的 `semgrep_bin` / `semgrep_rules_dir` 非空时分别覆盖 `bin` / `rules_dir`，但 `disabled: true` /
`ARTEX_SEMGREP=off` 始终关闭并清空两者。`bin` 留空即不启用：不扫描、不写状态行，重扫接口返回 409；规则目录留空则使用内置规则包。
`concurrency` 改完要重启才生效（channel 容量不可变），这是刻意的：热改会需要排空在跑的扫描。

API：`GET /api/tasks/{id}/leads`（状态 + 线索，线索以磁盘为准）、
`POST /api/tasks/{id}/leads/rescan`（202，异步重扫）。

### 几个不显眼但必须这样的实现细节

| 细节 | 为什么 |
| --- | --- |
| 内置规则释放用 `MkdirTemp` + `Rename` 落到 `<hash>/` | 两个任务同时首扫会同时写同一个目录；semgrep 读到半写的 yml **只报一条 rule error，不失败**，那条规则就静默失效了。rename 输掉竞争说明对手的副本已完整，正好复用。自定义规则目录不复制、直接每次扫描读取 |
| `oneLine` / `detail` 按 **rune** 截断，`tail` 按字节并回退到 rune 边界 | 规则说明和错误信息是中文。按**字节**切一次就有 2/3 概率切在字中间 → `leads.txt` 与 JSON 里出现 U+FFFD；`detail` 带非法 UTF-8 进 PG 会直接让 UPDATE 报 `invalid byte sequence`，扫描终态永远写不进去。`oneLine` 的预算单位必须是 rune：audit-php 的 hint 是 250 字 / 470 字节，按 400 字节切正好切掉「已过 intval / 白名单的判误报」这句判误报结论 |
| 超时用 `cmd.Cancel` 杀进程组（Windows 走 `taskkill /T`）+ `cmd.WaitDelay` | 扫描是 `python -c` 起的 pysemgrep，它会再 fork `semgrep-core`。`exec.CommandContext` 默认只 kill 直接子进程，孤儿 `semgrep-core` 会继续烧 CPU，并在 Windows 上一直持有源码目录句柄，让任务删除/归档的 `RemoveAll` 报"being used by another process" |
| `childEnv` 先**删掉**继承来的同名变量再追加 | `execve` 的 envp 是数组，追加不会覆盖；glibc 的 `getenv` 返回**第一个**。宿主机自己设了 `SEMGREP_SEND_METRICS=1` 时，我们的 `off` 会静默失效 |
| `INDEX.md` 不存在时 `PatchIndexMD` 返回 `ErrNoIndex` 并记日志 | 线索在盘上、但没人指路 = 没人读。静默跳过会让「srcindex 建索引失败」变成看不见的降级 |
| `.env` / `.env.*` 作为额外 target 显式传给 CLI（`hiddenEnvTargets`） | Semgrep 跳过所有点文件且 1.189 没有 `--hidden`，只扫目录时 `.env` 里的明文口令永远是 `0 findings`；模板文件（`.env.example` 等）不传，规则路径过滤也排除它们。测试：`TestRunScansHiddenEnv` |
| 提示词里 leads.txt 是**条件式**提到的 | 扫描是任务启动后异步跑的。`INDEX.md` 里有「静态扫描线索」一节 ⟺ leads.txt 已生成；没有就别去读它。该节写着「本次扫描未成功」时，leads.txt 是上一次的结果 —— 仍可参考，但不代表当前代码 |

---

## 5. 评估闭环（这才是"补齐能力"的核心）

```bash
semgrep --test semgrep/rules      # 规则自测，进构建前检查
```

基线评估 —— 拿 `data/` 里的历史任务仓库跑一遍，人工标 precision：

| 单条规则 precision | 处置 |
| --- | --- |
| ≥ 70% | 可留 `severity: ERROR` |
| 30% – 70% | 留 `WARNING`，靠 `audit-hint` 让 agent 过滤 |
| < 30% | 降 `INFO` 或直接删。**它在偷 agent 的预算** |

数量红线：**单个仓库的 lead 数 > 500 就该收规则，不是加规则。**
超出部分不会被 agent 读完，只会挤掉真正的探索。

---

## 6. 成本模型

每条 lead 的验证成本 ≈ 1 次 `Read` + 1 次推理 ≈ **2–4k token**。

- 500 条 → 约 1.5M token，足够把一次 agent 会话的上下文翻两遍
- 1500 条 → 大概率整场审计变成"验证扫描器"，而不是"理解系统"

所以规则集的目标不是"多覆盖几个 CWE"，是**每一条都值得 agent 花一次 Read**。
这也是为什么本目录只有 60 条规则而不是 300 条。

---

## 7. 现状

| 文件 | 规则 | 覆盖 |
| --- | --- | --- |
| `audit-java.yml` | 18 | SQL 拼接（JDBC / JdbcTemplate）、MyBatis `${}`（XML 与注解）、命令执行、反序列化（ObjectInputStream / XStream / fastjson）、Jackson 多态、XMLDecoder、SnakeYAML、XXE、SpEL/OGNL、SSRF、路径穿越、JNDI、模板注入、LDAP 注入、开放重定向、Spring permitAll、CORS 通配 |
| `audit-python.yml` | 9 | 命令执行（含 shell=True 收紧）、反序列化（pickle / dill / marshal / yaml）、SQL、SSRF、路径穿越、SSTI、XXE、开放重定向、调试模式 |
| `audit-php.yml` | 11 | 命令执行、SQL、文件包含、路径穿越、SSRF、反序列化、上传未校验、XXE、模板注入、开放重定向、变量覆盖 |
| `audit-go.yml` | 7 | 命令执行、SQL 语句文本、路径穿越、SSRF、zip-slip、`template.HTML` XSS、开放重定向 |
| `audit-js.yml` | 9 | 命令执行与 `eval`、SQL 语句文本、路径穿越、SSRF、XSS、开放重定向、NoSQL 注入、原型链污染、SSTI |
| `audit-generic.yml` | 6 | 硬编码凭证（引号值）、配置文件未加引号凭证（.yml/.properties/.ini/.conf/.env）、私钥块、AWS Access Key ID、厂商前缀令牌（ghp_ / glpat- / xox / sk_live_ / AIza 等）、带凭据的连接串 |

请求源的覆盖是召回的下限：Python 同时覆盖 Flask（`args/form/json/headers/cookies/files`）
与 Django/DRF（`GET/POST/META/body/data/query_params`）；Java 覆盖 `getParameter/
getHeader/getQueryString/getInputStream/getReader` 与 `@RequestParam/@PathVariable/
@RequestHeader/@CookieValue/@RequestBody` 以及 `MultipartFile#getOriginalFilename`；
Go 覆盖 `r.URL.Query()` / `r.PostForm` / `r.MultipartForm` / `r.FormFile` 与 gin 的
`c.Query/GetQuery/QueryParam/QueryArray/GetRawData`；PHP 覆盖 `$_GET/$_POST/$_REQUEST/
$_COOKIE/$_FILES/$_SERVER`；JS 同时取属性（`req.query.x`）与整个请求对象（`req.query`，
解构 `const { x } = req.query` 靠后者）。

Java 注解参数必须写成 `pattern-inside` 落在方法签名 + `pattern: $V` 的形式：单独把
`@RequestParam $T $V` 当 pattern 永远匹配不到（2026-12-16 实测 0 命中，见 §8）。
gin 的 `c.Query(...)` 用 `pattern-inside` 把 `$C` 绑定在 `*gin.Context` 形参上，否则
无约束的 `$C.Query(...)` 会把 `db.Query(sql)` 一起当源。Kotlin 的注解形参（`fun f(@RequestParam x: String)`）
目前仍不覆盖——同一个 rule 里塞 Kotlin 语法会让 Java 侧整条规则解析失败，只能拆独立规则再做。

**有意不做的**（会稀释 lead 预算，交给 agent 或其它层）：

- PHP 反射型 XSS（`echo $_GET[...]`）——同一仓库能出上千条，`srcindex` + agent
  的 sink 清单已经覆盖这条数据流。
- Java zip-slip、弱加密（MD5/DES）——前者形状依赖 `ZipEntry` 类型信息，后者是
  合规项而非可利用线索。
- 反序列化 gadget chain、跨文件污点：CE 版出不了函数边界，按第 2 节的分工本来就该
  交给 agent。

---

## 8. 验证记录（2026-12-12，Semgrep 1.189.0）

```
semgrep --test semgrep/rules          → 6/6 单元测试通过
semgrep scan --config semgrep/rules   → 对 4 个样例文件命中 11 条，errors: []
```

命中分布与预期一致，sanitizer 生效（`Integer.parseInt` 与 `shlex.quote` 的两处均被正确排除）：

| 规则 | 命中 |
| --- | --- |
| `audit.generic.hardcoded-secret` | 2 |
| `audit.php.request-to-sink` | 2 |
| `audit.python.command-taint` | 2 |
| `audit.java.sql-concat-taint` | 1 |
| `audit.java.spring-permit-all` | 1 |
| `audit.java.cors-wildcard` | 1 |
| `audit.php.upload-unrestricted` | 1 |
| `audit.python.debug-enabled` | 1 |

### 2026-12-13 补 12 条规则后的复验（Semgrep 1.189.0，Windows）

```
semgrep --test semgrep/rules                    → 26/26 单元测试通过
semgrep scan --config semgrep/rules semgrep/rules → 39 条命中，errors: []
semgrep scan --config semgrep/rules server agent srcindex web/src
                                                → 328 个文件命中 7 条，0 条规则错误
```

- 夹具扫描的 39 条全部落在 `ruleid:` 标注行上，sanitizer 与 `pattern-not`（常量
  JNDI 名、`AKIA...EXAMPLE`、`BEGIN CERTIFICATE`）都按预期排除。
- 仓库自身扫描的 2 条 error 是 semgrep TS 解析器的 `PartialParsing`
  （`exploration-graph.tsx` / `api.ts`），不是规则问题。
- 新增规则在真实代码上的噪音：`web/src` 下 XSS/重定向规则 0 条（React 代码里没有
  `req.query` 这类源），Go 的 6 条是既有 file/SSRF 规则对本平台自身文件读的命中。

### 2026-12-13 P0/P1 重构后的复验（Semgrep 1.189.0 + 1.157.0，Windows）

这一轮做了两类改动：P0 是结构修复（拆合类规则、拆 PHP 大规则、收紧 subprocess、
补请求源），P1 是按语言补高价值规则。规则数 26 → 57。

```
semgrep --test semgrep/rules                     → 57/57 单元测试通过
                                                 （1.189.0 与 CI 校验用的 1.157.0 各跑一遍）
semgrep scan --config semgrep/rules server agent srcindex web/src
                                                 → 13 条命中，errors: 2（既有 TS PartialParsing）
```

- 13 条 `audit.go.path-traversal-taint` 全部落在平台自身的 `os.MkdirAll / os.RemoveAll /
  os.OpenFile`（`workspace.go` / `server_mgmt.go` / `chatupload.go`），参数是请求路径段 ——
  这是把"写入/建目录/删除"补进 sink 后的预期增量，不是误报；判掉只需各自的前缀校验。
- 另有 1 条 `audit.generic.hardcoded-secret` 在 `web/src/lib/mock/handler.ts`
  （`token: "mock-demo"`），已把 `mock` 加入占位符排除表，复扫后消失。
- P0 里最值得记的是 `audit-python.command-taint` 的收紧：原先 `subprocess.run/Popen/call`
  作为无差别 sink，`shell=False` + 列表参数的写法也报；现在只认 `shell=True` 与
  `os.system/getoutput` 这类自带 shell 的接口，列表写法交给 `os.system` 之外的规则。
- 拆规则不是审美问题：`audit.php.request-to-sink` 把 22 个 sink 全标 `injection`，
  `leads.txt` 的 subcategory 列对 PHP 完全失去排序能力；拆成 rce / sqli / lfi /
  path-traversal / ssrf / deserialization 六条后，每条 hint 才能写到"怎么验证"。

### Windows 上的一个坑

`semgrep` 每次初始化都会用 `mkstemp + rename` 重写 `~/.semgrep/settings.yml`。
连续跑多个 config 时（`--test` 内部就是每配置一个子进程），Windows 上会撞成：

```
PermissionError: [Errno 13] Permission denied: ...\.semgrep\settings.yml
```

这不是规则的问题。绕法是给每次运行一个独立的设置文件：

```bash
export SEMGREP_SETTINGS_FILE="$PWD/.semgrep-tmp/settings.yml"
export SEMGREP_SEND_METRICS=off
```

或者一次只测一个 config：

```bash
for f in semgrep/rules/*.yml; do semgrep --test "$f"; done
```

生产环境的 runner 不走 `--test`，只走 `semgrep scan`，不受影响。


### 2026-12-12 审计修复的三条缺陷（历史记录）

> 这些缺陷发生在「内置运行时随包分发」时期。该运行时后来已整体移除：引擎改为像 OWASP Noir 一样
> 由用户自行安装并显式配置后才启用（见 4.1），因此不再有 `Resolve()`、`-P -c` 引导脚本或
> `ARTEX_SEMGREP_SITE` 这些路径。仍适用的修复继续由回归测试钉住。

| 缺陷 | 表现 | 修复 |
| --- | --- | --- |
| 内置运行时的启动参数在服务端被丢掉 | `Resolve()` 只返回可执行文件路径，服务端把它当 `Bin` 传回 `Run`，`ResolveRunner` 于是把内置 CPython 当普通 semgrep 二进制启动 → `python.exe scan ...` → 退出码 2。发布包（`build.sh` 默认带运行时）每个任务都是 0 条线索 | 删掉 `Resolve()`，改为只返回 error 的 `Available()`——没有路径可回填，这个错误在类型上就写不出来。服务端改传 `cfg.Bin` |
| 相对数据目录下扫描必然失败 | `Run` 把 `srcRoot` 同时用作扫描目标和 `cmd.Dir`，相对路径于是叠加成 `srcRoot/srcRoot`，semgrep 报 `Invalid scanning root`（退出码 2）。`config.BaseDir()` 在 `go run` 下返回 `"."`，所以 **dev.sh 从来没扫出过东西** | `Run` 开头 `filepath.Abs(srcRoot)` |
| `// nosemgrep` 能压掉命中 | 被审代码一行注释即可删除自己的线索；从他人 CI 继承的注释非恶意也会漏 | 加 `--disable-nosem`（该 flag 自 semgrep 0.11.0 起存在） |

仍适用的两条有对应回归测试：`TestRunAcceptsRelativeSrcRoot`、`TestRunIgnoresNosemgrepComment`。
显式配置引擎的解析与启动链路由 `TestResolveRunnerRequiresExplicitConfiguration`、
`TestResolveRunnerAcceptsExplicitFileDirectoryAndCommand` 与 `TestConfiguredEngineEndToEnd` 覆盖。

> 实时集成测试（`integration_test.go`）只在显式设置 `SEMGREP_BIN=/path/to/semgrep` 时运行，
> 默认跳过；这与生产一致：PATH 上有没有 semgrep 都不构成启用依据。

### 2026-12-16 规则体检：用样本证伪后修的 7 处（Semgrep 1.189.0，Windows）

先写探针仓库（16 个真实写法文件）跑旧规则，26 条命中里漏掉的面暴露得很直接；修完再跑是 36 条：

| 缺陷 | 证据 | 修法 |
| --- | --- | --- |
| Java 五类 Spring 注解源全部失效 | `@RequestParam String x` / `@RequestParam("x")` / `@RequestParam(value="x")` / `@RequestHeader` / `@CookieValue` / `@RequestBody` 全部 0 命中——`@RequestParam $T $V` 当 pattern 永远匹配不到参数 | 改成 `pattern-inside: $RET $M(..., @RequestParam(...) $T $V, ...) { ... }` + `pattern: $V`；probe 9 处新增 6 处命中（`@RequestBody Map` 取 getter 也能穿透） |
| JS 解构源漏报 | `const { id } = req.query; db.query(...)` 0 命中 | 每条 JS 规则补整个请求对象源（`$REQ.query` 等）；`$REQ.query.$P` 只认属性访问，解构走不到 |
| Go gin `c.Query` 缺位 | 无约束 `$C.Query(...)` 会把 `db.Query(sql)` 当源，README 旧实现因此直接放弃 | `pattern-inside: func $F(..., $C *gin.Context, ...) { ... }` 绑定 `$C`（含带接收者方法）；SQL 规则靠 `focus-metavariable` + 绑定 `$DB` 的 `pattern-not` 避免 `c.Query("k")` 自命中 |
| PHP `$wpdb->get_results/get_var/get_row/get_col` 不在 SQL sink | WordPress 插件/主题的 SQL 基本全走这四个方法 | 补进 `audit.php.sql-taint` sink |
| Java JdbcTemplate 只认 `query`/`queryForObject` | `jdbc.queryForList(...)` 漏报；且 sink 没 focus 时第二参 tainted 也可能报 | 补 `queryForList/update/batchUpdate`，整组统一 `focus-metavariable: $SQL` |
| MyBatis `${}` 完全空白 | 企业 Java 的 SQL 注入口语不在 JDBC 字符串拼接，在映射 XML / `@Select` 的 `${}` | 新增 `audit.java.mybatis-dollar-xml`（限定 `<mapper>` 块）与 `-annotation`（只认四个 MyBatis 注解，不碰 `@Value("${...}")`） |
| 通用凭证只认带引号的值和窄键名 | `secret_key = "..."`、`client_secret`、`DB_PASS` 漏报；`.properties`/`.yml`/`.env` 里 `password: hunter2` 这种未加引号写法全部漏报；`.env` 隐藏文件根本不进扫描面 | 键名正则加 `secret_key|client_secret|pass|auth_token` 等并排除 `bypass`/`tokenizer`；新增 `audit.generic.hardcoded-secret-config`（只收配置扩展名，裸值）；runner 把 `.env`/`.env.*` 作为额外 target 显式传入 |
| 顺带发现 | `paths.exclude` 的 `*/mock/*` 不匹配嵌套路径，`**/mock/*` 才匹配；未给 mock 目录排除时自扫命中 `web/src/lib/mock/data.ts` 的模拟数据 | 新加排除统一用 `**/fixtures/**`、`**/mock/**` 等写法 |

复验（本次）：

```
semgrep --test --config semgrep/rules semgrep/rules   → 60/60 通过（新增 3 条规则 + 各处 fixture）
go test ./semgrep/                                    → ok（含 TestRunScansHiddenEnv / TestHiddenEnvTargets）
semgrep scan --config semgrep/rules .semgrep-tmp/probe → 26 → 36 条，errors: []
semgrep scan --config semgrep/rules server agent srcindex web/src
                                                      → 331 文件 14 条（13 条 go.path-traversal + 1 条 mock 数据；
                                                        mock 排除后 generic 规则在 web/src 为 0），errors: 2（既有 TS PartialParsing）
```

仍然已知不覆盖（都是 semgrep CE 能力边界，不是规则写漏）：

- Kotlin 注解形参：`fun f(@RequestParam x: String)` 需要单独的 Kotlin pattern，同一条 rule 里放会被 Java 解析器拒绝（`Invalid pattern for Java`，整条规则连带失效），要补就得拆独立规则。
- Go `c.ShouldBindJSON(&in)` / `json.NewDecoder(r.Body).Decode(&in)`：污点不随指针写入传播到字段，gin/Echo 的结构体绑定是当前 Go 最大盲区。
- Java `StringBuilder.append` 链：`String.format` 能穿透，`sb.append(x).toString()` 不能。
- Python FastAPI：入参是函数签名而非 `request` 对象，现有源没有对应形状。
- Java 注解源码里同时写 `events = [...]` 之类且标注在高阶场景时，`@RequestParam(...) $T $V` 只匹配普通形参位置；record / 构造器注入未验证。
