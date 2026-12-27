<div align="center">

# SCA Audit

LLM 多 Agent 驱动的 **静态代码审计平台**（Go 后端 + Next.js 前端）

**简体中文** ｜ [English](README.en.md)

</div>

---

<div align="center">

| 公众号 |
| :---: |
| <img src="screenshots/gzh.jpg" width="240" alt="公众号" /> |
| 扫码关注「E条咸鱼」，联系入群 |

</div>

---

## 这是什么

SCA Audit 把「审计一个代码仓库」拆成**可并行的意图**，交给多个 LLM Agent 分工静态读完源码，把结果写成两张可回溯的图：**资产图**（这个系统对外暴露了什么）与**探索图**（我们是怎么一步步查到结论的）。

它和扫描器的区别在于**产出物**：

| | 扫描器 / SAST 规则 | SCA Audit |
| --- | --- | --- |
| 输入 | 代码 | 代码（**只读**） |
| 产出 | 规则命中列表 | **接口清单 + 每条接口所需权限**、缺陷结论（带 `文件:行号` + 代码片段）、依赖可达性判定 |
| 判断依据 | 模式匹配 | 读完整条**数据流**：参数从哪来 → 过没过校验 → 到没到 Sink |
| 误报处理 | 人工逐条看 | **自动复核**（黑盒定级）+ 独立会话三态结论回写漏洞状态 |
| 过程 | 黑盒 | 探索图 + 每次工具调用留痕，可复算 |

平台内部也可调用 **Semgrep**（57 条规则随二进制内置；引擎本身不随包分发，需自行安装并在配置里指向可执行文件后才启用），但它只负责产出**候选线索**：一条线索 = 危险位置 + 疑似可控来源。命中不会直接变成漏洞，也不写发现列表——是否成立必须由 Agent 回源码按「入口 → 参数 → Sink」逐段验证。

**只做静态分析。** **Agent 在审计运行期**不发起任何网络请求、不执行任何系统命令、不做任何运行时验证——结论必须由源码证据支撑。这不是靠提示词约束，而是**在工具装配层物理删除**（见下节）。

平台侧另有两个**可选的本地子进程**（Semgrep、OWASP Noir；均不随包分发，只在显式配置后启用），它们同样零出站：Semgrep 以 `--metrics=off` / `--disable-version-check` 运行，且只接受本地 `--config`（规则来自内置目录，不会用 `p/...` 云端规则）；Noir 用一次性 `NOIR_HOME` + 空 `NOIR_AI_KEY` 启动，机器级配置里的 AI / 探测开关带不进来。

唯一的例外是**平台自身**的源码搬运：创建任务时可以由服务端去 GitHub 或 GitLab 下载公开仓库的归档包（`githubsrc/`），产出一个和手动上传 zip 完全相同的源码目录。这条通道只出站到 `github.com` / `api.github.com` / `codeload.github.com` / `objects.githubusercontent.com` / `gitlab.com`（域名白名单 + 逐跳重定向校验 + 拨号期拒绝环回/内网/链路本地地址），不接受用户传入的任意 URL——请求地址由解析后的 `{provider,path,ref}` 重新拼装，因此不存在 SSRF 面。Agent 侧一行的权限都没有放宽：下载发生在 Agent 启动之前，Agent 看到的仍然只是本地只读源码。

---

## 安全边界（红线）

`agent/codeaudit_tools.go` 是「Agent 能调用什么」的唯一真源。工具来源侧是**三层防线**，缺一不可；写入侧另有拦截规则兜底：

**① Agent 的通用工具集只从 7 个本地文件工具构造**

```
Read · Write · Edit · MultiEdit · LS · Glob · Grep
```

没有 `Bash`。没有 `WebFetch` / `WebSearch`。其余全是平台自己的领域工具（登记资产、写回图、登记漏洞、依赖查询、复核结论）。

**② 装配层不再注入危险来源**

`server/hostTools()` 不返回流量工具、自定义工具与 MCP；`server/assembly.go` 不再展开 MCP 服务器——所以**连 `mcp__*` 工具都不会出现在 Agent 的工具列表里**。

**③ 兜底黑名单：配置也绕不过去**

即使有人往 DB 的 `tools` 表、可见性配置或宿主工具里塞进危险工具，也会在 `AugmentTools` 的最后一步按名字剔除：

```go
var codeAuditDeniedTools = []string{
    "bash", "shell", "shell_session", "sleep", "monitor",
    "webfetch", "websearch", "web_search", "fetch", "curl", "wget", "http", "http_request",
    "command", "script",              // 自定义工具的 command / script kind（http kind 的 key 就是 "http"，已在上行）
    "task", "taskoutput", "taskstop", "tasklist",   // 子代理会把上述能力递归带进去
    "mcp__*", "traffic_*",
    "intercept_execute", "intercept_approve",
    "browser*", "playwright*", "selenium*",
    "nmap*", "nuclei*", "sqlmap*", "ffuf*", "dirsearch*", "hydra*", "metasploit*",
    "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "test_custom_tool",
}
```

**④ 写入侧还有拦截规则**

被测源码是审计证据，任何改动都会让结论不可复现。内置规则按优先级匹配**序列化的工具输入**，首条命中即生效；规则可在「系统设置 → 命令拦截」里关闭、修改或删除：

| 优先级 | 规则 | 匹配 |
| --- | --- | --- |
| 100 | 系统破坏性命令 | `rm -rf`、删除系统关键目录、`mkfs`、`dd of=/dev/*`、fork 炸弹、`shutdown` / `reboot`、`kill -9 -1`、`shred` / `wipe`、清空防火墙 |
| 90 | 数据库破坏性操作 | `DROP DATABASE/TABLE/...`、`TRUNCATE`、Mongo `drop`、Redis `FLUSHALL` / `FLUSHDB` |
| 80 | HTTP DELETE 请求 | `curl -X DELETE`、Python `requests.delete(`、`method: 'DELETE'` |
| 80 | 清空 / 删除类接口路径 | `/clear`、`/wipe`、`/delete...`、`/remove...` 等 |
| 80 | 数据外泄管道（默认关闭） | 命令输出经 `curl` / `wget` / `nc` 外传 |

默认进入拦截层的工具是 `Write` / `Edit` / `MultiEdit`（`Bash`、`WebFetch`、`shell_*` 在本平台装配层就不存在）。命中 `deny` 的调用直接拒绝并记入任务详情的「拦截审批」，只有 `ask` 类规则才会挂起等人工裁决。

---

## 截图预览

| 仪表盘（总览 / Token 消耗 / 活动流） | 任务列表 |
| :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/tasks.png) |

| 任务 · 执行过程（会话 / 工具调用） | 探索链路（意图 · 事实 · 漏洞血缘） |
| :---: | :---: |
| ![执行过程](screenshots/sessions.png) | ![探索链路](screenshots/graph.png) |

| 发现（跨任务漏洞汇总 · 按严重度 / 任务分组） | 漏洞复核（三态结论 + 逐条核对依据） |
| :---: | :---: |
| ![发现](screenshots/findings.png) | ![复核](screenshots/retests.png) |

| 测试资产 · 接口与**所需权限** | 资产覆盖图（力导向 · 已测高亮 · 节点折叠） |
| :---: | :---: |
| ![接口资产](screenshots/assets.png) | ![资产覆盖图](screenshots/assets_test.png) |

| 第三方依赖（清单 / 类名索引 / 按需反编译） | 人在环路对话 |
| :---: | :---: |
| ![依赖](screenshots/deps.png) | ![对话](screenshots/chat.png) |

| Agent 管理（提示词 / 工具 / 技能可见性） | LLM 配置（多档位 · 轮询与退避） |
| :---: | :---: |
| ![Agent](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| 后端日志（工具调用 / 拦截 / 依赖索引） | 扫描线索（Semgrep · 状态条 + 严重度筛选） |
| :---: | :---: |
| ![日志](screenshots/logs.png) | ![扫描线索](screenshots/leads.png) |

| 线索展开（「怎么否掉它」逐条核对） | 漏洞自动复核（自动复核标记 · 等级变化） |
| :---: | :---: |
| ![线索展开](screenshots/leads-detail.png) | ![自动复核](screenshots/auto-review.png) |

| 系统设置 · 外部路由识别（OWASP Noir，可选） |
| :---: |
| ![Noir](screenshots/settings-noir.png) |

---

## 一次审计是怎么跑的

### 引擎与意图生命周期

引擎是**事件驱动**的闭环：图一变就唤醒 planner，planner 派意图，worker 领意图执行并写回，写回又触发下一轮——直到目标被证明（`prove_goal`）。

```mermaid
sequenceDiagram
  autonumber
  participant EV as 图变更 debounce
  participant P as planner
  participant FR as frontier 意图队列
  participant W as worker
  participant PX as 源码 / 依赖目录
  participant DB as 双图 + activity

  EV-->>P: 唤醒
  P->>DB: 读态势(graph_overview 预取 + coverage/scope)
  P->>FR: 派 0..N 个意图(带 asset_ids)
  Note over P,FR: 大多数唤醒派 0 个——无新方向即结束
  W->>FR: claimNext 领一条意图
  W->>DB: 取意图 asset_ids 的原始资产作为初始信息
  W->>PX: 本地读取源码(Read / Grep / Glob)
  PX-->>W: 文件内容(全程留痕)
  W->>DB: 写回 fact / asset / finding + 每步 activity
  DB-->>EV: 图变更
  EV-->>P: 再次唤醒(闭环)
```

> **worker 的工作目录**是意图目录 `tasks/<taskID>/i<intentID>`，因此代码在 `../source`、第三方依赖在 `../deps`。

### 双图架构：探索图 + 资产图

系统把「**要查什么**」和「**查到了什么程度**」拆成两张相互独立、又通过锚点相连的图：

```mermaid
flowchart LR
  subgraph EG["探索图（每任务独立 · 推进链）"]
    direction TB
    G["goal 目标"]
    I1["intent 意图 A"]
    F1["fact 事实"]
    I2["intent 意图 B"]
    FD["finding 缺陷"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["资产图（全局共享 · 真值库）"]
    direction TB
    APP["app 应用"]
    EP["endpoint 接口<br/>(带所需权限)"]
    LEG["root_domain / subdomain / ip / service<br/>(保留既有数据类型)"]
    APP --> EP
  end
  I1 -. anchor .-> APP
  F1 -. anchor .-> EP
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

- **资产图（全局共享）**：跨任务同一份的资产真值库，`exploration_anchors(node_id, asset_id)` 把探索节点锚定到具体资产。代码审计主要产出 **`app`（应用）** 与 **`endpoint`（接口）** 两类节点；接口节点带 `url / method / params / permission / file / line`。父子关系与去重 key 全部由程序计算，Agent 只提交原始信息。
- **探索图（每任务独立）**：节点为 `goal / intent / fact / finding / hint`，靠 `spawns / derived_from / yields / proves` 连成**血缘链**，回答「哪个方向派生自哪些事实、产出了什么缺陷」。
- 两图相连后，既能从「探索方向」看它查的是哪些接口，也能从「某个接口」反查它在本任务被哪些意图读过、得出过哪些事实——这支撑了**资产测试覆盖度**与**资产覆盖图**（范围内资产 + 已测高亮）。

### 接口权限判定（本平台的核心产出）

每个接口都要判定「**谁能调**」，取值六档：

`公开` / `注册用户` / `登录用户` / `管理员权限` / `内部接口` / `其他`

判定依据按优先级：① 网关白名单（最外层，命中即「公开」）② 类/方法级鉴权注解（`@PreAuthorize`、`@Secured` 等）③ 自研鉴权工具类与拦截器 ④ 路由分组与中间件注册范围。

两条容易判错的规则，平台按代码**实际生效**的边界记：

- **中间件兜底会骗人**：网关只验 token 有效性的路径，后端如果没注解，实际权限是「登录用户」而不是「管理员权限」——这类「标注权限 ≠ 实际权限」的接口会单独报出来。
- **没看到任何鉴权校验、且不在白名单豁免清单里的接口，一律按「内部接口」处理**——未鉴权、内网专用、调试/管理接口是最重要的发现。

### 第三方依赖（SCA）与可达性

任务目录下的 `deps/` 是**清单 + 按需反编译产物**，和 `../source` 是两回事：默认一个 jar 都没被反编译，里面通常只有 `../deps/INDEX.md`（依赖清单）和 `../deps/index/classes.txt`（类名索引）。

看依赖源码的正确顺序是三步，而不是盲扫：

1. 先 `Grep ../deps/index/classes.txt` 定位「这个类在哪个依赖里」（很便宜）；
2. `list_dependencies` 看坐标、版本与源码状态；
3. **只对确有必要的那一个**依赖调 `ensure_dependency_source(gav="group:artifact:version")`，它把该 jar 变成可读源码并返回**落盘路径**（不会把整包代码倒进上下文），拿到路径后自己 `Read` / `Grep`。

> 实测一个 1.7 MB 的 jar 反编译要 40~60 秒，所以平台不提供「全部反编译」。**反编译产物不是原始源码**（行号、结构、变量名都可能不同），引用时必须注明。

**反编译器随平台分发**：CFR 0.152（MIT）已经 `go:embed` 编进 `artex` 二进制，首次使用时释放到 `data/cache/decompiler/`，因此不需要自己下载反编译 jar——机器上只要装了 **JRE 8+**，第 3 步的按需反编译即可用。想换更新版 CFR 或 Vineflower，把 jar 丢进 `data/tools/` 即可覆盖内置版本（见「Java 依赖读取与反编译」）。连 Java 都没有时也不影响清单与类名索引，只是这一步会报不可用。

**可达性三步**（缺一步都不算缺陷）：

| 步骤 | 怎么做 | 判不通过的典型情形 |
| --- | --- | --- |
| ① 版本命中 | `pom.xml` / `build.gradle` 的坐标与版本落在已知漏洞区间 | **这一步只是候选，不是结论** |
| ② 调用点可达 | `Grep` 该组件的类是否被业务代码 `import` / 调用 | 没有 import → 直接排除 |
| ③ 入参可控 | 命中的那处调用，参数是否来自请求或外部数据 | 参数是常量 / 内部可信值 / 已被白名单约束 |

只有三步全过才登记为漏洞。**仅凭版本命中 CVE、或「用了字符串拼接」就上报是被明令禁止的**——嫌疑项只能记为「存疑/待核实」。

### 静态扫描线索（Semgrep）：候选点，不是结论

平台内置一套**为代码审计写的** Semgrep 规则（57 条：Java / Python / PHP / Go / JS 与通用凭证），规则文件 `go:embed` 进二进制，不联网拉 Registry。默认用这套内置规则；也可以通过 `semgrep.rules_dir` / `ARTEX_SEMGREP_RULES_DIR` 或系统设置指向用户自己的规则目录（`.yml` / `.yaml`，含子目录），每次扫描直接读取，改完规则下一次扫描生效、无需重新编译。源码上传完成与任务启动时各异步触发一次，结果写到 `sourceref/index/leads.txt`，并在 `sourceref/INDEX.md` 打一个标记块；任务详情的「扫描线索」Tab 是同一份数据的可视化。

一条线索只有三要素：**规则 → `文件:行号` → 严重度**，外加一句「**怎么否掉它**」——扫描器看不到、必须回源码确认的那部分。例如 `java.sql-concat-taint` 展开后提示「确认拼接来源是否为 `@RequestParam`；若走 `PreparedStatement` 的 `?` 占位或 MyBatis 的 `#{}`，判为误报」。

三条边界：

- **线索不是漏洞**：不写 findings、不改漏洞状态，也不会被自动复核当证据。条数永远显示总数，严重度筛选只影响当前视图；超过 `max_leads`（默认 400）会明确写「只保留前 N 条」。
- **扫描面可能被仓库自己收窄**：Semgrep CE 会读源码根下的 `.semgrepignore`，源码树里有 `.git` 时还会只扫 git 跟踪的文件。平台会在状态条、`INDEX.md` 和日志里告警，但**绝不改动证据树**（删 ignore 文件就是篡改证据）。
- **零出站**：`--metrics=off`、`--disable-version-check`，`--config` 只接受本地规则目录；`// nosemgrep` 也被关闭（`--disable-nosem`），否则被审代码一行注释就能删掉自己的线索。

状态只有 `running / ok / failed / unavailable / skipped` 五种，全部不影响审计本身：已配置但不可用（`unavailable`）、超时、崩溃都只是让 Agent 少一份参考，可以随时点「重新扫描」。未配置引擎时功能不启用：不扫描、不写状态行，任务详情「扫描线索」会提示如何启用。

Semgrep 引擎与它需要的 Python 运行环境**不随包分发**（与 OWASP Noir 一样）：需要时自行安装（例如 `pip install semgrep`），再在「系统设置 → 静态扫描线索 · Semgrep」或 `config.json` 的 `semgrep.bin` / 环境变量 `ARTEX_SEMGREP_BIN` 里指向可执行文件后才会启用。`bin` 留空即关闭，平台不会隐式搜索 PATH，也不会去可执行文件旁找 `semgrep/` 目录。

规则默认使用程序内置的规则包；如果配置了 `rules_dir`（或系统设置里的规则目录），则**只用该目录**的规则文件，不再加载内置规则。规则目录在每次扫描时重新读取并计算内容 hash，修改/新增/删除其中的 `.yml` / `.yaml` 后，下一次上传、任务启动或点「重新扫描」即生效，不用重启也不用手工清缓存。配置了但目录不可用（不存在 / 不是目录 / 没有任何规则文件）时该次扫描失败并写明原因，不会静默回退内置规则。

### 接口清点：内置索引 + 可选 OWASP Noir

内置接口索引（正则 + 路由清单）**始终可用**；OWASP Noir 是可选增强，**不随包分发**——它是一个独立可执行文件，在 `config.json` 的 `noir.bin` 或「系统设置 → 外部路由识别」里指向它（填目录也行，平台会找 `noir.exe` / `noir`）。

启用后平台执行 `noir scan <srcRoot> -f json --no-log`，把 `endpoints` 转成索引的 `routes.txt` 行（方法 / 路径 / `文件:行号`），并归一化各框架的参数形状：Django 的 `<int:pk>`、Rails / Express 的 `:id`、Spring 的 `{id:[0-9]+}` 都会还原成同一占位形式，避免同一接口被记成多条。

它是 **best-effort**：没配置、二进制缺失、超时（默认 120 秒）、崩溃，都只回退到内置索引，不失败任务；`INDEX.md` 会写清「Noir 未生效：原因」。索引里同时记录外部工具的指纹（路径 / 大小 / 修改时间），因此开关 Noir 或换一个二进制之后会重建索引，不会把两个来源的行混进同一个分母。

> Noir 子进程拿到的是一次性 `NOIR_HOME` 和空的 `NOIR_AI_KEY`：否则 Noir 会读用户机器级的 `config.yaml`，里面的 AI provider / passive scan 设置可能把被审源码送进 LLM 或对外发起探测。接口抽取在本平台必须是**纯静态**的。

### 漏洞复核（自动 + 人工 · 三态结论）

漏洞一经 `report_finding` 落库，平台就会**自动**起一个独立的复核会话（Agent `finding_reviewer`，UI 里叫「漏洞自动复核」）：它把原报告当成外部厂商交来的文档，**先证伪、再定级**，并额外回答一个代码审计本身回答不了的问题——**从黑盒攻击者视角，这条漏洞值多少级**。人工复核（`retester`）继续保留，在漏洞详情页手动发起。

| | 自动复核（`finding_reviewer`） | 人工复核（`retester`） |
| --- | --- | --- |
| 谁发起 | `report_finding` 落库后平台自动，串行队列 | 人在漏洞详情页手动发起 |
| 读什么 | 漏洞快照：原证据 / 报告 / 锚定资产 / 推演报文 / 源码根 | 同左，另按人给的侧重核对 |
| 结论 | `confirmed` / `refuted` / `inconclusive` | 同左 |
| 改等级 | **能**：`confirmed` 必须同时给 `severity`，在同一事务里写回漏洞与图节点 | 不能，只给结论 |

自动复核先加载 `pua` skill 对原报告做蓝军自攻击，再按**黑盒攻击链**三段判定：**入口可达**（锚定的接口是否真在对外暴露面上；标成「内部接口」、只被内网 RPC 调用、管理后台无对外入口的，黑盒起点就没有这个接口）→ **输入可控**（攻击链需要的前置 id / token / 订单号，黑盒侧拿不到也枚举不了，就断在这里）→ **危害可达成**（读自己的数据不算危害）。任何一段断开都必须**降级**，并在依据里写死断在哪一行代码、哪个外部条件。

> **降级是正常结论，不是偷懒。** 代码里有一个可注入的 `findUserById(id)` 并不等于 critical——如果那个 id 只出现在另一个需要管理员权限的接口响应里，黑盒攻击者连起点都没有。

`confirmed` 时系统自动把漏洞状态改为「已确认」，并按复核给出的 `severity` 调整等级；`refuted` 改为「误报」；`inconclusive`（缺源码、反编译不可读）保留原状态：

| verdict | 含义 | 联动 |
| --- | --- | --- |
| `confirmed` | 漏洞真实：触发路径、可控输入、危险操作三者闭合 | 状态 → 已确认，等级 → 复核等级 |
| `refuted` | 漏洞不成立：证据被证伪或不足以支撑结论 | 状态 → 误报，等级不变 |
| `inconclusive` | 缺源码或证据，无法判定（需写清缺什么） | 状态与等级都不变 |

写回前会校验漏洞快照（`status` / `severity` / `evidence_version`）：复核期间漏洞被人改过，就只保留结论、不回写状态与等级；一条漏洞是否已有「针对当前证据」的自动复核，也按 `evidence_version` 判断，旧结论不会冒充新证据的结论。同一漏洞同证据不会重复起会话。

原证据与报告始终保留，复核只新增独立结论。

### worker 间的过程级信息交换

一次深入的审计里，很多有价值的观察（某个入口没走鉴权、某个参数一路没被校验、某个配置被另一个 profile 覆盖）出现在一个 worker 的**执行过程**中，却未必被写成正式 fact。为避免重复劳动，worker 可以**跨 work 检索过程**：

```mermaid
flowchart LR
  WA["worker A（意图 #12）"] -->|"每步 activity"| ACT[("探索图 · activity 过程库")]
  WB["worker B（意图 #34）"] -->|"每步 activity"| ACT
  WC["worker C（意图 #56）"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) 命中 A/B 的步骤（排除自己）"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) 返回完整过程内容"| WC
```

这样即便探索图上还没有对应的 fact，后续 worker 也能复用他人过程中的观察——**信息以「执行过程」为粒度在 worker 之间流动**，而边界不变（每个 worker 仍只做自己领到的那条意图）。

### planner 多轮共享 todolist → 稳定的审计链路

真实审计链往往**有前后依赖**（如：确认入口未鉴权 → 追踪该入口的参数是否可控 → 沿调用链走到 Sink → 判定缺陷成立），一次性并行派下去只会乱套。planner 因此持有一份**按任务保留、跨唤醒共享的规划待办**：

```mermaid
flowchart TB
  subgraph TODO["共享 todolist（按任务保留 · 跨唤醒常驻）"]
    direction LR
    T1["1 入口与鉴权面　[已完成]"]
    T2["2 参数可控性　[进行中]"]
    T3["3 数据流到 Sink　[待前置]"]
    T4["4 缺陷归因与定级　[待前置]"]
    T1 -.前置满足.-> T2 -.-> T3 -.-> T4
  end
  R1["第 1 轮唤醒　派意图①"] --> T1
  R2["第 2 轮（①产出 fact）　派意图②"] --> T2
  R3["第 3 轮（②产出 fact）　派意图③"] --> T3
```

每轮只对「前置步骤已完成、其依赖的 fact 已存在」的下一步派意图，并随进展更新清单。于是审计链在「事件驱动 + 每次唤醒是全新会话」的环境下依然**稳定推进、不重复、不错序**。

### 两层 Agent：编排循环 + 独立审计

```mermaid
flowchart TB
  subgraph FE["前端 Next.js（go:embed 内嵌单二进制）"]
    UI["仪表盘 · 任务 · 发现 · 测试资产 · 覆盖图 · 对话 · 系统配置"]
  end
  subgraph SRV["server（Go net/http）"]
    API["REST /api/*　JWT 鉴权　SSE"]
    ENG["engine 调度循环"]
    MGR["Manager　任务 / 引擎 / store 生命周期"]
  end
  subgraph AG["agent（norma SDK）"]
    GO["goals　目标拆解 + 识别审计范围"]
    PL["planner　规划（唯一意图生成者）"]
    WK["worker　执行者 ×N"]
    MA["mainagent　人在环路"]
    PT["独立审计　一人走完整条链"]
    RT["漏洞复核　自动 finding_reviewer / 人工 retester"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["资产图　assets / companies / task_scope"]
    EGRAPH["探索图　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["支撑子系统"]
    WS["源码包解压 / 任务工作目录"]
    DEPS["依赖清单 / 类名索引 / 按需反编译"]
    STATIC["静态线索　semgrep → leads.txt · 接口索引（内置 / 可选 noir）"]
    GUARD["拦截规则　工具输入匹配门"]
    ENR["asset / finding　资产与缺陷落库"]
    EXT["skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  API --> PT
  API --> RT
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Read / Grep / Glob 全程留痕"| WS
  WK --> DEPS
  WK --> STATIC
  WS --> STATIC
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| 层 | 职责 |
| --- | --- |
| **前端** | Next.js 静态导出，`go:embed` 内嵌进单二进制；可视化任务 / 资产 / 探索链路 / 覆盖图，人在环路对话 |
| **server** | `net/http` 路由 + JWT 鉴权 + SSE；`Manager` 托管任务、引擎、DB store 的生命周期 |
| **engine** | 每任务一个 `plannerLoop` + N 个 worker goroutine；意图领取、超时 / 暂停 / drain |
| **agent** | goals / planner / worker / mainagent 的编排循环，外加三个单脑 Agent：独立审计、漏洞复核（人工）、漏洞自动复核（自动） |
| **db** | 双图的 Postgres 落地（pgx）；schema 随 `go:embed` 每次启动幂等建表 |
| **支撑** | 源码包解压与工作目录、依赖索引与按需反编译、静态线索（Semgrep）与接口索引（内置 + 可选 Noir）、拦截门、技能 / 记忆 / 报告 |

---

## 安装

> 依赖 **PostgreSQL**、**Go >= 1.26**；内嵌前端还需要 **Node.js / npm**。需配置 **LLM**（`ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，也可在 UI 里配；使用兼容端点时通过 `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_MODEL` 指定，详见「模型配置（LLM）」）。反编译依赖源码需要本机 **Java（JRE 8+）**；反编译器 CFR 已编进二进制，无需额外下载。**Semgrep 与 OWASP Noir 都是可选的外部工具，不随发布包分发**：需要时自行安装，并在系统设置或配置里指向可执行文件后才会启用。

### 从源码编译（唯一安装方式）

```bash
git clone https://github.com/Ernket/CodeScan-Artex.git
cd CodeScan-Artex
cp config.example.json config.json   # 填好 database 连接
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 拷进内嵌目录
cp -r web/out server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端）
CGO_ENABLED=0 go build -tags embedui -trimpath -o codescan-artex ./cmd/artex
# 4) 启动
./start.sh                           # → http://localhost:7878
```

也可以直接运行 `./install.sh`：交互式填写数据库连接 → 生成 `config.json` → 编译并启动。

> 请用 `start.sh` / `start.bat` 启动，而不是直接跑 `./codescan-artex`。它是个守护脚本：程序异常退出时按退出码决定是否重新拉起。
> 后台常驻：`nohup ./start.sh >artex.log 2>&1 &`。

首次访问 `/setup` 设置管理员密码。

### 账号、部门与权限

平台是多用户的：账号存在 `users` 表（`is_admin` 区分管理员/普通用户），任务按**部门**隔离。

- **管理员**：账号管理（建号、改密、停用、提升/取消管理员）、部门管理（建部门、分配成员的部门与角色）、可查看全部任务。
- **普通用户**：只能看到自己创建的、以及自己所属部门下的任务。
- **部门角色**：`owner`（部门所有者）可对话、创建/暂停/删除任务；`visitor`（部门访客）只读——不能对话、不能创建任务、不能暂停/删除。
- 首次部署访问 `/setup` 创建管理员；之后账号的密码忘记时用仓库里的重置脚本（连库直接改 bcrypt 哈希，无需重启）：

```bash
./reset-password.sh                          # 默认重置 admin，交互输入新密码
./reset-password.sh -u someone -p 'NewPass!' # 重置指定账号
```

---

## 更新升级

> 升级只换程序、不动数据：Postgres 数据库、`./data`（`jwt.key` 等）、`./skills` 都会保留。**数据库迁移无需手动执行**——`artex` 每次启动会幂等重跑 `schema.sql`（含 `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`），即“重启即迁移”。升级前仍建议先备份 `./data` 与数据库。

### 从源码编译更新

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -trimpath -o codescan-artex ./cmd/artex
# 重启 ./start.sh
```

也可以直接运行 `./update.sh`：可选 `git pull` → 重建前端 → 重新编译，完成后重启进程生效。

---

## 配置

**数据库**（`config.json`，或用环境变量 `ARTEX_PG_DSN` 覆盖）：

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**：`export ANTHROPIC_API_KEY=sk-...`（或 `OPENAI_API_KEY`），也可在 UI 的「LLM 配置」页填写。完整字段、Base URL 与优先级见下文「模型配置（LLM）」。

**并发**：每个任务的 work agent 数在「系统设置」里配置（默认 3）。

**常用环境变量**：

| 变量 | 作用 |
| --- | --- |
| `ARTEX_PG_DSN` | 直接给出 Postgres 连接串，优先于 `config.json` |
| `ARTEX_SKILL_DIR` | 技能根目录（默认可执行文件旁的 `skills/`） |
| `ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` | 设置 LLM 供应商 / 模型 / 端点（无激活的 UI 档位时生效） |

**常用启动参数**：`./start.sh -addr :7878`（`-addr` 前端 + API，默认 `:7878`）。启动脚本会把参数原样透传给 `artex`。

### 模型配置（LLM）

两种方式任选其一：

- **UI（推荐）**：进入「LLM 配置」页 →「模型配置」，新建档位并设为激活。支持多个档位，可开启轮询与故障转移；也可在 Agent 或任务上单独绑定档位。
- **环境变量**：适合容器 / 无头部署，启动时读取。

> **优先级**：数据库里已激活的 UI 档位优先于环境变量；只有数据库里没有激活档位时才会读取 `ARTEX_LLM_*`。已在 UI 配过的话，改环境变量不会生效。

环境变量（`agent/provider.go` 的 `FromEnv()`）：

| 变量 | 作用 |
| --- | --- |
| `ARTEX_LLM_BASE_URL` | 端点地址。OpenAI 格式填到 `/v1`（如 `https://your-host/v1`，程序会补 `/chat/completions` 或 `/responses`）；Anthropic 格式填根地址（程序会补 `/v1/messages`） |
| `ARTEX_LLM_MODEL` | 模型 ID |
| `ARTEX_LLM_PROVIDER` | `anthropic`（默认）/ `openai` / `openai-responses`；留空时按已设置的 Key 推断 |
| `ARTEX_LLM_PROXY` | 可选，`http` / `https` / `socks5` 代理；留空为直连，不回退到 `HTTP_PROXY` / `HTTPS_PROXY` |
| `ARTEX_LLM_STREAM` | 可选，设为 `false` / `0` / `off` / `no` 时关闭流式，改走非流式 |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | 对应格式的密钥（`anthropic` 只读前者，`openai` / `openai-responses` 只读后者） |

**兼容端点**：任何 OpenAI / Anthropic 兼容协议的服务都可以接入（自建网关、第三方托管模型均可），模型需支持工具调用（tool / function calling）。环境变量方式下 Base URL 按上表填根路径；在 UI 档位里填完整端点 URL 也可以，程序会自动去掉 `/chat/completions`、`/responses`、`/v1/messages` 后缀。

**UI 档位字段**：格式、模型、Base URL、API Key、代理、自定义会话头（按会话 id 做提示缓存 / 粘性路由）、上下文窗口（K token）、限速（每秒 / 每分钟）、流式 / 非流式、`max_tokens` 及字段名（`max_tokens` / `max_completion_tokens`）、`thinking` 开关、`reasoning_effort` 强度、重试与退避。网关 SSE 实现不完整时，关闭流式即可。

### Java 依赖读取与反编译（可选）

平台读第三方 jar 需要 `java`。**反编译器已内置**：CFR 0.152（MIT）编译进了二进制，首次使用时释放到 `data/cache/decompiler/`，因此只要机器上有 JRE（8+）就能按需反编译，不用再下载任何 jar。

**不配 java 也能用**——依赖清单 `INDEX.md` 与类名索引 `index/classes.txt` 始终可用，`list_dependencies` 正常返回坐标、版本与源码状态，只是「按需反编译」会报不可用。

探测顺序：**显式配置 / 环境变量 → `<data>/tools/` 下的 jar → 内置 CFR → PATH 里的 `java`**。放在 `<data>/tools/` 里的 jar（例如更新版 CFR 或 Vineflower）优先于内置版本。

| `config.json`（`java.*`） | 环境变量 | 说明 |
| --- | --- | --- |
| `java_path` | `ARTEX_JAVA_PATH` | `java` 可执行文件；留空则搜 PATH |
| `vineflower_jar` | `ARTEX_VINEFLOWER_JAR` | Vineflower（需 JRE 17+，多线程、对新版 Java 支持更好，**优先**） |
| `cfr_jar` | `ARTEX_CFR_JAR` | CFR（JRE 6+ 即可运行）；不填则用内置 0.152，`<data>/tools/cfr-*.jar` 优先 |
| `timeout_seconds` | `ARTEX_DECOMPILE_TIMEOUT` | 单个 jar 的反编译上限，默认 180 秒 |
| `max_heap` | `ARTEX_DECOMPILE_MAX_HEAP` | 反编译 JVM 堆上限，默认 `2g` |
| `local_repo` | `ARTEX_JAVA_LOCAL_REPO` | 本地 Maven 仓库（通常 `~/.m2/repository`），**只读** |

```json
{
  "java": {
    "java_path": "/usr/bin/java",
    "cfr_jar": "/app/data/tools/cfr-0.152.jar",
    "local_repo": "/root/.m2/repository",
    "timeout_seconds": 180,
    "max_heap": "2g"
  }
}
```

配好 `local_repo` 后，任务可以按 `group:artifact:version` 直接从本地仓库取 jar（**硬链接**进任务自己的 `deps/jars`，从不写入仓库），不必每次手工上传——这才是「配一次、每个任务都受益」。仓库路径写错会降级为「只能上传」，不会让依赖处理整体坏掉。

内置 CFR 的版本、来源与 SHA-1 记录在 [javadeps/tools/CFR-LICENSE.txt](javadeps/tools/CFR-LICENSE.txt)，其 MIT 许可证随 release 压缩包以 `CFR-LICENSE.txt` 分发。

### 静态扫描线索（Semgrep，可选）

Semgrep **不随包分发**（规则包仍编译在二进制里，但引擎与它需要的 Python 运行环境需要自行安装，例如 `pip install semgrep`）。`bin` 留空即不启用——平台不会隐式搜索 PATH，也不会自动发现可执行文件旁的 `semgrep/` 目录；任务照常运行，只是任务详情「扫描线索」显示未启用、不写扫描状态。在「系统设置 → 静态扫描线索 · Semgrep」或下面任一处显式指向已安装的 semgrep 可执行文件（填所在目录或虚拟环境根目录也行；已装进 PATH 时可显式填 `semgrep`）后才会启用。配置了但路径失效时记 `unavailable` 并在界面显示原因。

| `config.json`（`semgrep.*`） | 环境变量 | 说明 |
| --- | --- | --- |
| `disabled` | `ARTEX_SEMGREP=off` | 彻底关闭：不扫描、不写状态行，优先级高于所有 `bin` 来源（包括系统设置页） |
| `bin` | `ARTEX_SEMGREP_BIN` | semgrep 可执行文件、包含它的目录，或显式填写的命令名（如 `semgrep`）；空 = 不启用 |
| `rules_dir` | `ARTEX_SEMGREP_RULES_DIR` | 可选的自定义规则目录（`.yml` / `.yaml`，含子目录）；空 = 使用内置规则包。非空时替换内置规则，每次扫描重新读取，改完无需重编译；目录不可用会让该次扫描失败 |
| `timeout_seconds` | `ARTEX_SEMGREP_TIMEOUT` | 单次扫描上限，默认 600 秒 |
| `max_leads` | `ARTEX_SEMGREP_MAX_LEADS` | 写入 `leads.txt` 的线索上限，默认 400 |
| `jobs` | `ARTEX_SEMGREP_JOBS` | 单次扫描内部并发，默认 4 |
| `concurrency` | `ARTEX_SEMGREP_CONCURRENCY` | 全平台同时跑几个扫描，默认 2（改完需重启） |

```json
{
  "semgrep": {
    "disabled": false, "bin": "/usr/local/bin/semgrep", "rules_dir": "", "timeout_seconds": 600,
    "max_leads": 400, "jobs": 4, "concurrency": 2
  }
}
```

`rules_dir` 留空 = 使用内置规则包；填绝对路径（或相对服务工作目录的路径）后只用该目录规则；想在内置规则基础上扩展，可先把 `semgrep/rules/*.yml` 拷到自己的目录再增删改。配置自定义目录后建议用自己的 semgrep 跑 `semgrep --validate --config <你的规则目录>` 校验语法；平台在每次扫描时读取，改完规则不需要重新编译或重启，规则 hash 变化后旧线索不会被当作本次复用。自定义目录不可用属于扫描失败（`failed`，`INDEX.md` 写失败原因），不会回退内置规则。

优先级：系统设置页（DB）> 环境变量 > `config.json` > 默认；`disabled` / `ARTEX_SEMGREP=off` 始终关闭。发布流程只用 CI 单独安装的 semgrep 校验规则与 fixture，发行包里不含引擎或运行时。

规则写作契约与评估闭环见 [semgrep/README.md](semgrep/README.md)；改完规则跑 `semgrep --test semgrep/rules`。

### 外部路由识别（OWASP Noir，可选）

Noir 不随包分发，`bin` 留空即关闭（平台不会去 PATH 里偷偷找一个）。也可以填包含 `noir(.exe)` 的目录，或在「系统设置 → 外部路由识别」里覆盖（设置页优先于 `config.json`）。

| `config.json`（`noir.*`） | 环境变量 | 说明 |
| --- | --- | --- |
| `bin` | `ARTEX_NOIR_BIN` | noir 可执行文件或所在目录；空 = 不启用 |
| `timeout_seconds` | `ARTEX_NOIR_TIMEOUT` | 单次扫描上限，默认 120 秒；超时降级为内置索引 |

```json
{
  "noir": { "bin": "/usr/local/bin/noir", "timeout_seconds": 120 }
}
```

`ARTEX_NOIR=off` 可直接关闭（优先级高于 `bin`）。扫描失败、超时、崩溃都不会让任务失败，`INDEX.md` 会写明原因。

### 源码导入（GitHub / GitLab / 自建实例）

已获授权的公开 GitHub 仓库可在「新建任务 → 仓库链接 → 历史区间审计」按 UTC 日期选择连续范围（含起止日期，最多 90 天、40 条第一父链提交）。预览固定分支头，合并以并入分支时的改动计入。服务端按文件聚合实际增删行，按共享符号提供有限期末引用；不把整仓或标签快照交给 Agent。即使问题在期末已被回滚，也保留区间内的引入、影响与修复证据。超出回溯预算或提交数上限时须调整区间；缺失补丁或期末证据会提示覆盖缺口，不把「没有证据」当成已修复。普通源码快照和已建旧历史任务不变。

新建任务时可以直接粘贴仓库地址，平台会解析出项目与 `ref`、固定到具体 commit，再下载归档：

- `https://github.com/{owner}/{repo}`，或带分支的 `https://github.com/{owner}/{repo}/tree/{ref}`
- `https://gitlab.com/{group}/{project}`，或带分支的 `.../-/tree/{ref}`
- 也可以只填仓库根地址，在任务的「分支 / 标签 / commit」里单独指定

**自建 GitLab / GitHub Enterprise** 只需在 `config.json` 里声明主机，不用写协议、端口或 API 路径：

```json
{
  "github_import": {
    "extra_hosts": ["gitlab.example.internal", "192.168.1.50"],
    "allow_private_network": true
  }
}
```

声明后可直接粘贴 `http(s)://{host}/{group}/{project}` 或 `http(s)://{host}/{owner}/{repo}`。平台会在首次导入时自动探测：先按 GitLab `/api/v4`，失败再按 GitHub Enterprise `/api/v3`，结果按主机缓存 5 分钟。`allow_private_network` 默认为 `true`，允许访问内网地址；云元数据地址（`169.254.0.0/16`、`fe80::/10`、`fd00:ec2::254`）始终拦截。

对应环境变量：`ARTEX_GITHUB_EXTRA_HOSTS`（逗号分隔）、`ARTEX_GITHUB_ALLOW_PRIVATE_NETWORK`。

需要注意的边界：

- 仅支持**公开仓库**（匿名访问，不配置 token），私有库会返回「仓库不存在或为私有」；
- 自建实例需使用标准 API 路径（GitLab `/api/v4`、GHES `/api/v3`），子路径部署暂不支持；
- 若归档下载会跳转到独立的对象存储 / CDN 域名，需要把该域名也加入 `extra_hosts`；
- 归档不包含 submodule 内容与 Git LFS 实体；GitLab 不设体积上限，GitHub 侧默认 512 MiB 提示、4 GiB 硬上限，可通过 `github_import.*` 调整。

### 反向代理部署（HTTPS / 只开放 443）

前端和 API/SSE 都由同一个后端端口（默认 `:7878`）提供，实时活动流默认走**同源**地址，因此**无需配置 `NEXT_PUBLIC_SSE_BASE`**，公网只开放 443、把 7878 留在内网即可。

SSE 是长连接 + 持续推送，反代**必须关闭缓冲**，否则浏览器能连上却收不到事件（表现为活动流一直转圈）。Nginx 示例：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:7878;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE 关键项：关缓冲、长超时、HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> 仅当 SSE 需要走与页面不同的来源（如独立子域）时，才在**构建期**设置 `NEXT_PUBLIC_SSE_BASE`（该变量在 `next build` 时固化进静态包，容器运行时再设无效）。

---

## 开发

### 本地运行与测试

```bash
./dev.sh    # 后端(:7878) + 前端 next dev(:5173) → http://localhost:5173
```

- 后端：`go run ./cmd/artex`（不带 `-tags embedui` 则不内嵌前端）
- 前端：`cd web && npm run dev`（`/api` 反代到后端，带热更新）
- 测试：`go test ./...`；Semgrep 规则另跑 `semgrep --test semgrep/rules`
- **Mock 预览（无后端）**：`cd web && NEXT_PUBLIC_MOCK=1 npm run dev` —— 整站用内置示例数据跑通，不需要后端与数据库。

### Agent 与提示词

Agent 分两类，都在「Agent 管理」页配置（提示词版本、绑定 LLM、运行预算、工具与技能可见性）：

- **编排循环**：`goals`（目标拆解）/ `planner`（规划，唯一意图生成者）/ `worker`（执行者 ×N）/ `mainagent`（人在环路）。它们的默认提示词在 `agent/{goals,planner,worker,mainagent}.go`。
- **单脑 Agent**：`独立审计`（一人从代码结构 → 接口清单 → 权限判定 → 数据流追踪 → 缺陷确认 → 报告收尾走完整条链）、`漏洞复核`（`retester`，人工发起，三态结论）与 `漏洞自动复核`（`finding_reviewer`，漏洞落库后自动发起，三态结论 + 黑盒定级）。提示词分别在 `agent/promptcatalog.go`、`agent/retester.go` 与 `agent/finding_reviewer.go`。

预置提示词**只在首次创建时写入**，之后你在 UI 里的编辑不会被升级覆盖；需要恢复默认时用提示词版本历史回退。

### 演示数据（Mock 模式）

`NEXT_PUBLIC_MOCK=1` 会短路 `web/src/lib/mock/` 里的路由与数据，**不需要后端与数据库**，适合前端联调、空态 / 错误态 / 长列表验证，以及纯静态预览。

> 注意：`web/src/lib/mock/data.ts` 目前仍是早期版本留下的示例数据，只用于验证 UI 渲染，不代表真实审计产出。

---

## 参考

https://github.com/oritera/Cairn

---

## 许可与免责声明

### 开源协议

本项目采用 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权，完整条款见仓库根目录的 [LICENSE](LICENSE) 文件。

这意味着任何人都可以自由使用、修改和分发本项目，但**衍生作品必须同样以 AGPL-3.0 开源**；特别地，**若你修改本项目并通过网络（如部署为在线服务）向用户提供，也必须向这些用户公开对应的完整源码**。

> ⚠️ **重要提示**：开源协议本身不限制软件的使用用途。以下的「使用限制」与「免责声明」是作者对使用者的额外约定与郑重声明，请务必遵守。

**SCA Audit 只做静态源码分析：它不发起任何网络请求、不执行任何系统命令、不接触任何运行中的系统。**

### 允许使用范围

- 审计**你自己拥有**的代码，或**已获得权利人明确书面授权**的代码；
- 阅读、学习与研究本项目源码，以及在**本地隔离环境**中进行技术原理验证；
- 个人学习、学术研究、内部代码审阅与安全自查。

### 禁止事项

- **严禁审计你无所有权、也未获授权的代码**——包括但不限于通过非正当途径取得的商业软件、他人私有的源代码仓库；
- **严禁将本项目的产出用于攻击、入侵、勒索或任何破坏性、犯罪性活动**，或将缺陷信息用于未授权披露、勒索与敲诈；
- 严禁将本工具用于任何实际的渗透测试、攻防对抗或对生产环境的变更；
- 严禁利用本工具从事违反所在国家/地区法律法规的行为。

### 合规责任

使用者须自行遵守所在国家/地区关于网络安全、数据保护与计算机犯罪的全部法律法规（在中国大陆包括但不限于《网络安全法》《数据安全法》《个人信息保护法》及相关司法解释）。**因使用本工具产生的一切法律责任与后果，均由使用者自行承担。**

### 免责声明

本项目按“现状（AS IS）”提供，不附带任何明示或默示的担保。**本工具基于 LLM 生成审计结论，可能存在漏报与误报，不构成任何形式的安全保证或合规背书**——请务必人工复核后再据以决策。作者及贡献者不对使用本工具（无论使用方式是否得当）所导致的任何直接或间接损失、数据丢失、系统损坏或法律纠纷承担责任。**下载、安装或使用本项目，即表示你已阅读、理解并同意上述全部条款。**
