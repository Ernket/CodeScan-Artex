# semgrep/ —— 审计线索规则包

这个目录不是"接一个 SAST 工具"，是**给 `srcindex` 换一个高保真的实现**。
它产出的东西和 `sourceref/index/sinks.txt` 是同一种东西：**带 file:line 的候选面**，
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
| 3 | `engine_version + rules_dir_hash` 写进扫描记录（`task_semgrep_runs`）与 `INDEX.md` | 否则"可复算"这句话不成立 |

第 3 条最容易漏。规则改一行，同一个仓库的 lead 集合就变了，复核结论随之对不上。
把引擎版本与规则 hash 落库（并写进 `INDEX.md`），至少能回答"这次审计用的是哪版引擎与哪套规则"；
启动复用时也会比较当前规则 hash 与缓存的引擎版本，不一致就不复用旧线索。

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
  confidence: MEDIUM        # HIGH / MEDIUM / LOW，同严重度内按此排序（HIGH > MEDIUM > LOW > 未知）
  impact: 数据库数据泄露      # 给人看的
  audit-hint: >-            # 给 agent 看的：怎么判误报
    确认 $SQL 的拼接来源是否为 @RequestParam……若走 PreparedStatement 绑定则判为误报。
```

`audit-hint` 是这个规则包里最重要的字段。它**不是**漏洞描述，是**误报判定指引**。
agent 拿到 lead 时最想知道的是"我该看什么才能否掉它"。写成"这是一个 SQL 注入"没有任何价值 ——
它从规则名就能知道。

上述必填字段不只是写作约定：自定义规则目录在 `InspectRulesDir` 阶段会逐文件做结构校验——
必须是合法 YAML、`rules` 非空、每条规则有 `id` 且 `metadata` 里的 `subcategory` / `confidence` /
`audit-hint` 都不为空；`category` / `subcategory` / `confidence` / `impact` / `audit-hint` 还必须是
**YAML 字符串标量**（带引号的数字算字符串；数字、布尔、序列等会在保存校验阶段被拒绝，报错
`metadata.<字段> 必须是字符串标量`，防止 Semgrep JSON 输出类型不一致导致 `leads.txt` 解析失败；
解析端 `tolerantMetadataString` 已对非字符串字段、非对象 `metadata` 做容错，单个坏值不会让整份报告解码失败）；
不满足会直接报错，该次扫描记 `failed` 并把原因写进 `INDEX.md`，不会带着半残规则静默扫出空结果。内置规则同样满足这一契约。

`audit-hint` 还有长度契约：平台 `oneLine` 会把空白折叠为单个空格后按 **rune** 截断到 400，
所以每条规则的 `audit-hint` 折叠空白后不得超过 400 rune。内置规则由 Go 测试
`TestEmbeddedRulesMetadataContract` 逐条断言；当前最大约 389 rune（`audit.java.path-traversal-taint` /
`audit.js.command-taint`），PHP `audit.php.command-taint` 已压缩至 344 rune。超出 400 rune 的提示会被平台截断，
判定结论可能被切掉。

`confidence` 已按第二轮复核校准，同严重度内按 `HIGH > MEDIUM > LOW > 未知` 排序。校准后的实际取值
以规则文件为准，例如 Java `xxe` / `template` / `expression` / `ldap`、PHP `upload` / `xxe`、
Python `xxe` 为 `LOW`；Python `debug`、Java `sql` / `ssrf`、PHP `sql` 等为 `MEDIUM`。

**必须配测试文件**：`audit-java.yml` ↔ `audit-java.java`，用 `ruleid:` / `ok:` 标注。
没有测试的规则会在第一次改 cluster 参数时静默失效。规则文件还必须是普通文件且单文件 ≤ 4 MiB
（符号链接、FIFO/socket/设备被拒绝），遍历时跳过 `.git` 目录。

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
| `--max-target-bytes` | 默认 2 MiB；压缩包/产物文件会让解析器吃满内存。源码树里存在超过该上限的文件时会汇总成告警，避免漏扫无声发生 |
| `--jobs 4` | 任务并发跑时留余量，别把机器打满 |
| `--exclude` | 默认排除 `node_modules`、`vendor`、`.git`、`dist`、`build`、`target`、`out`、`.next`、`__pycache__`、`.venv`、`venv`；源码树中实际出现这些目录时会写入覆盖面告警（代码若位于其中可能漏扫） |

`--config` 之外的联网开关（`--config p/...`、`semgrep ci`）一律不用。

运行期还有几条边界：

- **退出码只接受 0 / 1**：0 = 无命中，1 = 有命中或非致命；负数（信号终止）与 ≥2 一律判失败，不解析半截 JSON。
- **`.env` / `.env.*` 与根级凭证点文件作为额外 target 显式传入**：Semgrep 跳过点文件，只扫目录时 `.env` 里的明文口令永远是 0 命中；
  `.env` / `.env.*` 与源码根下存在的 `.npmrc` / `.netrc` / `.git-credentials` / `.pypirc` 都会显式传入；
  模板（`.env.example` / `.sample` / `.template` / `.dist`）不传。数量上限 200，超出时截断并告警。
  这些 target 会按 `cmd.Dir`（源码根）转成相对路径再拼入命令行，避免 200 个绝对路径撑爆 Windows 32767 字符上限；
  相对路径总长另有预算，仍放不下的会被省略并汇总为覆盖面告警。
- **覆盖面告警**：默认排除目录、超过 `--max-target-bytes` 的文件、`paths.skipped`（兼容字符串与 `{path, reason}` 两种形状）、
  源码根的 `.semgrepignore` / `.git`（只扫 git 跟踪文件）都会汇总到 `detail`、`INDEX.md` 的 ⚠️ 块与界面告警行；
  平台只如实上报，**绝不改动证据树**。
- **路径与文本清洗**：`ErrorDetail` 里的路径统一转成源码根相对路径；`oneLinePath` 保留普通空格（不把 `a  b.go` 折叠成
  `a b.go`），但剥离 bidi 控制符、零宽字符与 BOM；所有文本按 rune 截断，避免切坏中文。
- **输出有界**：JSON 输出文件上限 128 MiB 并流式解码，stderr 只保留尾部 64 KiB；`--version` 输出上限 4 KiB 且按
  「路径 + mtime + size」缓存，供复用比较引擎版本。

## 4.1 平台内怎么接的（已落地）

这个目录同时是一个 Go 包（`github.com/Autumn-27/artex/semgrep`），`//go:embed rules/*.yml`
把默认规则打进二进制，单文件分发（`artex.exe`）开箱即有内置规则；同时支持在配置里指向用户自己的规则目录，运行时直接读取、不用重新编译。

| 位置 | 作用 |
| --- | --- |
| `semgrep/semgrep.go` | 类型、`Options`、显式配置的可执行文件解析（不自动发现引擎；相对路径统一绝对化、拒绝相对 runner）、内置规则释放到 `<data>/cache/semgrep/<hash>/`（损坏/旧缓存先挪开再重建）、自定义规则目录校验与 hash（`InspectRulesDir`：目录存在可读、普通文件、单文件 ≤4 MiB、规则数 ≤500、总字节 ≤32 MiB、拒绝符号链接条目、YAML 结构及 `id`/`subcategory`/`confidence`/`audit-hint` 必填、`category`/`subcategory`/`confidence`/`impact`/`audit-hint` 必须为字符串标量）、`--version` 探测缓存（输出 ≤4 KiB，按路径+mtime+size 缓存） |
| `semgrep/run.go` | 调 CLI + 解析 JSON + 排序（严重度 → confidence）去重 + 截断；退出码只接受 0/1；输出大小上限、stderr 限长、超时/取消/解析失败分类；`.env` / `.env.*` 与根级 `.npmrc`/`.netrc`/`.git-credentials`/`.pypirc` 显式 target（上限 200，转相对路径并限制总长）、默认排除/超大文件/`paths.skipped`/`.semgrepignore`/`.git` 告警；`ErrorDetail` 路径相对化、`oneLinePath` 去 bidi/零宽字符；`tolerantMetadataString` 容错非字符串/非对象 metadata；`Files` 缺失保留 `-1` |
| `semgrep/write.go` | 原子写 `sourceref/index/leads.txt`（Windows rename 重试）、给 `INDEX.md` 打/替换标记块（含并发锁）、回读、`HasIndexBlock` / `HasIndexSuccessBlock`、失败/未扫描块、`Files` 缺失显示「未提供」 |
| `server/semgrep_leads.go` | 系统设置页的 `semgrep_bin` / `semgrep_rules_dir` 覆盖、规则来源选择（自定义目录优先，否则内置）、异步调度（单飞锁 / 全局并发闸 / 超时 / 失败降级 / 删除归档与停机取消等待）、扫描状态落库、复用校验（规则 hash + 缓存引擎版本；版本缓存 miss 保守重扫）、写盘后取消仍按本次结果记 `ok` 并用独立短超时补写 `INDEX.md`、DB 瞬时读失败跳过自动扫描且不改写旧成功 INDEX 块、`rules_stale` / `config_error` DTO、`GET /leads` 的 `key` / `dispositions` / `stats` / `dispositions_error`、`Retry-After`、两个 API |
| `db/semgrep.go` + `task_semgrep_runs` | 只存「状态与规模」，线索本身留在文件里；`task_lead_dispositions` 另存线索处置台账 |
| 前端 `扫描线索` Tab | 状态条 + 严重度筛选 + 逐条展开「怎么否掉它」；处置徽标、已处置/未处置统计与处置筛选、`dispositions_error` 提示；轮询请求序号防旧响应覆盖、409 后重读真实状态、`rules_stale` / 扫描时间、run 缺失但磁盘有线索的提示、unavailable 文案、`Files` 未知显示「未提供」、展开态保持/搜索/分批渲染；`run_error` / `leads_error` / `config_error` 独立错误态，不伪装成「尚未扫描 / 没有命中」 |
| 前端 `系统设置` Tab | Semgrep 引擎可用性徽标、全局关闭/只读超时提示、`semgrep_config_error` 错误展示与徽标降级；「重新检测」只回写 Semgrep 字段，不覆盖其他卡片未保存的编辑 |

### 引擎不随包分发（需自行安装并显式配置）

Semgrep 引擎**不随发行包分发**（与 OWASP Noir 一致）：发布 zip 里只有 artex 本体等原有资源，
没有 CPython / semgrep；规则包仍 `go:embed` 在二进制里。用户需要这项能力时自行安装 Semgrep，例如：

```bash
pip install semgrep      # 或 pipx install semgrep
semgrep --version
```

然后必须**显式配置**才会启用，优先级为 **系统设置页（DB）> 环境变量 > `config.json` > 默认值**（`disabled: true` / `ARTEX_SEMGREP=off` 最高，始终关闭）：

- 「系统设置 → 静态扫描线索 · Semgrep」填写可执行文件（存 DB 的 `semgrep_bin`，非空时覆盖下面两项，留空则回落）；
- 环境变量 `ARTEX_SEMGREP_BIN`（覆盖 `config.json`）；
- `config.json` 的 `semgrep.bin`。

可填：可执行文件本身、包含 `semgrep.exe` / `semgrep` 的目录、虚拟环境根目录（平台会找 `Scripts/` 或
`bin/`），或已装进 PATH 时的命令名 `semgrep`。`bin` 留空 = 关闭：`ResolveRunner` 不会隐式搜索 PATH，
也不会再去可执行文件旁找 `semgrep/` 目录；只有显式配置的命令名才会查 PATH，且命令名在 PATH 上找不到时
不会回退到当前工作目录。最终解析出的可执行文件必须是普通可执行文件（Unix 需带执行位；FIFO/socket/设备被拒绝）。
配置了但路径不存在、或目录里没有可执行文件时报 `unavailable`，不会降级到其它引擎。`disabled: true` / `ARTEX_SEMGREP=off`
是优先级最高的关闭开关（高于系统设置页的覆盖值）。

- `ResolveRunner` 返回的就是用户自装的普通 CLI 可执行文件，不再有内置解释器与引导参数。
  显式路径（含相对路径）在服务端统一转绝对路径；`Run` 入口还会拒绝任何仍然相对的 runner，
  因为子进程的 cwd 是被审计源码根，相对路径会被上传包里的同名文件劫持。
- `childEnv` 采用**最小环境白名单**：只继承解释器/系统加载需要的变量（`PATH`、`HOME`/`USERPROFILE`、
  `TEMP`/`TMP`、`LANG`/`LC_*`、`TZ` 及 Windows 的 `SYSTEMROOT`/`WINDIR`/`PATHEXT`/`COMSPEC` 等），
  不再继承全部宿主环境——`ARTEX_*`（含 DB DSN）、LLM API Key、代理等敏感变量不会进入 semgrep 子进程；
  任何 `PYTHON*` / `SEMGREP_*` / `ARTEX_*` 前缀也被显式排除。强制 `PYTHONSAFEPATH=1`（扫描的 cwd 正是
  被审计源码根，防止上传包里的 `json.py` / `subprocess.py` 顶替标准库）、`PYTHONUTF8=1`、
  `PYTHONNOUSERSITE=1`、`SEMGREP_SEND_METRICS=off`、`SEMGREP_ENABLE_VERSION_CHECK=0`、`NO_COLOR=1`。
  继承的 `PATH` 会清掉空项与相对项（否则按被审计源码根解析，构成搜索路径劫持），并设置
  `NoDefaultCurrentDirectoryInExePath=1`。
- 子进程还可能因为源码树带 `.git` 而调用 `git ls-files`，因此额外锁定 Git 配置：`GIT_CONFIG_COUNT=1` +
  `GIT_CONFIG_KEY_0=core.fsmonitor` / `GIT_CONFIG_VALUE_0=false` 压掉仓库配置里的 `core.fsmonitor` 钩子，
  `GIT_CONFIG_NOSYSTEM=1` 且 `GIT_CONFIG_GLOBAL` / `GIT_CONFIG_SYSTEM` 指向空设备，`GIT_TERMINAL_PROMPT=0`
  禁止交互提示。源码包无法再借 `.git/config` 在扫描宿主上执行命令。
- `--version` 探测输出上限 4 KiB，结果按「可执行文件路径 + mtime + size」缓存；升级二进制自动失效，
  失败不缓存。启动复用只比较**已缓存**的版本（`CachedVersion`，不额外起进程）：记录有引擎版本而缓存
  miss（引擎升级/切换或服务重启）时不再当作匹配、保守重扫；记录本身没有引擎版本（旧数据/探测失败）才容忍。
- 每次扫描在 `<data>/cache/semgrep/` 下创建**独立的** `settings-*.yml` 并作为 `SEMGREP_SETTINGS_FILE`
  传入，扫完即删：semgrep 每次启动都会 `mkstemp+rename` 重写设置文件，共享路径在 Windows 并发扫描时会撞
  `PermissionError`，独立文件也避免触碰宿主的 `~/.semgrep/settings.yml`。
- Windows 上 pip 安装的通常是 `<Python 或 venv>\Scripts\semgrep.exe`；Linux / macOS 通常是
  `bin/semgrep` 或 `/usr/local/bin/semgrep`。
- 引擎自带 `semgrep-core`；超时时仍由 `cmd.Cancel` 杀整棵进程树（Windows 用 `%SystemRoot%\System32\taskkill.exe`
  绝对路径执行 `taskkill /T`，避免 PATH 劫持）并设 `cmd.WaitDelay`，避免留下孤儿进程；Linux 上子进程另设 `Pdeathsig=SIGKILL`，服务进程异常退出时由内核回收
  （macOS / BSD 无此机制，仍靠进程组回收）。
- 系统设置响应包含 `semgrep_available`（当前生效的可执行文件是否可用）、`semgrep_disabled`、
  `semgrep_timeout_seconds`、`semgrep_bin` / `semgrep_config_bin` / `semgrep_effective_bin` 以及
  `semgrep_rules_dir` / `semgrep_config_rules_dir` / `semgrep_effective_rules_dir`；设置页据此展示
  「引擎可用 / 引擎不可用（请检查路径与执行权限）/ 未检测」徽标、全局关闭提示与只读超时，并可点「重新检测」重新拉取。
  读取设置视图失败而降级展示时仍保留 DB 里已保存的 `Stored` / `RulesStored`，避免把管理员输入渲染成空字段。
- CI 的 `checks` job 仍单独安装钉死版本的 semgrep（1.157.0）做 `--validate` / `--test`，同时运行不依赖
  PostgreSQL 的 Go 测试：`go test -short -count=1 ./semgrep ./srcindex ./config ./agent`，以及
  `./server` 的 Semgrep/线索/导出离线子集、`./report` 全包、`./db` 的 `Dedupe|Finding|Lead|Archive|SanitizeSemgrep`
  子集；并以 `SEMGREP_BIN` 跑 `integration_test.go` 的实时集成测试；发布包校验则断言 zip 里**不含** `semgrep/` 运行时目录。
  需要真实 PostgreSQL 的 server/db 集成测试不在 release CI 里跑。

### 规则：默认内置，也可以用自己的规则目录（改完无需重编译）

规则来源按下面的优先级决定，和引擎可执行文件相互独立：

1. 「系统设置 → 静态扫描线索 · Semgrep」里的规则目录（存 DB 的 `semgrep_rules_dir`，留空则回落）；
2. 环境变量 `ARTEX_SEMGREP_RULES_DIR`；
3. `config.json` 的 `semgrep.rules_dir`；
4. 以上都为空 → **使用程序内置规则包**（显式 `disabled: true` / `ARTEX_SEMGREP=off` 则整个功能关闭，优先级最高）。

`rules_dir` 留空 = 走内置规则：`PrepareRules()` 把 `rules/*.yml` 释放到 `<data>/cache/semgrep/<rules_hash>/` 并传给 `--config`。配置了非空 `rules_dir` = **只用该目录的规则**，不再加载内置规则包；目录（含子目录）下的 `.yml` / `.yaml` 文件会被递归读取，其它文件忽略。想在内置规则上增改，可以先把 `semgrep/rules/*.yml` 拷到自己的目录再编辑。

- 自定义目录在**每次扫描时原地重新读取**（不拷贝、不嵌入二进制、不缓存副本），并重新计算规则 hash。编辑、新增、删除规则文件后，下一次上传 / 任务启动 / 手动「重新扫描」即生效，不用重新编译二进制、不用重启服务、也不用清缓存目录。
- 规则 hash 会记录到 `task_semgrep_runs.rules_hash` 与 `INDEX.md`；`semgrepLeadsReusable()` 比较的是“当前生效规则集”的 hash（自定义目录取 `InspectRulesDir` 的摘要，未配置取内置 `RulesHash()`），并比较已缓存的引擎版本与记录的 `engine_version`：记录有版本而缓存 miss（引擎升级/切换/重启）或两者不同都不复用。因此改了规则文件或升级引擎后，旧任务不会拿旧结果去复用。`GET /leads` 在 `ok` 记录的 hash 与当前规则不一致时返回 `rules_stale=true`，界面提示线索可能已过期。
- 自定义目录在服务端被归一化为绝对路径（相对路径按服务工作目录解析）；`Run` 也会把 `--config` 路径转绝对，因为子进程的 cwd 是被审计源码根。
- 目录校验是严格的：空白 = 使用内置规则；非空但不存在、不可读、不是目录、没有任何 `.yml` / `.yaml` 文件、规则文件不是普通文件、含符号链接条目、单文件超过 4 MiB、规则文件数超过 500、总大小超过 32 MiB、YAML 结构非法（缺 `rules` 列表、缺 `id`、缺 `subcategory`/`confidence`/`audit-hint`、`category`/`subcategory`/`confidence`/`impact`/`audit-hint` 不是 YAML 字符串标量），或目录位于数据目录 `<data>` 本身、其下（`data/tasks`、`data/uploads`、`data/cache` 等）或是 `<data>` 的上级目录时，扫描记 `failed` 并把固定文案写进 `detail` / `INDEX.md` 失败块，**绝不静默回退内置规则**（否则扫出来的不是用户要的规则集）。规则 YAML 语法错误由 `InspectRulesDir` 或 semgrep 进程报错，同样记 `failed`。
- 系统设置页保存 `semgrep_rules_dir` 时会先在服务端用 `InspectRulesDir` 校验（目录存在、可读、合法规则、metadata 字符串标量等）并拒绝数据目录下/上级目录，不合法直接 400 并拒绝整体写入；清空则回落 `config.json` / 环境变量，两边都空时用内置规则。同一次 PUT 里的 `semgrep_bin` 与 `semgrep_rules_dir` **先全部校验再在同一事务里写入**（任一非法则整体拒绝，不会留下只保存了一半的配置）。已保存的配置失效时，设置接口以 `semgrep_config_error` 返回固定文案，设置页展示错误并降级引擎徽标；`GET /leads` 仍返回 200 + `config_error`。
- 内置规则缓存复用前逐文件核对文件名与内容 hash；不匹配时先把旧目录挪到唯一临时名再删除（避免并发读者看到半删目录），然后用临时目录 + rename 重新释放。`prepareRulesMu` 序列化同进程内的校验/释放。

> 不要通过手工编辑 `<data>/cache/semgrep/<hash>/` 来“自定义规则”：那是内置规则的释放缓存，目录名由内置规则内容决定，改了也不会重算 hash，且不属于配置入口。自定义规则请用 `rules_dir`。

**接入点与 `srcindex` 完全一致**：源码上传完成时（`task_upload.go`）与任务启动时
（`goals.go` 的 `launchTask`）各触发一次，异步、幂等（`semgrepInflight` 单飞）。启动那次
先问 `semgrepLeadsReusable`：已有 `ok` 记录、规则 hash 未变（且缓存已知时引擎版本一致），且 `leads.txt` 与 `INDEX.md` 里的
Semgrep **成功**标记块都在，就直接复用——否则默认 web 流程（先建任务、用户再点开启）会把同一棵树完整扫两遍。
`srcindex` 重建 `INDEX.md` 时会保留该标记块，避免「`leads.txt` 还在但 Agent 看不到指路」。重扫按钮与重新上传
源码都不走这条短路。手动重扫另有 5 秒冷却（同一任务），过于频繁返回 429。扫描在 Agent 启动前**发起**、在平台进程内跑，但它**是异步的**：大仓库
通常要几分钟，所以 planner 第一轮读 `sourceref/INDEX.md` 时不一定已经有「静态扫描线索」
那一节——提示词里因此是条件式引用而不是硬性要求。上传时就扫好的任务命中率明显更高
（`auto_start` 的任务常常整场都拿不到 leads）。**Agent 的本地文件工具没有增加**：它仍然只有 7 个
本地文件工具，只是多了一份 `sourceref/index/leads.txt` 可读（另在 `report_finding` / `record_fact` 等工具上增加来源/处置字段，见 §4.2）；提示词要求用
`Grep(..., output_mode="content", head_limit=50)` 筛选线索（Grep 默认 `files_with_matches` 只返回路径），
并提示 `INDEX.md` 的线索块含 ⚠️（截断/失败/过期/解析错误）时不要当成全量或本次结果。

**覆盖面是会被仓库自己收窄的**（这一点最容易骗到人）：semgrep CE 会自动读取源码根下的
`.semgrepignore`；源码树里若有 `.git`，它还会只扫 git 跟踪的文件（`.gitignore` 因此生效）。
两种情况都可能得到 `files=0 / results=0 / exit 0`，而 `--include` 覆盖不了它们；较新版本 JSON 的
`paths.skipped` 若存在会被解析并汇总成告警（兼容字符串与 `{path, reason}` 两种形状），CI 校验的
1.157.0 实测不提供该字段。所以 `Run` 还会在扫描结束后直接看盘（`scanSurfaceWarnings`），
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
| `running` | 扫描中。删除/归档任务或服务停止时会取消在飞扫描并等待 CLI 退出；进程崩溃/重启会把它永远留在这个状态（扫描是 goroutine）：启动时 `RecoverSemgrepRuns` 会把它复位成 `failed`，界面另外按「超时预算×2+5min」把它判为"可能已中断"并放开重扫（本进程仍持有活跃扫描句柄时不会误判为 stale） | 无 |
| `ok` | 完成，产出线索（可能为空）。`detail` 只在「覆盖面可能被收窄」或解析错误时写告警。`leads.txt` 已写盘后即使随后被取消/任务进入删除归档，也按本次结果记 `ok` | 无 |
| `failed` | 跑了但失败（含自定义规则目录配置无效/规则准备失败/规则语法错误/缓存目录不可写/写盘失败），`detail` 写固定原因文案（扫描超时 / 扫描器退出码 N / 解析扫描输出失败 / 扫描器未产生输出 / 扫描输出过大 / 扫描已取消 / 扫描器不可用 / 扫描失败，不泄漏 stderr/宿主机路径）；同时把 `INDEX.md` 的线索块改写成「本次扫描未成功 + 原因」，避免 Agent 把上一次的计数当本次结果 | 无 |
| `unavailable` | 已配置的 semgrep 可执行文件当前不可用（路径失效 / 目录里没有可执行文件 / 扫描前探测或 `Run` 返回 `ErrNotAvailable`）—— **配置状态，不是失败**；`bin` 留空是未启用，不写状态行。已有旧成功块/成功记录时把 `INDEX.md` 改写为「本次未扫描/不可用，旧线索可能已过期」；DB 保留上一次的计数/引擎版本/规则 hash | 无 |
| `skipped` | 没源码目录、区间模式没有完整源码树，或扫描配置被关闭/未启用；同样在已有旧结果时把 `INDEX.md` 改写为未扫描警告，并保留旧元数据 | 无 |

`disabled: true` / `ARTEX_SEMGREP=off` 或 `bin` 为空时不再调度扫描；若历史上已有成功块或 `ok` 记录，任务上传/启动路径会把 `INDEX.md` 的旧块改写成「本次未扫描（旧线索可能已过期）」，从未启用过的任务不写噪音。

扫描期间任务被删除/归档或源码目录消失时，结果不再写盘：`WriteLeadsIfExists` 绝不重建已消失的 `sourceref/`（返回 `ErrTargetGone`），`INDEX.md` 与最终状态写入前也会再次确认任务仍可写。`leads.txt` 一旦写盘，即使扫描随后被取消/任务进入删除归档，也会用独立短超时（2 秒）补写 `INDEX.md` 的标记块，避免 Agent 看不到指路。DB 瞬时读失败时跳过本次自动扫描且**不改写**旧成功 `INDEX.md` 块，避免把有效线索误标成「本次未扫描」。

配置（`config.json` 的 `semgrep` 段，或环境变量）：

```json
"semgrep": { "disabled": false, "bin": "/usr/local/bin/semgrep", "rules_dir": "", "timeout_seconds": 600, "max_leads": 400, "jobs": 4, "concurrency": 2 }
```

`ARTEX_SEMGREP=off` / `ARTEX_SEMGREP_BIN` / `ARTEX_SEMGREP_RULES_DIR` / `ARTEX_SEMGREP_TIMEOUT` /
`ARTEX_SEMGREP_MAX_LEADS` / `ARTEX_SEMGREP_JOBS` / `ARTEX_SEMGREP_CONCURRENCY`
优先于配置文件；系统设置页的 `semgrep_bin` / `semgrep_rules_dir` 非空时分别覆盖 `bin` / `rules_dir`，但 `disabled: true` /
`ARTEX_SEMGREP=off` 始终关闭并清空两者。`bin` 留空即不启用：不扫描、不写状态行，重扫接口返回 409；规则目录留空则使用内置规则包。
`concurrency` 改完要重启才生效（channel 容量不可变），这是刻意的：热改会需要排空在跑的扫描。

API：`GET /api/tasks/{id}/leads`（状态 + 线索，线索以磁盘为准；读库失败返回 `run_error`，读线索文件失败或记录曾声称有命中但文件缺失返回 `leads_error`，均为固定文案、不泄漏宿主机路径或原始 OS 错误；DB 读配置失败返回 503；配置了无效 `rules_dir` 时返回 **200 + `config_error`**，仍带磁盘上最后一次 `run` / 线索，便于管理员修复而非"稍后重试"；`rules_stale` 表示 `ok` 记录的规则 hash 与当前规则不一致；`available` / `configured` / `disabled` / `stale` 描述当前引擎与记录状态；每条 lead 带规范化 `key`，另返回 `dispositions`（`key` / `status` / `finding_id`）、`stats`（`disposed` / `unseen_error` / `unseen_warning` / `unseen_info`）与 `dispositions_error`）、
`POST /api/tasks/{id}/leads/rescan`（202，异步重扫；未启用/已关闭/已有扫描/`rules_dir` 配置无效返回 409（后者带可操作文案）；同一任务 5 秒内重复重扫返回 429 并带 `Retry-After`；`BeginSemgrepRun` 写库失败返回 500 并清理 inflight）。系统设置 `GET /api/settings` 响应含 `semgrep_config_error`（已保存的规则目录/配置失效时的固定文案），设置页据此展示错误并降级引擎徽标。

### 几个不显眼但必须这样的实现细节

| 细节 | 为什么 |
| --- | --- |
| 内置规则释放用 `MkdirTemp` + `Rename` 落到 `<hash>/`，复用前校验缓存目录的文件名与内容 hash 完全一致；不匹配时先把旧目录挪到唯一临时名再删除 | 两个任务同时首扫会同时写同一个目录；semgrep 读到半写的 yml **只报一条 rule error，不失败**，那条规则就静默失效了。rename 输掉竞争说明对手的副本已完整，正好复用。旧实现只检查「至少有一个 yml」，截断/被删/被改的缓存会永久生效并悄悄少扫规则；现在不匹配就挪开并重新释放。自定义规则目录不复制、直接每次扫描读取 |
| 规则目录边界与结构校验：拒绝数据目录 `<data>` 本身、其下（`data/tasks` / `data/uploads` / `data/cache` 等）及其上级目录；逐文件校验 YAML、`rules` 非空、`id` 与 `metadata.{subcategory,confidence,audit-hint}` 必填，文件必须是普通文件且 ≤4 MiB | 数据目录里是被审计源码和上传包，拿来当规则包会把任意 YAML 喂给 semgrep 并把源码路径当规则文件；是 `<data>` 的上级则会递归扫到任务源码树。非法配置记 `failed` 并保留原因，**绝不静默回退内置规则** |
| 排序与截断：严重度（ERROR > WARNING > INFO）→ confidence（HIGH > MEDIUM > LOW > 未知）→ 路径 → 行号 → 规则 id；超过 `max_leads` 时按此顺序保留前 N 条并标记截断 | 同一严重度下先看高置信度线索；未知值排在最后，不能挤掉已确认的 ERROR。`INDEX.md`、`leads.txt` 与界面都基于同一份排序；confidence 已按第二轮复核校准 |
| `oneLine` / `detail` 按 **rune** 截断（`oneLine` 上限 400 rune），`tail` 按字节并回退到 rune 边界；`oneLinePath` 保留普通空格但剥离 bidi/零宽字符/BOM | 规则说明和错误信息是中文。按**字节**切一次就有 2/3 概率切在字中间 → `leads.txt` 与 JSON 里出现 U+FFFD；`detail` 带非法 UTF-8 进 PG 会直接让 UPDATE 报 `invalid byte sequence`，扫描终态永远写不进去。`oneLine` 的预算单位必须是 rune，且规则 `audit-hint` 折叠空白后契约上限为 400 rune（内置规则由 `TestEmbeddedRulesMetadataContract` 遍历断言，当前最大约 389 rune；PHP `command-taint` 已压缩至 344 rune，旧实现按 400 字节切会切掉判误报结论）。路径不折叠空格，避免把 `a  b.go` 静默改写成另一个文件 |
| 超时用 `cmd.Cancel` 杀进程组（Windows 用 `%SystemRoot%\System32\taskkill.exe` 绝对路径执行 `taskkill /T`）+ `cmd.WaitDelay`；Linux 另设 `Pdeathsig=SIGKILL` | 扫描是 semgrep CLI（pysemgrep 通常也是 Python 脚本）起的，它会再 fork `semgrep-core`。`exec.CommandContext` 默认只 kill 直接子进程，孤儿 `semgrep-core` 会继续烧 CPU，并在 Windows 上一直持有源码目录句柄，让任务删除/归档的 `RemoveAll` 报"being used by another process"；Linux 的 `Pdeathsig` 让服务进程异常退出时内核回收 CLI（其它 Unix 平台仅进程组）。Windows 走绝对路径的 `taskkill.exe` 避免 PATH 中的同名程序被调用 |
| `childEnv` 只继承**最小环境白名单**（`PATH`/`HOME`/`TEMP`/locale/Windows 运行时等）并排除所有 `PYTHON*`/`SEMGREP_*`/`ARTEX_*` 前缀，再追加固定覆盖项；清理 `PATH` 的相对/空项；设置 `GIT_CONFIG_COUNT/KEY_0/VALUE_0` 压掉 `core.fsmonitor`、屏蔽全局/系统 Git 配置与交互提示；设置 `NoDefaultCurrentDirectoryInExePath=1` | 不再继承全部宿主环境：DB DSN、LLM API Key、代理等敏感变量不会进入 semgrep 子进程；`execve` 的 envp 是数组，追加不会覆盖同名项（glibc `getenv` 返回第一个），所以白名单外的变量直接不传，覆盖项由我们统一生成。源码树里的 `.git/config` 可设置 `core.fsmonitor` 钩子，semgrep 调 `git ls-files` 时会执行它；相对 `PATH` 项会按被审计源码根解析，都是搜索路径/命令执行劫持 |
| `leads.txt` 与 `INDEX.md` 都用**同目录唯一临时文件 + rename** 原子写，rename 失败按 5×20ms 重试；`INDEX.md` 读改写另按路径加锁（与 srcindex 重建共用 per-task 锁） | 扫描期间前端每 3 秒轮询，`os.WriteFile` 先截断会读到空清单或半截记录；并发扫描 / srcindex 重建同时改 `INDEX.md` 会丢块或撞 Windows rename。Windows 上读者仍打开目标文件时 rename 会短暂 `Access is denied`，重试避免把成功扫描记成失败 |
| 启动复用同时要求 `ok` 记录、规则 hash 一致、缓存引擎版本匹配，且 `leads.txt` 与 `INDEX.md` **成功**标记块都在（`HasIndexSuccessBlock`）；记录有引擎版本而版本缓存 miss（引擎升级/切换/重启）时保守重扫 | `srcindex` 重建 `INDEX.md` 时会保留 Semgrep 标记块；旧实现只查 `leads.txt`，块被重建抹掉后 Agent 看不到指路，等于白扫。失败/未扫描/跳过块不是成功结果，不能被当成可复用。缓存版本是「这次记录来自当前二进制」的唯一廉价证明，miss 时按不匹配处理 |
| 扫描输出有界：JSON 输出文件上限 128 MiB、流式解码、空输出判失败、stderr 只保留尾部 64 KiB；退出码只接受 0/1；`ErrorDetail` 路径相对化；`--version` 输出上限 4 KiB 并缓存；错误映射为固定文案（扫描超时 / 扫描器退出码 N / 解析扫描输出失败 / 扫描器未产生输出 / 扫描输出过大 / 扫描已取消 / 扫描器不可用 / 扫描失败） | 失控引擎不能把服务端内存打满，原始 stderr 与宿主机绝对路径只进服务端日志，不写进任务可见的 `detail` / `INDEX.md` / API。信号终止/退出码 ≥2 的 JSON 不可信；版本探测不能因为异常输出无限缓冲 |
| `Files` 缺失（JSON 无 `paths.scanned`）时 `Result.Files=-1`，保留到 DTO、`INDEX.md` 与前端显示「未提供」，DB 存 0 | 旧/其它实现可能省略该字段；渲染成 0 等于声称"解析了 0 个文件"，与真实状态不符 |
| 解析错误（`errors` 非空）计入 `detail`、`INDEX.md` 的 ⚠️ 块与 `ErrorDetail`；`IndexWarn` 同时识别「扫描自身报错 / 解析失败」 | 只报命中数会让 Agent 把半截扫描当成全量；planner/拷打看到的线索摘要必须显式提示"线索可能不全" |
| `disabled` / 未配置时若已有旧成功块或 `ok` 记录，改写 `INDEX.md` 为「本次未扫描（旧线索可能已过期）」；`unavailable` / `skipped` 保留旧元数据（计数/引擎版本/规则 hash），`ok` 写盘后取消仍按本次结果记 `ok` 并用独立短超时补写 INDEX；DB 瞬时读失败不改写旧成功块 | 不写会保留旧成功块，Agent 把旧线索当本次结果；`unavailable`/`skipped` 不是失败，DB 照抄旧计数才能描述磁盘上仍在展示的 `leads.txt`；写盘成功后的取消不应把新结果覆盖成旧计数；DB 读失败时真实配置未知，改写会误伤有效线索 |
| `INDEX.md` 不存在时 `PatchIndexMD` 返回 `ErrNoIndex` 并记日志 | 线索在盘上、但没人指路 = 没人读。静默跳过会让「srcindex 建索引失败」变成看不见的降级 |
| `.env` / `.env.*` 与根级 `.npmrc` / `.netrc` / `.git-credentials` / `.pypirc` 作为额外 target 显式传给 CLI（`hiddenEnvTargets`），最多 200 个，并按源码根转成相对路径、限制总字符预算；默认排除目录与超 `max-target-bytes` 文件也会产生覆盖面告警 | Semgrep 跳过所有点文件且 CI 校验的 1.157.0 没有 `--hidden`，只扫目录时 `.env` 或根级凭证点文件里的明文口令永远是 `0 findings`（是否命中由规则的 path include 决定）；模板文件（`.env.example` 等）不传，规则路径过滤也排除它们。200 个绝对路径在 Windows 上可能超过 32767 字符命令行上限，相对路径 + 总预算避免子进程启动失败；数量/体积/排除目录/省略都可能悄悄收窄扫描面，必须如实上报。测试：`TestRunScansHiddenEnv`、`TestHiddenEnvTargetsLimitAndCoverageWarnings`、`TestEnvTargetArgRelativeAndBudget` |
| 提示词里 leads.txt 是**条件式**提到的，要求 `Grep(..., output_mode="content", head_limit=50)`，并说明历史/版本模式只覆盖 head/基线 | 扫描是任务启动后异步跑的。`INDEX.md` 里有「静态扫描线索」一节 ⟺ leads.txt 已生成；没有就别去读它。该节写着「本次扫描未成功」「本次未扫描/不可用」或含 ⚠️（截断/失败/过期）时，leads.txt 可能是上一次的结果——仍可参考，但不代表当前代码或全量。Grep 默认 `files_with_matches` 只返回路径，必须显式传 `output_mode="content"` 并限制条数；`INDEX.md` 的线索块里也直接给出这条 Grep 示例 |
| 扫描产出线索且任务正在运行时写一条 `leads` 触发事件唤醒 planner（`NotifyLeads`） | 否则 planner 要等下一轮心跳/事件才看到新线索，刚扫完的线索可能错过首轮规划；未启动、排队、暂停、终态或正在删除/归档的任务不唤醒 |
| `leads.txt` 写出前对每一列再做 `oneLine` 清洗 | `parse()` 已清洗规则元数据，但 `WriteLeads` 也可被测试/手工结果调用；任意字段里的 tab/换行/NUL 都会撕裂 TSV 或进 PG 出错 |
| 系统设置视图读取失败降级时仍返回 DB 里的 `Stored` / `RulesStored`；`GET /leads` 对无效 `rules_dir` 返回 200 + `config_error`，设置接口返回 `semgrep_config_error`；`BeginSemgrepRun` 失败时 `launchSemgrepScan` 返回错误并清理 inflight；手动重扫 429 带 `Retry-After`；设置页「重新检测」只回写 Semgrep 字段 | 降级不能把管理员已保存的输入渲染成空字段；无效规则目录是配置状态而不是瞬时故障，页面仍应展示磁盘上的旧线索并给出可操作提示；启动写库失败若仍返回 202，会留下永远无人跟踪的假扫描；「重新检测」刷新整份 settings 会把其他卡片里未保存的编辑覆盖掉 |

---

## 4.2 线索处置台账与 `prove_goal` 闸门

线索只是候选，但"没看"与"看过且否掉"必须能区分。平台新增任务级处置台账
`task_lead_dispositions`（`db/lead_dispositions.go`），把 Agent 对每条 lead 的结论落库：

- **`lead_key`**：规范化为 `rule_id@path:line`（无规则 id 时为 `path:line`），路径统一斜杠、去掉
  `./` 与 `source/` / `../source/` 前缀、合并重复斜杠；与 `leads.txt` 的坐标一一对应。没有记录的行视为「未处置」。
- **确认成立**：`report_finding` 传 `source_lead`（`lead_ref` 为别名）即把该 lead 记为 `confirmed` 并关联
  `finding_id`；`source_rule_id` 为空时从 `source_lead` 反填。漏洞去重键统一为
  `loc:<path>:<line>:<vulnclass>`（无位置时退回 vulnclass+证据哈希），同一位置不因填/不填 `source_lead`
  分裂成两条；DB 去重命中时会回填缺失的 `source_rule_id` / `source_lead`。被标为
  `false_positive` / `ignored` / `duplicate` 的旧记录不再去重，允许重新上报（旧行保留历史）。
- **确认不成立**：`record_fact` 传 `lead_ref` 且 `confidence=observed` 才记为 `refuted`（即使 fact 命中内容去重，结论仍生效）；`inferred` 或未标注属于弱证据，不写处置、不解除 ERROR 闸门，并返回提示要求补足源码证据后以 `observed` 重新记录。
- **处置联动**：人工把漏洞改为 `false_positive` / `ignored` / `duplicate`，或自动复核判 `refuted` 联动把漏洞状态改为误报时，关联的 `confirmed` 处置同步改为 `refuted`（`findings.status` 触发器）；删除漏洞时解绑 `finding_id` 并把 `confirmed` 降为 `refuted` 并记录原因（`findings` DELETE 触发器 + `DeleteFinding` / `DeleteFindingsByTask` 代码兜底，语义一致）。
- **溯源参数**：`add_intent` 与 `prove_goal` 支持可选的 `lead_ref` / `lead_refs`，规范化后保存到节点 payload，
  便于把意图/目标与具体线索对上。
- **态势可见**：`graph_overview` 的 `leads` 暴露 `disposed` / `unseen_error` / `unseen_warning` / `unseen_info` /
  `errors`（`index_errors`）/ `disposition_known` / `stale_or_truncated` 等；`coverage` 内也带同名计数。
  `GET /leads` 为每条 lead 附规范化 `key`，并返回 `dispositions`（`key` / `status` / `finding_id`）、
  `stats`（`disposed` / `unseen_error` / `unseen_warning` / `unseen_info`）与 `dispositions_error`；
  扫描线索页展示处置徽标、统计与筛选。
  planner、拷打者与 worker 提示词要求按未处置计数逐条核实或否定。
- **闸门**：`prove_goal` 与 `goal_met` 在存在未处置 `ERROR` 级线索时拒绝盖章，返回明确提示
  （`WARNING` 只提示不阻塞；没有 leads 或没有任务时不启用闸门）。**过期状态识别**：`INDEX.md` 表明本次未扫描 /
  扫描失败 / 已关闭 / 未配置，或 `task_semgrep_runs` 状态为 `failed` / `unavailable` / `skipped` 时，旧 leads
  视为过期、不阻塞盖章（并在提示里说明可重新扫描）；读取 leads / INDEX / 处置台账 / 扫描状态失败时
  **fail-closed** 拒绝盖章并提示重试，不静默放行。默认开启，设置环境变量
  `ARTEX_LEAD_GATE=off` / `0` / `false` / `disabled` / `no` 可关闭（例如自定义流程故意不逐条验证线索）。
- **查重与检索**：`list_findings` 支持 `q`（匹配 vulnclass/name/summary/evidence/source_lead/source_rule_id）、
  `source_lead`（规范化后精确匹配）与 `source_rule_id` 过滤，返回条目带 `status`；
  `false_positive` / `ignored` / `duplicate` 不计入 `findings_total` 与最近确认窗口，但仍在列表中可查、可重报。
  `list_facts` 的 `q` 同时匹配 summary/detail/evidence。
- **导出与归档**：发现导出的 Markdown / HTML / CSV 都包含「来源规则」「来源线索」字段；任务报告 Markdown 也已输出来源规则/来源线索。归档快照（v4）纳入
  `task_semgrep_runs` 与 `task_lead_dispositions`，旧归档没有这两张表时仍可恢复。findings 状态触发器同步
  exploration node（误报/忽略/重复 → `dismissed`），自动复核判 `refuted` 时额外补写一条按
  `(finding, retest)` 去重的否定 fact，并把关联 `confirmed` 处置同步为 `refuted`。
- **历史/版本作用域**：`leads.txt` 只覆盖 head 快照或基线，不适用于其它历史 SHA 或目标版本。planner / worker /
  `source_history` / 拷打者提示词都明确这一点；复核快照的 `source_leads` 只在基线线索存在、扫描状态为 `ok`、
  INDEX 成功块存在且记录规则 hash 与当前生效规则一致时暴露（stale 不算当前基线；
  `baselineSourceLeadsPath` / `baselineSourceLeadsStatus`，无 DB 时回退检查 INDEX 成功特征），避免把失败/跳过扫描或规则已变更
  留下的旧文件当当前基线证据。
- **提示词与工具 schema 迁移**：一次性迁移标记升级为 `prompts_semgrep_leads_v2`、
  `retester.leads_source_v2`、`tool_schema_refresh_v9_leads_disposition`；只升级仍由系统维护且 hash 未变的提示词，
  用户编辑保持原样。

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
这也是为什么本目录只有 62 条规则而不是 300 条。

---

## 7. 现状

> 2026-12-31 规则体检后共 **62 条**：Python 10 / Go 7 / JS 10 / Java 18 / PHP 11 / Generic 6。

| 文件 | 规则 | 覆盖 |
| --- | --- | --- |
| `audit-java.yml` | 18 | SQL 拼接（JDBC / JdbcTemplate / `prepareStatement` / `createQuery`）、MyBatis `${}`（XML 与注解，XML 仅认 `<mapper>` 块并排除 `ew.sqlSegment`）、命令执行（`ProcessBuilder` 只 focus 程序名/解释器 `-c` 参数）、反序列化（ObjectInputStream / XStream / fastjson）、Jackson 多态（白名单 `PolymorphicTypeValidator` 判误报）、XMLDecoder、SnakeYAML、XXE（含 `DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(...)` 等链式构造）、SpEL/OGNL、SSRF（含 RestTemplate / WebClient / OkHttp 接收者约束）、路径穿越、JNDI、模板注入、LDAP 注入、开放重定向（含 `RedirectView` / `redirect:`）、Spring permitAll、CORS 通配；请求源含 `@ModelAttribute/@RequestPart`、`getParameterValues/getPathInfo/getParts` 与 Spring WebFlux（`ServerWebExchange` / `ServerHttpRequest`） |
| `audit-python.yml` | 10 | 命令执行（含 shell=True 收紧与解释器列表 `sh -c`）、反序列化（pickle / dill / marshal / yaml / torch，`SafeLoader`/`weights_only=True` 判安全）、SQL、SSRF（requests/httpx/urllib 接收者收敛，排除请求对象上的 `.get`）、路径穿越（pathlib / shutil / `os.replace` 聚焦目标路径）、SSTI（排除标准库 `string.Template`）、XXE（defusedxml 别名与 `resolve_entities=False` 判安全，confidence LOW）、开放重定向、调试模式、XSS（`mark_safe` / `Markup` / `HttpResponse` / `flask.Response` 等 HTML 输出 sink，输入经 `html.escape` / `markupsafe.escape` / `django.utils.html.escape` 判误报） |
| `audit-php.yml` | 11 | 命令执行（含反引号、变量函数、`call_user_func`/`array_map`/`usort` 回调可控、`escapeshellarg` 等清洗）、SQL（PDO/mysqli/wpdb 接收者约束）、文件包含、路径穿越（含 `copy`/`rename` 目标）、SSRF（curl / `wp_remote_*` / Laravel `Http` / Guzzle / `SoapClient` location）、反序列化、上传入口提示（含变量 `tmp_name`，confidence LOW）、XXE（接收者约束，confidence LOW）、模板注入（Smarty string resource / Twig `createTemplate`）、开放重定向（`Location` / `redirect`）、变量覆盖（`extract` / `parse_str`）；请求源含 Laravel / Symfony 与 `filter_input` |
| `audit-go.yml` | 7 | 命令执行（`exec.Command` / `exec.CommandContext` 聚焦程序名与解释器 `-c` 参数）、SQL 语句文本（含 `Prepare` / GORM）、路径穿越（含 `os.Rename`/`Symlink` 与 gin/Fiber 上传）、SSRF、zip-slip / tar-slip、`template.HTML` 与 `text/template` XSS、开放重定向；请求源含 `r.Body` / `json.NewDecoder(r.Body)`、gin `ShouldBind*` 与 Fiber `*fiber.Ctx` |
| `audit-js.yml` | 10 | 命令执行与 `eval`（含 `spawn`/`execFile` 程序名可控、列表 `sh -c` 与 `shell:true`）、反序列化（`yaml.load`/`unsafeLoad`、`node-serialize`/`serialize.unserialize`、`v8.deserialize`；hint 说明 js-yaml v4 的 `load` 默认安全，需按版本判断）、SQL 语句文本、路径穿越（fs/readFile/createReadStream/sendFile）、SSRF（接收者约束）、XSS（响应写入 + DOM `innerHTML`/`document.write`/`insertAdjacentHTML`/`dangerouslySetInnerHTML`）、开放重定向、NoSQL 注入（排除数组回调）、原型链污染（`_.merge` / `_.set` 等）、SSTI；请求源覆盖 Express / Koa（`ctx.*`）与 Next.js（命名空间形式 `nextHeaders.cookies()` 等） |
| `audit-generic.yml` | 6 | 硬编码凭证（引号值，含 JSON 引号键与 camelCase 键、`client_secret`/`DB_PASS` 等新键名）、配置文件未加引号凭证（.yml/.properties/.ini/.conf/.env/.toml/.tfvars/.sh）、私钥块（含 PGP）、AWS Access Key ID、厂商前缀令牌（ghp_ / glpat_ / xox / sk_live_ / sk-proj- / sk-ant- / AIza 等）、带凭据的连接串（任意 scheme 的 `user:pass@`、JDBC 查询参数、Oracle thin）；否定正则锚定完整占位符，统一排除 fixtures/mock/examples/docs 等目录 |

请求源的覆盖是召回的下限：Python 同时覆盖 Flask（`args/form/json/headers/cookies/files`）
与 Django/DRF（`GET/POST/META/body/data/query_params`）；Java 覆盖 `getParameter/
getHeader/getQueryString/getInputStream/getReader/getParameterValues/getPathInfo/getParts` 与 `@RequestParam/@PathVariable/
@RequestHeader/@CookieValue/@RequestBody/@ModelAttribute/@RequestPart`、Spring WebFlux 的
`ServerWebExchange`/`ServerHttpRequest`，以及 `MultipartFile#getOriginalFilename`；
Go 覆盖 `r.URL.Query()` / `r.PostForm` / `r.MultipartForm` / `r.FormFile` / `r.PathValue` / `Header` / `Cookies` /
`Form` / `mux.Vars`、`r.Body`（含 `io.ReadAll` / `json.NewDecoder(...).Decode(&$TARGET)`）、gin 的
`c.Query/GetQuery/QueryParam/QueryArray/GetRawData` 与 `ShouldBind*`，以及 Fiber 的 `*fiber.Ctx` 方法；PHP 覆盖
`$_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES/$_SERVER`、`filter_input(_array)` 与 Laravel/Symfony 的
`$request->input/query/...`；JS 同时取属性（`req.query.x`）与整个请求对象（`req.query`，解构 `const { x } = req.query`
靠后者）、Koa 的 `ctx.query/params/request.body/headers/cookies`，以及 Next.js 的 `cookies()/headers()`（只收命名空间调用）。

Java 注解参数必须写成 `pattern-inside` 落在方法签名 + `pattern: $V` 的形式：单独把
`@RequestParam $T $V` 当 pattern 永远匹配不到（2026-12-16 实测 0 命中，见 §8）。
gin 的 `c.Query(...)` 用 `pattern-inside` 把 `$C` 绑定在 `*gin.Context` 形参上，否则
无约束的 `$C.Query(...)` 会把 `db.Query(sql)` 一起当源。**当前 Java 规则仅声明 `languages: [java]`（MyBatis XML 规则为 `[generic]`），Kotlin 暂未覆盖**
（此前 `[java, kotlin]` 声明已移除：同一个 rule 里塞 Kotlin 语法会让 Java 侧整条规则解析失败；
Kotlin 的注解形参 `fun f(@RequestParam x: String)` 等要覆盖只能拆独立规则再做）。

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
补请求源），P1 是按语言补高价值规则。规则数 26 → 57（当时的历史数据；2026-12-16 体检后为 60 条；2026-12-31 体检后为 62 条）。

```
semgrep --test semgrep/rules                     → 57/57 单元测试通过（当时）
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

生产环境的 runner 不走 `--test`，只走 `semgrep scan`，且每次扫描在 `<data>/cache/semgrep/` 下创建独立的
`settings-*.yml` 作为 `SEMGREP_SETTINGS_FILE`（扫完即删），不读写 `~/.semgrep/settings.yml`，因此不受这个冲突影响。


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
semgrep --test --config semgrep/rules semgrep/rules   → 60/60 通过（当时；新增 3 条规则 + 各处 fixture）
go test ./semgrep/                                    → ok（含 TestRunScansHiddenEnv / TestHiddenEnvTargets）
semgrep scan --config semgrep/rules .semgrep-tmp/probe → 26 → 36 条，errors: []
semgrep scan --config semgrep/rules server agent srcindex web/src
                                                      → 331 文件 14 条（13 条 go.path-traversal + 1 条 mock 数据；
                                                        mock 排除后 generic 规则在 web/src 为 0），errors: 2（既有 TS PartialParsing）
```

### 2026-12-31 第二轮复核修复

第二轮复核按"先证伪再修"处理了规则、后端、线索处置与导出：

- **规则**：为 Java / PHP / Python / JS 的 SSRF、XXE、模板、SQL、ProcessBuilder 等 sink 增加接收者/形参约束；
  Java 补 XXE 链式构造、WebFlux 源、Jackson 白名单判误、MyBatis XML 路径；PHP 补框架 SSRF（`wp_remote_*` /
  `Http` / Guzzle / `SoapClient`）、上传入口提示与变量 `tmp_name`、反引号/变量函数/`escapeshellarg`；Python 排除
  `string.Template`、处理 `defusedxml` 别名、pathlib 聚焦目标；Go 补 `r.Body`、Fiber、gin `ShouldBind*` 与
  `text/template`；JS 补 Koa、Next 命名空间、`_.set`、反序列化、fs 与 DOM XSS；Generic 补新键名、任意 scheme 连接串、
  否定正则与统一排除。confidence 按复核校准（见 §3），规则总数本轮为 60（随后的规则体检新增两条后为 62，见下节），fixture 同步补充。
- **后端加固**：`childEnv` 锁 Git 配置/清理 PATH；相对 `semgrep.bin` 绝对化并拒绝相对 runner；规则目录边界扩到整个
  `data` 目录及祖先/子目录并做 YAML/metadata 校验；默认排除/超大文件/`.env` 上限告警；版本输出与退出码收敛；
  `ErrorDetail` 相对化、`oneLinePath` 去 bidi；rename 重试、写盘后取消记 ok、`HasIndexSuccessBlock`；禁用/未配置改写旧
  INDEX、`unavailable`/`skipped` 保留旧元数据；规则缓存替换、复用比较 EngineVer；`rules_stale` / `config_error` DTO、
  429 `Retry-After`、`GET /leads` 配置错误 200、设置视图降级保留 Stored/RulesStored。
- **线索处置与导出**：新增 `task_lead_dispositions` 台账与 `report_finding`/`record_fact`/`add_intent`/`prove_goal`
  的来源/处置参数，`prove_goal`/`goal_met` 未处置 ERROR 闸门（`ARTEX_LEAD_GATE` 可关）；`graph_overview` 暴露
  disposed/unseen_*；`list_findings`/`list_facts` 过滤与来源字段、MD/HTML/CSV 导出带来源、归档纳入扫描与处置表、
  findings 状态触发器同步节点、自动复核 refuted 补否定 fact、历史/版本作用域提示与提示词迁移标记升级；导出文件名使用
  RFC 5987 `filename*` + ASCII 回退，`FindingFilename` 按 rune 边界截断。
- **前端**：轮询请求序号与 409 恢复、`rules_stale`/扫描时间、finding↔lead 来源展示、排序与后端一致、run 缺失但磁盘有
  线索提示、unavailable 文案、设置页检测/disabled/超时、mock 同步、展开态保持/搜索/分批渲染。
- **测试与 CI**：离线 Go 测试覆盖上述加固与处置流程；release `checks` 新增 `./server` Semgrep/线索/导出子集、
  `./report` 与 `./db` 的 Dedupe/Finding/Lead/Archive/SanitizeSemgrep 子集（均不依赖 PostgreSQL）；规则仍由 CI 的
  semgrep 1.157.0 执行 `--validate` / `--test`。

### 2026-12-31 规则体检与端到端加固（规则 62 条）

在第二轮复核基础上继续体检，规则总数 60 → **62**（Python 10 / Go 7 / JS 10 / Java 18 / PHP 11 / Generic 6）：

- **新增两条规则**：`audit.js.deserialization-taint`（从 command-taint 拆出：`yaml.load` / `unsafeLoad`、
  `node-serialize` / `serialize.unserialize`、`v8.deserialize`；hint 说明 js-yaml v4 的 `load` 默认安全，需按版本判断）
  与 `audit.python.xss-taint`（`mark_safe` / `Markup` / `HttpResponse` / `flask.Response` 等 HTML 输出 sink，
  `html.escape` / `markupsafe.escape` / `django.utils.html.escape` 判误报）。
- **规则质量与契约**：修正各语言规则的接收者/参数约束与 hint 文案；`audit-hint` 折叠空白后统一 ≤400 rune
  （当前最大约 389 rune：`audit.java.path-traversal-taint` / `audit.js.command-taint`，PHP `command-taint` 压缩至 344），
  由 `TestEmbeddedRulesMetadataContract` 遍历内置规则断言；自定义规则 metadata 的
  `category` / `subcategory` / `confidence` / `impact` / `audit-hint` 必须是 YAML 字符串标量，解析端容错。
- **后端与配置校验**：`InspectRulesDir` 校验目录存在、可读、含合法规则，限制单文件/总数（500）/总字节（32 MiB）并拒绝
  符号链接条目；保存设置非法时返回 400 且整体拒绝，已保存配置失效时 `GET /leads` 返回 `config_error`、设置接口返回
  `semgrep_config_error`；版本缓存 miss（引擎升级/切换/重启）不再复用旧结果；写盘后取消用独立短超时补写 `INDEX.md`；
  DB 瞬时读失败不改写旧成功 INDEX 块；Windows 隐藏 target 转相对路径、`taskkill.exe` 走绝对路径；根级
  `.npmrc`/`.netrc`/`.git-credentials`/`.pypirc` 显式纳入扫描面。
- **线索处置、闸门与导出**：`GET /leads` 新增 `key` / `dispositions` / `stats` / `dispositions_error`；`record_fact(lead_ref=...)`
  仅 `confidence=observed` 才记 refuted 并解除 ERROR 闸门；线索闸门识别 INDEX / `task_semgrep_runs` 过期状态，
  读台账失败 fail-closed；漏洞误报/忽略/重复或自动复核 refuted 时关联 confirmed 处置同步 refuted，删除漏洞时解绑并降级
  （触发器 + 代码兜底）；复核快照 `source_leads` 校验 INDEX 成功块与规则 hash；任务报告 Markdown 也输出来源规则/来源线索；
  发现页搜索支持 `source_lead` / `source_rule_id`；`Files=-1` 保留到 DTO 并显示「未提供」。
- **前端**：扫描线索页展示处置徽标、统计与筛选；设置页展示配置错误并降级引擎徽标，「重新检测」不再覆盖其他未保存编辑。
- **验证记录（2026-12-31，本地隔离环境 Semgrep 1.157.0）**：全部 62 条规则已用 `semgrep --validate` 验证
  **0 error**（62 rules），`semgrep --test` 全部通过（Go 7/7、JS 10/10、Python 10/10、Java 17/17 + XML 1/1、
  PHP 11/11、Generic 各 fixture 全部通过）。

仍然已知不覆盖（都是 semgrep CE 能力边界，不是规则写漏）：

- Kotlin 暂未覆盖：当前 Java 规则仅声明 `languages: [java]`（MyBatis XML 规则为 `[generic]`；Kotlin 声明已移除，避免 Java 侧规则被 Kotlin 语法影响）；Kotlin 注解形参 `fun f(@RequestParam x: String)` 需要单独的 Kotlin pattern，要补就得拆独立规则。
- Go 结构体绑定：`ShouldBind*` / `json.NewDecoder(r.Body).Decode(&$TARGET)` 已作为源按 `$TARGET` 变量处理；自定义解码器与嵌套字段仍需人工确认。
- Java `StringBuilder.append` 链：`String.format` 能穿透，`sb.append(x).toString()` 不能。
- Python FastAPI：入参是函数签名而非 `request` 对象，现有源没有对应形状。
- Java 注解源码里同时写 `events = [...]` 之类且标注在高阶场景时，`@RequestParam(...) $T $V` 只匹配普通形参位置；record / 构造器注入未验证。
