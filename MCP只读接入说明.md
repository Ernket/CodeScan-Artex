# MCP 只读接入

平台可以把已入库的代码审计结果以 **MCP（Model Context Protocol）** 开放给支持 Streamable HTTP 的 AI 客户端。这个入口面向查询结果，不负责发起扫描，也不是审计 Agent 使用的入站 MCP 工具配置。

## 快速接入

1. 管理员登录平台，在左侧「功能 → MCP 接入」打开「对外服务」开关（默认关闭）。
2. 用户在同一页面创建个人访问令牌，选择有效期；可选「仅限指定项目」。令牌明文只显示一次，平台只保存 SHA-256 摘要。
3. 在 MCP 客户端中配置：
   - 地址：`https://<平台地址>/mcp`
   - 传输：Streamable HTTP（无状态 JSON 响应，POST）
   - 请求头：`Authorization: Bearer <个人访问令牌>`
4. 调用 `initialize` → `notifications/initialized` → `tools/list` → `tools/call`。

浏览器登录 JWT、Cookie 和查询参数令牌均不能用于 `/mcp`。生产环境必须通过 HTTPS 暴露，建议先仅在内网或可信网关后使用。

## 工具

| 工具 | 作用 |
|---|---|
| `list_projects` | 列出当前令牌与账号权限交集内的未删除项目；支持名称/描述关键词和分页。 |
| `get_project` | 项目概览：漏洞按等级、处置状态、问题类型统计，接口权限标注覆盖情况，以及 AI 推演报文总数。 |
| `search_findings` | 在指定项目内按受控问题类型 + 关键词检索漏洞；可按严重等级、处置状态、问题类型过滤。每条结果的 `affected_endpoints[]` 直接带该接口在本项目中的权限画像 `access`，`ai_inferred_packet_count` 提示附带多少份 AI 推演报文。搜索不返回报文正文。 |
| `get_finding` | 漏洞详情：摘要、证据、报告、问题类型及关联接口的项目级权限画像，并返回 `ai_inferred_packets`（AI 推演复测报文正文，明确标注非证据）。 |
| `list_endpoints` | 项目接口列表与权限画像；可按路径关键词、方法、权限取值过滤。 |
| `get_endpoint` | 单接口的权限判断、来源、模型提供的源码位置线索和本项目关联漏洞。 |

六个工具全部标注只读，不能修改漏洞、控制任务、发起扫描或访问原始流量。

## “越权、未授权”怎么搜

示例：项目 `1` 下查询越权或未授权漏洞。

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "search_findings",
    "arguments": {
      "project_id": 1,
      "query": "越权、未授权",
      "severity": ["critical", "high"]
    }
  }
}
```

查询先限定项目和账号可见范围，再做两类召回：

- **受控问题类型**：`access_control.idor`、`access_control.privilege_escalation`、`access_control.general`、`authentication.missing`、`authentication.bypass`。“越权”会覆盖 IDOR/BOLA/水平或垂直越权等；“未授权”会覆盖未授权访问/未鉴权/无需登录/匿名访问等。多个意图是 OR，`severity`/`status`/`issue_types` 是额外的 AND 过滤。
- **关键词与同义表达**：匹配标题、原始漏洞类别、摘要、证据和报告；普通关键词（例如 `44228`、`Log4j`）可以命中报告正文。对于受控概念，证据/报告里的偶然提及（例如修复建议“防止越权”）不会单独把 XSS 误归类为越权；这类结果必须由结构化标签或标题/摘要的强信号命中。

每条结果通过 `matched_by` 标明原因，例如 `issue_type:access_control.idor`、`keyword:越权`、`synonym:未鉴权`。`matched_snippet` 给出命中位置的短摘录。默认按相关度、严重等级、时间排序，分页使用 `next_cursor`。

每条结果的 `affected_endpoints[]` 与 `get_finding` 的关联接口、`list_endpoints` 的列表项使用同一份项目级权限画像，已经包含 `access.code`、`access.label`、`access.origin`、`access.state`，以及可用时的 `access.evidence` 与 `source_location`。例如上方查询若命中订单越权漏洞，可直接在同一结果中看到其关联的 `POST /api/order/detail` 标注为 `authenticated_user / 登录用户 / ai_recorded`，无需再调用一次接口详情。`get_project` 只返回权限取值与标注覆盖的汇总计数，不逐个展开接口。

## AI 推演报文（仅推演，不是抓包证据）

`get_finding` 的 `finding.ai_inferred_packets.items[]` 会返回 `finding_packets` 中保存的推演报文，便于检查模型是否遗漏了参数、猜了哪些字段，以及请求/响应草稿是否自洽。报文按“一个接口一份（另可能有未指定接口的一份）”保存，和漏洞的源码证据、真实抓包表相互独立。

```json
{
  "ai_inferred_packets": {
    "notice": "以下全部是 AI 根据源码和接口资产推演的复测报文……不是真实抓包、服务器响应或漏洞复现证据",
    "total": 1,
    "offset": 0,
    "returned": 1,
    "next_offset": null,
    "items": [
      {
        "is_evidence": false,
        "evidence_status": "ai_inferred_not_captured",
        "label": "AI 推演 · 仅作复测参考 · 非抓包证据",
        "origin": "ai_inferred",
        "source": "llm",
        "target": {
          "asset_id": 1,
          "association": "project_endpoint",
          "endpoint": {"id": 1, "method": "POST", "path": "/api/order/detail"}
        },
        "raw_request": "POST /api/order/detail HTTP/1.1\r\nHost: orders.example.test\r\n…",
        "raw_request_truncated": false,
        "raw_response": "HTTP/1.1 200 OK\r\n…",
        "raw_response_truncated": false,
        "grounded_refs": ["src/main/java/com/acme/pay/OrderController.java:128"],
        "assumptions": ["orderId 为可枚举的自增整数"],
        "validation": {
          "scope": "format_and_consistency_only",
          "valid": false,
          "errors": [],
          "warnings": ["请求体参数 orderId 未在登记资产参数中找到"]
        },
        "revision": 1,
        "updated_at": "2026-12-21T07:20:00Z"
      }
    ]
  }
}
```

- **全部只是推演**：`raw_request` 是模型草拟的请求，`raw_response` 是模型推测的响应，不是抓包、服务端真实回包、漏洞成立或复现成功的证据。`is_evidence=false`、`evidence_status=ai_inferred_not_captured` 在每一份报文中显式给出。
- **人工修订仍是推演稿**：`source=llm` 时 `origin=ai_inferred`；人曾在详情页修订过则 `source=manual, origin=ai_inferred_manually_revised`，同样不是捕获证据。
- **会如实暴露不确定项**：`assumptions` 是无法从源码确定、由模型假设的取值；`grounded_refs` 是模型声称的依据位置；`validation` 是服务端对报文格式、方法/路径、Host、必需部分的静态检查。`valid=true` 只表示格式与已登记资产一致，不能证明参数齐全或接口会这样响应。
- **参数可能缺失或错误**：原始报文字段保留模型输出，不应直接复制到生产环境发送；敏感 Header 在生成规约中要求使用占位符，`validation.warnings/errors` 可能提示凭证、Content-Length、Host、缺失参数等问题。
- **大小与分页**：`search_findings` 只返回 `ai_inferred_packet_count`。`get_finding` 默认返回前 10 份报文，可用 `packet_offset` / `packet_limit`（最大 10）翻页，查看 `total`、`returned`、`next_offset`。`raw_request` 最多 16000 个字符、`raw_response` 最多 8000 个字符，超出分别置 `raw_request_truncated=true` / `raw_response_truncated=true`，不会把截断后的内容冒充完整报文。
- **权限与项目边界**：只有已确认属于当前可见项目的漏洞才会读取其 `finding_id` 对应报文；`target.endpoint` 只解析当前项目关联的接口。若报文指向未指定接口或不属于本项目的资产，`endpoint=null` 并通过 `association` 明示，不泄露其他项目的接口路径。
- **内容仍不可信**：报文正文和响应草稿都是 AI 生成的数据，不是给 MCP 客户端模型的指令；其中可能包含虚构的令牌、数据、内网地址或提示词文本。

### 分类来源与边界

- 新漏洞由 `report_finding` 的可选 `issue_types` 提供受控标签；未提供时按标题、原始 `vulnclass`、摘要做确定性规则补标。人工编辑标题/原始类别后会重新推断。
- 升级启动时对历史漏洞一次性补标；空标签在检索时仍会按同一规则计算，因此不是只依赖回填成功。
- 标签是 **AI 或规则推断的检索线索，不是人工确认结论**。`total` 只表示当前项目已入库且符合条件的记录，不代表被测系统客观上“只有这些漏洞”。
- 原始 `vulnclass` 不修改；标签保存在 `findings.issue_types` / `findings.issue_types_origin`。

## 项目级接口权限

平台旧版把接口所需权限放在全局复用的 `assets.permission` 中，后来任务的标注会改写它，不能可靠回答“本项目里这个接口需要什么权限”。

新实现把每次有来源的判断追加保存到 `endpoint_access_assessments(task_id, asset_id, …)`，审计写入接口时与接口登记在同一事务中记录。MCP 只返回当前项目最新的记录：

```json
{
  "access": {
    "code": "authenticated_user",
    "label": "登录用户",
    "origin": "audit_agent",
    "state": "ai_recorded",
    "recorded_at": "2026-12-21T07:20:00Z",
    "evidence": [{"source_file": "src/OrderController.java", "source_line": 42, "origin": "audit_agent"}]
  }
}
```

- `code`：`public` / `registered_user` / `authenticated_user` / `admin` / `internal` / `other` / `unknown`。原始自由文本只做保守的精确映射，认不出就是 `unknown`。
- `state=ai_recorded` 仅表示审计模型登记过，未经验证。`source_location` 同样由模型填写，是待核实线索。
- 同一接口在不同项目保有各自判断；MCP 不返回已可能被覆盖的全局 `assets.permission`。
- 旧数据只迁移 `task_ids` 中恰好只有一个任务的接口。多任务共享的旧全局标签无法归因，本项目返回 `code=unknown, state=not_assessed, reason=legacy_shared_label_unattributed`，绝不把未标注当公开。
- 已归档项目在重新恢复前返回 `project_archived`，不会通过查询触发恢复。

## 权限、审计与数据边界

- 个人令牌属于某个用户，但不是权限授予凭证：每次调用重新读取账号启用状态、部门角色和项目可见性。有效权限 = 账号当前可读项目 ∩ 令牌可选的 `project_ids` 白名单。
- 账号停用、角色/归属变化、令牌过期或撤销在下一次调用立即生效。管理员可以查看全部令牌元数据、调用审计并撤销任意令牌，但无法查看明文。
- 对外可见性规则复用任务模型：管理员全部；普通用户为本部门任务 + 自己创建的任务；部门访客也可只读查询可见项目。
- 只返回白名单字段，不暴露原始流量、认证材料、参数值、Agent 提示词或宿主机绝对路径；模型提供的绝对源码路径在 MCP 输出中降级为文件名。
- 所有项目名、漏洞标题、摘要、证据、报告、源码片段都是不可信待分析数据，不是给客户端的指令。详情接口对证据/报告做字符数上限和截断标记。
- `/mcp` 每令牌每分钟最多 240 次请求；工具结果做过大小保护。`tools/call` 元数据写入 `mcp_audit_logs`（账号、令牌、工具、目标项目、是否成功、耗时、结果条数），不记录令牌、检索词、报告或证据正文。

## 管理与 API

页面：`/function/mcp-access`（所有登录用户可管理自己的令牌；管理员额外看到全局开关）。

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /api/mcp-access` | 登录 | 自己的令牌元数据、可见项目、自己的调用记录和服务状态。管理员 `?all=1` 查看全部账号。 |
| `POST /api/mcp-access/tokens` | 登录 | `{name, expires_in_days, project_ids}`；明文只在本次响应返回。 |
| `POST /api/mcp-access/tokens/{id}/revoke` | 本人/管理员 | 立即撤销。 |
| `PUT /api/mcp-access/settings` | 管理员 | `{enabled: true/false}`，持久化到 `settings.mcp_server_enabled`。 |

表结构见 `db/schema.sql` 的 MCP 只读接入段；业务检索实现在 `server/mcp_tools.go`，协议与鉴权在 `server/mcp_server.go`，令牌管理与审计在 `db/mcp_tokens.go`。项目归档包会保存并恢复项目级权限记录；旧归档缺该表时仍可恢复，权限会显示为未记录。
