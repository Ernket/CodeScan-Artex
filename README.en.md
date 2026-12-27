<div align="center">

# SCA Audit

An LLM multi-agent **static code audit platform** (Go backend + Next.js frontend)

[简体中文](README.md) ｜ **English**

</div>

---

<div align="center">

| Official account |
| :---: |
| <img src="screenshots/gzh.jpg" width="240" alt="Official account" /> |
| Scan to follow "E条咸鱼" and get in touch to join the group |

</div>

---

## What it is

SCA Audit splits "auditing a repository" into **parallelizable intents** and hands them to multiple LLM agents that read the source code statically. The results are written into two traceable graphs: the **asset graph** (what this system exposes) and the **exploration graph** (how we reached each conclusion step by step).

What separates it from a scanner is the **output**:

| | Scanner / SAST rules | SCA Audit |
| --- | --- | --- |
| Input | Code | Code (**read-only**) |
| Output | List of rule hits | **Endpoint inventory + required permission per endpoint**, findings (with `file:line` + code snippet), dependency reachability verdicts |
| Basis | Pattern matching | Full **data flow**: where the parameter comes from → whether it passes validation → whether it reaches the sink |
| False positives | Manual triage | **Automatic review** (black-box grading) + independent session, tri-state verdict written back to the finding |
| Process | Black box | Exploration graph + every tool call recorded, reproducible |

The platform can also invoke **Semgrep** internally (57 rules embedded in the binary; the engine itself is not bundled and only runs after you install it and point the configuration at its executable), but only as a source of **candidate leads**: a lead = a dangerous location + a possibly controllable source. A hit never becomes a finding by itself and never enters the findings list — it must be verified by an agent against the actual data flow (entry → parameter → sink).

**Static analysis only.** **During an audit run** an agent issues no network requests, executes no system commands and performs no runtime verification — every conclusion must be backed by source evidence. This is not enforced by prompts but **physically removed at the tool-assembly layer** (see below).

The platform itself can spawn two more **optional local subprocesses** (Semgrep and OWASP Noir; neither is bundled, each runs only after explicit configuration), both equally zero-egress: Semgrep runs with `--metrics=off` / `--disable-version-check` and accepts only a local `--config` (rules come from the embedded directory, never `p/...` cloud rules); Noir runs with a one-off `NOIR_HOME` and an empty `NOIR_AI_KEY`, so machine-level AI / probe settings cannot leak in.

The only exception is **source transport by the platform itself**: when creating a task, the server may download the archive of a public repository from GitHub or GitLab (`githubsrc/`), producing a source directory identical to a manually uploaded zip. That path only reaches `github.com` / `api.github.com` / `codeload.github.com` / `objects.githubusercontent.com` / `gitlab.com` (domain allowlist + per-hop redirect validation + rejection of loopback/private/link-local addresses at dial time), and it never accepts an arbitrary user-supplied URL — the request URL is rebuilt from the parsed `{provider,path,ref}`, so there is no SSRF surface. Agents get zero extra permissions: the download happens before the agent starts, and the agent still only sees local read-only source.

---

## Security boundary (hard lines)

`agent/codeaudit_tools.go` is the single source of truth for "what an agent can call". On the tool-source side there are **three lines of defense**, plus a write-side interception layer as a backstop:

**① The agent's generic toolset is built from exactly 7 local file tools**

```
Read · Write · Edit · MultiEdit · LS · Glob · Grep
```

There is no `Bash`. There is no `WebFetch` / `WebSearch`. Everything else is the platform's own domain tools (register asset, write back to graphs, register finding, dependency lookup, re-review verdict).

**② The assembly layer no longer injects dangerous sources**

`server/hostTools()` returns no traffic tools, custom tools or MCP; `server/assembly.go` no longer expands MCP servers — so **not even `mcp__*` tools appear in an agent's tool list**.

**③ Backstop denylist: configuration cannot bypass it**

Even if someone stuffs dangerous tools into the DB `tools` table, visibility config or host tools, they are stripped by name in the last step of `AugmentTools`:

```go
var codeAuditDeniedTools = []string{
    "bash", "shell", "shell_session", "sleep", "monitor",
    "webfetch", "websearch", "web_search", "fetch", "curl", "wget", "http", "http_request",
    "command", "script",              // command / script kinds of custom tools (the http kind's key is "http", already covered above)
    "task", "taskoutput", "taskstop", "tasklist",   // sub-agents would recursively carry the above capabilities
    "mcp__*", "traffic_*",
    "intercept_execute", "intercept_approve",
    "browser*", "playwright*", "selenium*",
    "nmap*", "nuclei*", "sqlmap*", "ffuf*", "dirsearch*", "hydra*", "metasploit*",
    "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp", "test_custom_tool",
}
```

**④ The write side has interception rules**

The audited source code is evidence; any modification makes conclusions irreproducible. Built-in rules match the **serialized tool input** by priority, and the first hit wins; rules can be disabled, edited or deleted under "System Settings → Command Interception":

| Priority | Rule | Matches |
| --- | --- | --- |
| 100 | Destructive system commands | `rm -rf`, deleting critical system directories, `mkfs`, `dd of=/dev/*`, fork bomb, `shutdown` / `reboot`, `kill -9 -1`, `shred` / `wipe`, flushing firewall rules |
| 90 | Destructive database operations | `DROP DATABASE/TABLE/...`, `TRUNCATE`, Mongo `drop`, Redis `FLUSHALL` / `FLUSHDB` |
| 80 | HTTP DELETE requests | `curl -X DELETE`, Python `requests.delete(`, `method: 'DELETE'` |
| 80 | Clear / delete style endpoints | `/clear`, `/wipe`, `/delete...`, `/remove...` and similar |
| 80 | Data exfiltration pipes (off by default) | command output piped out through `curl` / `wget` / `nc` |

By default the interception layer covers `Write` / `Edit` / `MultiEdit` (`Bash`, `WebFetch` and `shell_*` do not exist at this platform's assembly layer at all). Calls hitting `deny` are rejected outright and logged under the task's "Interception approvals"; only `ask` rules suspend execution for manual decision.

---

## Screenshots

| Dashboard (overview / token usage / activity stream) | Task list |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard.png) | ![Tasks](screenshots/tasks.png) |

| Task · run detail (sessions / tool calls) | Exploration chain (intent · fact · finding lineage) |
| :---: | :---: |
| ![Sessions](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| Findings (cross-task aggregation · grouped by severity / task) | Finding review (tri-state verdict + per-item evidence) |
| :---: | :---: |
| ![Findings](screenshots/findings.png) | ![Re-reviews](screenshots/retests.png) |

| Test assets · endpoints and their **required permissions** | Asset coverage graph (force-directed · tested highlighted · node collapsing) |
| :---: | :---: |
| ![Endpoint assets](screenshots/assets.png) | ![Asset coverage](screenshots/assets_test.png) |

| Third-party dependencies (inventory / class index / on-demand decompilation) | Human in the loop chat |
| :---: | :---: |
| ![Dependencies](screenshots/deps.png) | ![Chat](screenshots/chat.png) |

| Agent management (prompts / tools / skill visibility) | LLM config (multiple profiles · rotation and backoff) |
| :---: | :---: |
| ![Agents](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| Backend logs (tool calls / interception / dependency indexing) | Scan leads (Semgrep · status line + severity filter) |
| :---: | :---: |
| ![Logs](screenshots/logs.png) | ![Scan leads](screenshots/leads.png) |

| Lead detail ("how to disprove it", verified one by one) | Automatic finding review (auto badge · severity change) |
| :---: | :---: |
| ![Lead detail](screenshots/leads-detail.png) | ![Automatic review](screenshots/auto-review.png) |

| System settings · external route recognition (OWASP Noir, optional) |
| :---: |
| ![Noir](screenshots/settings-noir.png) |

---

## How an audit runs

### Engine and intent lifecycle

The engine is an **event-driven** loop: any graph change wakes the planner, the planner dispatches intents, workers claim intents, execute them and write back, and the write-back triggers the next round — until the goal is proven (`prove_goal`).

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as source / deps directory
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (prefetched graph_overview + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 — no new direction means done
  W->>FR: claimNext
  W->>DB: load raw assets of the intent's asset_ids as initial context
  W->>PX: read source locally (Read / Grep / Glob)
  PX-->>W: file content (fully logged)
  W->>DB: write back fact / asset / finding + one activity per step
  DB-->>EV: graph changed
  EV-->>P: wake again (closed loop)
```

> **A worker's working directory** is its intent directory `tasks/<taskID>/i<intentID>`, so source code lives in `../source` and third-party dependencies in `../deps`.

### Dual-graph architecture: exploration graph + asset graph

The system separates "**what to investigate**" from "**how far we have got**" into two independent graphs joined by anchors:

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per task · progress chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (global · ground truth)"]
    direction TB
    APP["app"]
    EP["endpoint<br/>(with required permission)"]
    LEG["root_domain / subdomain / ip / service<br/>(legacy data types kept)"]
    APP --> EP
  end
  I1 -. anchor .-> APP
  F1 -. anchor .-> EP
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

- **Asset graph (global)**: one shared ground-truth asset store across tasks; `exploration_anchors(node_id, asset_id)` anchors exploration nodes to concrete assets. Code auditing mainly produces **`app`** and **`endpoint`** nodes; an endpoint carries `url / method / params / permission / file / line`. Parent-child relations and dedup keys are all computed by the program — agents only submit raw information.
- **Exploration graph (per task)**: nodes are `goal / intent / fact / finding / hint`, linked by `spawns / derived_from / yields / proves` into a **lineage chain** answering "which direction derived from which facts, and which findings it produced".
- With the two graphs joined, you can go from an investigation direction to the endpoints it examined, or from one endpoint back to which intents read it and which facts they produced — this powers **asset test coverage** and the **asset coverage graph** (in-scope assets with tested ones highlighted).

### Endpoint permission determination (the platform's core output)

Every endpoint gets a "**who can call it**" verdict, six levels:

`public` / `registered user` / `authenticated user` / `admin` / `internal` / `other`

Basis, in priority order: ① gateway allowlist (outermost; a hit means "public") ② class/method-level auth annotations (`@PreAuthorize`, `@Secured`, ...) ③ in-house auth utility classes and interceptors ④ route groups and middleware registration scope.

Two rules that are easy to get wrong — the platform records the boundary that **actually takes effect** in code:

- **Middleware fallbacks are misleading**: on paths where the gateway only validates token validity, an unannotated backend endpoint is effectively "authenticated user", not "admin" — endpoints where "declared permission ≠ effective permission" are reported separately.
- **An endpoint with no auth check at all that is not in an allowlist exemption is always treated as "internal"** — unauthenticated, intranet-only and debug/admin endpoints are the most important findings.

### Third-party dependencies (SCA) and reachability

`deps/` under a task directory is an **inventory + on-demand decompilation output**, distinct from `../source`: by default no jar is decompiled, so it usually only contains `../deps/INDEX.md` (dependency inventory) and `../deps/index/classes.txt` (class-name index).

The right order for reading dependency source is three steps, not blind scanning:

1. First `Grep ../deps/index/classes.txt` to locate "which dependency contains this class" (cheap);
2. Use `list_dependencies` to see coordinates, versions and source status;
3. **Only for the one dependency that truly matters**, call `ensure_dependency_source(gav="group:artifact:version")`; it turns that jar into readable source and returns the **path on disk** (it does not dump the whole package into context). Then `Read` / `Grep` that path yourself.

> In practice decompiling a 1.7 MB jar takes 40–60 seconds, so the platform deliberately does not offer "decompile everything". **Decompiled output is not the original source** (line numbers, structure and variable names may differ) and must be cited as such.

**The decompiler ships with the platform**: CFR 0.152 (MIT) is `go:embed`-ed into the `artex` binary and extracted to `data/cache/decompiler/` on first use, so you never download a decompiler jar — a **JRE 8+** on the machine is enough for step 3. To swap in a newer CFR or Vineflower, drop the jar into `data/tools/` to override the bundled version (see "Java dependency reading and decompilation"). Even with no Java at all, the inventory and class index still work; only that step reports unavailable.

**Three reachability steps** (all required before it counts as a finding):

| Step | How | Typical case that fails |
| --- | --- | --- |
| ① Version match | Coordinates and version in `pom.xml` / `build.gradle` fall in a known vulnerable range | **This is only a candidate, not a conclusion** |
| ② Call site reachable | `Grep` whether the component's classes are `import`ed / called by business code | No import → ruled out immediately |
| ③ Input controllable | At the matched call site, does the argument come from a request or external data | Argument is a constant / internal trusted value / already allowlist-constrained |

Only when all three pass is it registered as a finding. **Reporting purely because a version matches a CVE, or because "string concatenation is used", is explicitly forbidden** — suspects may only be recorded as "doubtful / to be verified".

### Static scan leads (Semgrep): candidates, not conclusions

The platform ships a set of Semgrep rules **written for code auditing** (57 rules: Java / Python / PHP / Go / JS plus generic secrets), embedded into the binary via `go:embed` — no Registry fetch. These built-in rules are the default; you can also point `semgrep.rules_dir` / `ARTEX_SEMGREP_RULES_DIR` or the system-settings page at your own rule directory (`.yml` / `.yaml`, subdirectories included), which is read directly on every scan so rule edits take effect on the next scan without rebuilding. A scan is triggered asynchronously when source upload finishes and again when a task starts; results go to `sourceref/index/leads.txt` and a marker block in `sourceref/INDEX.md`. The task detail's "Scan leads" tab visualizes the same data.

A lead has only three elements — **rule → `file:line` → severity** — plus one sentence on "**how to disprove it**": the part the scanner cannot see and that must be checked in source. For example, `java.sql-concat-taint` expands to "confirm the concatenated value comes from `@RequestParam`; if it goes through a `PreparedStatement` `?` placeholder or MyBatis `#{}`, mark it a false positive".

Three boundaries:

- **A lead is not a finding**: it writes no findings, changes no status and is never used as evidence by automatic review. Counts always show the total; the severity filter only affects the current view, and hitting `max_leads` (400 by default) is stated explicitly ("only the first N kept").
- **The scan surface can be narrowed by the repository itself**: Semgrep CE reads `.semgrepignore` at the source root, and when a `.git` directory exists it scans only git-tracked files. The platform warns about this in the status line, `INDEX.md` and logs, but **never modifies the evidence tree** (deleting an ignore file would be tampering with evidence).
- **Zero egress**: `--metrics=off`, `--disable-version-check`, and `--config` only accepts a local rules directory; `// nosemgrep` is disabled too (`--disable-nosem`), otherwise one comment in the audited code could delete its own lead.

Status is one of `running / ok / failed / unavailable / skipped`, and none of them affects the audit itself: a configured engine that is unavailable (`unavailable`), a timeout or a crash only means the agent has one reference less, and you can hit "Rescan" at any time. When no engine is configured the feature is simply not enabled: nothing is scanned, no status row is written, and the "Scan leads" tab explains how to enable it.

The Semgrep engine and the Python environment it needs are **not bundled** (just like OWASP Noir): install it yourself when needed (for example `pip install semgrep`), then point "System Settings → Static scan leads · Semgrep" or `config.json` (`semgrep.bin`) / `ARTEX_SEMGREP_BIN` at the executable to enable it. An empty `bin` means disabled — the platform never searches PATH implicitly and never looks for a `semgrep/` directory next to its executable.

Rules use the built-in packs by default. When `rules_dir` is set (in `config.json`, `ARTEX_SEMGREP_RULES_DIR`, or the system-settings page), **only** that directory's `.yml` / `.yaml` files are used and the built-in packs are no longer loaded. The directory is re-read and hashed on every scan, so editing/adding/removing rule files takes effect on the next upload, task start or manual "Rescan" — no rebuild, restart or cache clearing needed. A configured but unusable directory (missing, not a directory, or containing no rule files) fails that scan with a clear reason instead of silently falling back to the built-in rules.

### Endpoint inventory: built-in index + optional OWASP Noir

The built-in endpoint index (regex + route inventory) is **always available**; OWASP Noir is an optional enhancement and is **not bundled** — it is a standalone executable you point at in `config.json` (`noir.bin`) or under "System Settings → external route recognition" (a directory works too; the platform looks for `noir.exe` / `noir`).

When enabled the platform runs `noir scan <srcRoot> -f json --no-log` and converts `endpoints` into `routes.txt` rows (method / path / `file:line`), normalizing framework-specific parameter shapes: Django `<int:pk>`, Rails / Express `:id` and Spring `{id:[0-9]+}` all collapse to the same placeholder so one endpoint is not recorded several times.

It is **best-effort**: no config, a missing binary, a timeout (120 seconds by default) or a crash only falls back to the built-in index and never fails a task; `INDEX.md` states "Noir not effective: reason". The index also stores a fingerprint of the external tool (path / size / mtime), so toggling Noir or swapping the binary rebuilds the index instead of mixing rows from two sources into one denominator.

> The Noir subprocess receives a one-off `NOIR_HOME` and an empty `NOIR_AI_KEY`: otherwise Noir reads the user's machine-level `config.yaml`, whose AI provider / passive scan settings could ship the audited source to an LLM or fire probes at it. Endpoint extraction here must be **purely static**.

### Finding review (automatic + manual · tri-state verdict)

As soon as a finding is persisted by `report_finding`, the platform **automatically** starts an independent review session (agent `finding_reviewer`, labelled "automatic finding review" in the UI): it treats the original report as a document handed over by an external vendor, **tries to disprove it first, then grades it**, and additionally answers a question code auditing cannot answer — **how severe is this finding from a black-box attacker's point of view**. Manual review (`retester`) remains available from the finding detail page.

| | Automatic review (`finding_reviewer`) | Manual review (`retester`) |
| --- | --- | --- |
| Started by | platform, after `report_finding` persists a finding (serial queue) | a human, from the finding detail page |
| Reads | finding snapshot: original evidence / report / anchored asset / attack packets / source root | same, with the human's focus |
| Verdict | `confirmed` / `refuted` / `inconclusive` | same |
| Severity change | **yes**: `confirmed` must carry a `severity`, written back to the finding and graph node in one transaction | no, verdict only |

Automatic review first loads the `pua` skill to red-team the original report, then judges the **black-box attack chain** in three segments: **entry reachable** (is the anchored endpoint really exposed? an endpoint marked "internal", called only over intranet RPC, or an admin console with no external entry gives a black-box attacker no starting point) → **input controllable** (if the id / token / order number the chain needs cannot be obtained or enumerated from outside, the chain breaks here) → **impact achievable** (reading your own data is not impact). Any broken segment **must downgrade** the severity, and the evidence must name the exact line or external condition where it breaks.

> **A downgrade is a normal conclusion, not laziness.** An injectable `findUserById(id)` is not automatically critical — if that id only appears in the response of another admin-only endpoint, a black-box attacker has no starting point at all.

On `confirmed` the finding status becomes "confirmed" and the severity is set to the reviewed value; `refuted` becomes "false positive"; `inconclusive` (missing source, unreadable decompilation) keeps both status and severity:

| verdict | Meaning | Effect |
| --- | --- | --- |
| `confirmed` | The finding is real: trigger path, controllable input and dangerous operation all hold | status → confirmed, severity → reviewed severity |
| `refuted` | The finding does not hold: evidence refuted or insufficient | status → false positive, severity unchanged |
| `inconclusive` | Missing source or evidence; cannot decide (must state what is missing) | status and severity unchanged |

Before writing back, the finding snapshot (`status` / `severity` / `evidence_version`) is checked: if the finding changed during the review, only the conclusion is kept and neither status nor severity is written back. Whether a finding already has an automatic review for its **current** evidence is also decided by `evidence_version`, so an old conclusion never masquerades as one about new evidence. The same finding with the same evidence never starts a duplicate session.

Original evidence and reports are always preserved; a review only appends an independent conclusion.

### Process-level information exchange between workers

In a deep audit, many valuable observations (an entry point without auth, a parameter never validated along the way, a config overridden by another profile) appear in a worker's **execution process** but may never become a formal fact. To avoid duplicated work, workers can **search each other's process traces across work**:

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"activity per step"| ACT[("exploration graph · activity trace store")]
  WB["worker B (intent #34)"] -->|"activity per step"| ACT
  WC["worker C (intent #56)"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) matching steps from A/B (excluding self)"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) return the full trace content"| WC
```

So even when the exploration graph has no matching fact yet, later workers can reuse observations from other workers' traces — **information flows between workers at the granularity of "execution process"**, while the boundary stays the same (each worker still only handles its own intent).

### Multi-round shared todolist in the planner → a stable audit chain

Real audit chains often **have dependencies** (e.g. confirm an entry point is unauthenticated → trace whether that entry's parameters are controllable → walk the call chain to the sink → conclude the finding holds), and dispatching everything in parallel at once only creates chaos. The planner therefore keeps a **task-scoped, cross-wakeup shared plan todo list**:

```mermaid
flowchart TB
  subgraph TODO["Shared todolist (task-scoped · persists across wake-ups)"]
    direction LR
    T1["1 Entry points and auth surface　[done]"]
    T2["2 Parameter controllability　[in progress]"]
    T3["3 Data flow to sink　[blocked on prerequisite]"]
    T4["4 Finding attribution and rating　[blocked on prerequisite]"]
    T1 -.prerequisite met.-> T2 -.-> T3 -.-> T4
  end
  R1["wake-up 1　dispatch intent ①"] --> T1
  R2["wake-up 2 (① produced facts)　dispatch intent ②"] --> T2
  R3["wake-up 3 (② produced facts)　dispatch intent ③"] --> T3
```

Each round only dispatches intents for the next step whose prerequisites are complete and whose dependent facts exist, updating the list as it progresses. So the audit chain still **advances stably, without duplication or reordering** in an environment of "event-driven + a fresh session on every wake-up".

### Two layers of agents: orchestration loop + standalone audits

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed-ed into a single binary)"]
    UI["dashboard · tasks · findings · test assets · coverage graph · chat · system settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*　JWT auth　SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager　task / engine / store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals　goal decomposition + audit scope discovery"]
    PL["planner　planning (sole intent producer)"]
    WK["worker　executors ×N"]
    MA["mainagent　human in the loop"]
    PT["standalone audit　one agent walks the whole chain"]
    RT["finding re-review　automatic finding_reviewer / manual retester"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["asset graph　assets / companies / task_scope"]
    EGRAPH["exploration graph　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    WS["source archive extraction / task workdir"]
    DEPS["dependency inventory / class index / on-demand decompilation"]
    STATIC["static leads　semgrep → leads.txt · endpoint index (built-in / optional noir)"]
    GUARD["interception rules　tool-input matching gate"]
    ENR["asset / finding　persistence"]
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
  WK -->|"Read / Grep / Glob fully logged"| WS
  WK --> DEPS
  WK --> STATIC
  WS --> STATIC
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **frontend** | Next.js static export, `go:embed`-ed into a single binary; visualizes tasks / assets / exploration chains / coverage graph, plus human-in-the-loop chat |
| **server** | `net/http` routing + JWT auth + SSE; `Manager` owns the lifecycle of tasks, engines and DB stores |
| **engine** | one `plannerLoop` + N worker goroutines per task; intent claiming, timeout / pause / drain |
| **agent** | orchestration loop of goals / planner / worker / mainagent, plus three single-brain agents: standalone audit, manual finding review and automatic finding review |
| **db** | Postgres persistence of the dual graphs (pgx); schema is created idempotently from `go:embed`-ed sql on every start |
| **support** | source archive extraction and workdirs, dependency index and on-demand decompilation, static leads (Semgrep) and endpoint index (built-in + optional Noir), interception gate, skills / memory / reports |

---

## Installation

> Requires **PostgreSQL** and **Go >= 1.26**; embedding the frontend additionally requires **Node.js / npm**. An **LLM** must be configured (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or set it in the UI; for compatible endpoints, set `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_MODEL` — see "Model configuration (LLM)"). Decompiling dependency source needs **Java (JRE 8+)** on the machine; the CFR decompiler is compiled into the binary, no extra download needed. **Semgrep and OWASP Noir are optional external tools and are not bundled**: install them yourself when needed and point the system settings or configuration at their executables to enable them.

### Build from source (the only installation method)

```bash
git clone https://github.com/Ernket/CodeScan-Artex.git
cd CodeScan-Artex
cp config.example.json config.json   # fill in the database connection
# 1) frontend static export
cd web && npm ci && npm run build:static && cd ..
# 2) copy into the embedded directory
cp -r web/out server/webui/dist
# 3) build (-tags embedui embeds the frontend)
CGO_ENABLED=0 go build -tags embedui -trimpath -o codescan-artex ./cmd/artex
# 4) start
./start.sh                           # → http://localhost:7878
```

You can also just run `./install.sh`: it asks for the database connection interactively → generates `config.json` → builds and starts.

> Start it with `start.sh` / `start.bat` rather than running `./codescan-artex` directly. The script is a supervisor: when the process exits unexpectedly it decides by exit code whether to restart.
> To run it in the background: `nohup ./start.sh >artex.log 2>&1 &`.

Visit `/setup` on first access to set the admin password.

### Accounts, departments and permissions

The platform is multi-user: accounts live in the `users` table (`is_admin` distinguishes admins from regular users), and tasks are isolated by **department**.

- **Admin**: account management (create, change password, disable, promote/demote), department management (create departments, assign members' departments and roles), and can see all tasks.
- **Regular user**: only sees tasks they created and tasks under their own department.
- **Department roles**: `owner` can chat and create/pause/delete tasks; `visitor` is read-only — cannot chat, create tasks, or pause/delete.
- On first deployment visit `/setup` to create the admin; if a password is later forgotten, use the reset script in the repo (it updates the bcrypt hash directly in the DB, no restart needed):

```bash
./reset-password.sh                          # resets admin by default, prompts for the new password
./reset-password.sh -u someone -p 'NewPass!' # reset a specific account
```

---

## Updating

> Upgrading only replaces the binary, never the data: the Postgres database, `./data` (`jwt.key` etc.) and `./skills` are preserved. **Database migrations need no manual step** — `artex` re-runs `schema.sql` idempotently on every start (including `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`), i.e. "restart is the migration". Still, back up `./data` and the database before upgrading.

### Update by rebuilding from source

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -trimpath -o codescan-artex ./cmd/artex
# restart ./start.sh
```

Or just run `./update.sh`: optional `git pull` → rebuild the frontend → rebuild the binary, then restart the process.

---

## Configuration

**Database** (`config.json`, or override with the `ARTEX_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or fill it in on the "LLM config" page in the UI. For all fields, base URLs and precedence, see "Model configuration (LLM)" below.

**Concurrency**: the number of work agents per task is configured in "System Settings" (default 3).

**Common environment variables**:

| Variable | Purpose |
| --- | --- |
| `ARTEX_PG_DSN` | Full Postgres DSN; takes precedence over `config.json` |
| `ARTEX_SKILL_DIR` | Skill root directory (defaults to `skills/` next to the executable) |
| `ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` | Set LLM provider / model / endpoint (effective only when no UI profile is active) |

**Common start flag**: `./start.sh -addr :7878` (`-addr` for frontend + API, default `:7878`). The start script passes arguments through to `artex` verbatim.

### Model configuration (LLM)

Two ways — use either:

- **UI (recommended)**: open the "LLM config" page → "Model profiles", create a profile and mark it active. Multiple profiles are supported, with optional polling and failover; agents or tasks can also be bound to a specific profile.
- **Environment variables**: suited to containers / headless deployments, read at startup.

> **Precedence**: an active UI profile stored in the database takes precedence over the environment; `ARTEX_LLM_*` is only read when there is no active profile in the database. If you have already configured a profile in the UI, changing the environment variables has no effect.

Environment variables (`FromEnv()` in `agent/provider.go`):

| Variable | Purpose |
| --- | --- |
| `ARTEX_LLM_BASE_URL` | Endpoint base URL. For OpenAI format, include `/v1` (e.g. `https://your-host/v1`); the provider appends `/chat/completions` or `/responses`. For Anthropic format, use the host root; the provider appends `/v1/messages`. |
| `ARTEX_LLM_MODEL` | Model ID |
| `ARTEX_LLM_PROVIDER` | `anthropic` (default), `openai`, or `openai-responses`; inferred from the key that is set when left empty |
| `ARTEX_LLM_PROXY` | Optional `http`/`https`/`socks5` proxy. Empty means direct — it does not fall back to `HTTP_PROXY` / `HTTPS_PROXY`. |
| `ARTEX_LLM_STREAM` | Optional; `false` / `0` / `off` / `no` disables streaming and switches to non-streaming mode |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | Credentials for the matching format (`anthropic` reads only the former; `openai` / `openai-responses` read only the latter) |

**Compatible endpoints**: any service speaking an OpenAI- or Anthropic-compatible protocol works (self-hosted gateways or hosted third-party models); the model must support tool/function calling. With environment variables, set the base URL to the root path as listed above; in the UI, a full endpoint URL also works — the suffix (`/chat/completions`, `/responses`, `/v1/messages`) is stripped automatically.

**UI profile fields**: format, model, base URL, API key, proxy, custom session header (per-session id for prompt caching / sticky routing), context window (K tokens), rate limits (per second / per minute), streaming / non-streaming, `max_tokens` and its field name (`max_tokens` / `max_completion_tokens`), `thinking` toggle, `reasoning_effort` level, retries and backoff. If a gateway's SSE implementation is incomplete, turn streaming off.

### Java dependency reading and decompilation (optional)

Reading third-party jars requires `java`. **The decompiler is built in**: CFR 0.152 (MIT) is compiled into the binary and extracted to `data/cache/decompiler/` on first use, so any JRE (8+) on the machine enables on-demand decompilation without downloading any jar.

**It works without java too** — the dependency inventory `INDEX.md` and the class index `index/classes.txt` are always available and `list_dependencies` still returns coordinates, versions and source status; only "on-demand decompilation" reports unavailable.

Probe order: **explicit config / environment variable → jars under `<data>/tools/` → bundled CFR → `java` on PATH**. A jar placed in `<data>/tools/` (e.g. a newer CFR or Vineflower) takes precedence over the bundled version.

| `config.json` (`java.*`) | Environment variable | Description |
| --- | --- | --- |
| `java_path` | `ARTEX_JAVA_PATH` | The `java` executable; empty means search PATH |
| `vineflower_jar` | `ARTEX_VINEFLOWER_JAR` | Vineflower (needs JRE 17+, multithreaded, better support for modern Java, **preferred**) |
| `cfr_jar` | `ARTEX_CFR_JAR` | CFR (runs on JRE 6+); empty uses the bundled 0.152, with `<data>/tools/cfr-*.jar` taking precedence |
| `timeout_seconds` | `ARTEX_DECOMPILE_TIMEOUT` | Per-jar decompilation limit, default 180 seconds |
| `max_heap` | `ARTEX_DECOMPILE_MAX_HEAP` | JVM heap cap for decompilation, default `2g` |
| `local_repo` | `ARTEX_JAVA_LOCAL_REPO` | Local Maven repository (usually `~/.m2/repository`), **read-only** |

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

With `local_repo` configured, tasks can pull jars from the local repository by `group:artifact:version` (**hard-linked** into the task's own `deps/jars`, never written back to the repository) instead of uploading them manually each time — this is what makes "configure once, benefit every task" work. A wrong repository path degrades to "upload only" and does not break dependency handling as a whole.

The version, origin and SHA-1 of the bundled CFR are recorded in [javadeps/tools/CFR-LICENSE.txt](javadeps/tools/CFR-LICENSE.txt); its MIT license is distributed as `CFR-LICENSE.txt` with the release archive.

### Static scan leads (Semgrep, optional)

Semgrep is **not bundled** (the rule packs are still embedded in the binary, but the engine and the Python environment it needs are installed by the user, e.g. `pip install semgrep`). An empty `bin` means disabled — the platform neither searches PATH implicitly nor auto-discovers a `semgrep/` directory next to its executable; tasks keep working and the "Scan leads" tab simply says the feature is not enabled, with no status row written. Scanning starts only after you point "System Settings → Static scan leads · Semgrep" or any source below at the installed semgrep executable (a directory or virtual-environment root works too; if it is already on PATH you may explicitly enter `semgrep`). A configured path that no longer resolves records `unavailable` and shows the reason in the UI.

| `config.json` (`semgrep.*`) | Environment variable | Description |
| --- | --- | --- |
| `disabled` | `ARTEX_SEMGREP=off` | turn the whole feature off: no scan, no status row; wins over every `bin` source including the settings page |
| `bin` | `ARTEX_SEMGREP_BIN` | semgrep executable, a directory containing it, or an explicitly entered command name such as `semgrep`; empty = disabled |
| `rules_dir` | `ARTEX_SEMGREP_RULES_DIR` | optional custom rule directory (`.yml` / `.yaml`, subdirectories included); empty = built-in rule packs. Non-empty replaces the built-in rules and is re-read on every scan, so edits need no rebuild; an unusable directory fails that scan |
| `timeout_seconds` | `ARTEX_SEMGREP_TIMEOUT` | per-scan limit, default 600 seconds |
| `max_leads` | `ARTEX_SEMGREP_MAX_LEADS` | maximum leads written to `leads.txt`, default 400 |
| `jobs` | `ARTEX_SEMGREP_JOBS` | internal concurrency of one scan, default 4 |
| `concurrency` | `ARTEX_SEMGREP_CONCURRENCY` | how many scans run at once platform-wide, default 2 (requires restart) |

```json
{
  "semgrep": {
    "disabled": false, "bin": "/usr/local/bin/semgrep", "rules_dir": "", "timeout_seconds": 600,
    "max_leads": 400, "jobs": 4, "concurrency": 2
  }
}
```

An empty `rules_dir` uses the built-in packs; a non-empty value (absolute, or relative to the server's working directory) uses only that directory's rules. To extend the built-in set, copy `semgrep/rules/*.yml` into your own directory and edit it there. After configuring a custom directory, validate its syntax with your own semgrep via `semgrep --validate --config <your-rules-dir>`; the platform reads it on every scan, so rule edits require neither a rebuild nor a restart, and a changed rule hash prevents old leads from being reused as current. A broken custom directory records a failed scan (`failed`, with the reason written to `INDEX.md`) and never falls back to the built-in rules.

Precedence: system settings page (DB) > environment variables > `config.json` > defaults; `disabled` / `ARTEX_SEMGREP=off` always turns it off. The release workflow only uses the separately installed semgrep in CI to validate rules and fixtures; the release archive contains no engine or runtime.

The rule-writing contract and evaluation loop live in [semgrep/README.md](semgrep/README.md); after editing rules run `semgrep --test semgrep/rules`.

### External route recognition (OWASP Noir, optional)

Noir is not bundled; an empty `bin` means disabled (the platform never silently finds one on PATH). You may also point at a directory containing `noir(.exe)`, or override it under "System Settings → external route recognition" (the settings page wins over `config.json`).

| `config.json` (`noir.*`) | Environment variable | Description |
| --- | --- | --- |
| `bin` | `ARTEX_NOIR_BIN` | noir executable or its directory; empty = disabled |
| `timeout_seconds` | `ARTEX_NOIR_TIMEOUT` | per-scan limit, default 120 seconds; a timeout falls back to the built-in index |

```json
{
  "noir": { "bin": "/usr/local/bin/noir", "timeout_seconds": 120 }
}
```

`ARTEX_NOIR=off` disables it outright (it wins over `bin`). A failed scan, a timeout or a crash never fails a task; `INDEX.md` states the reason.

### Source import (GitHub / GitLab / self-hosted instances)

When creating a task you can paste a repository URL; the platform resolves the project and `ref`, pins it to a concrete commit, then downloads the archive:

- `https://github.com/{owner}/{repo}`, or with a branch `https://github.com/{owner}/{repo}/tree/{ref}`
- `https://gitlab.com/{group}/{project}`, or with a branch `.../-/tree/{ref}`
- You can also enter only the repository root and specify "branch / tag / commit" separately on the task

For **self-hosted GitLab / GitHub Enterprise**, declare the host in `config.json` — no scheme, port or API path needed:

```json
{
  "github_import": {
    "extra_hosts": ["gitlab.example.internal", "192.168.1.50"],
    "allow_private_network": true
  }
}
```

Once declared you can paste `http(s)://{host}/{group}/{project}` or `http(s)://{host}/{owner}/{repo}` directly. On first import the platform probes automatically: GitLab `/api/v4` first, falling back to GitHub Enterprise `/api/v3`, with the result cached per host for 5 minutes. `allow_private_network` defaults to `true`, allowing intranet addresses; cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`) are always blocked.

Corresponding environment variables: `ARTEX_GITHUB_EXTRA_HOSTS` (comma-separated), `ARTEX_GITHUB_ALLOW_PRIVATE_NETWORK`.

Boundaries to be aware of:

- Only **public repositories** are supported (anonymous access, no token); private ones return "repository does not exist or is private";
- Self-hosted instances must use the standard API paths (GitLab `/api/v4`, GHES `/api/v3`); sub-path deployments are not supported yet;
- If archive download redirects to a separate object-storage / CDN domain, add that domain to `extra_hosts` as well;
- Archives do not include submodule content or Git LFS blobs; GitLab imposes no size limit, while GitHub defaults to a 512 MiB advisory and a 4 GiB hard limit, adjustable via `github_import.*`.

### Reverse proxy deployment (HTTPS / expose only 443)

The frontend and the API/SSE are all served by the same backend port (default `:7878`), and the live activity stream uses **same-origin** URLs by default, so **no `NEXT_PUBLIC_SSE_BASE` is needed** — expose only 443 publicly and keep 7878 internal.

SSE is a long-lived connection with continuous pushes, so the reverse proxy **must disable buffering**; otherwise the browser connects but never receives events (the activity stream spins forever). Nginx example:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:7878;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE essentials: no buffering, long timeout, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> Set `NEXT_PUBLIC_SSE_BASE` at **build time** only if SSE must come from a different origin than the page (e.g. a dedicated subdomain); the variable is baked into the static bundle by `next build` and has no effect if set at container runtime.

---

## Development

### Running locally and tests

```bash
./dev.sh    # backend (:7878) + frontend next dev (:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/artex` (without `-tags embedui` the frontend is not embedded)
- Frontend: `cd web && npm run dev` (`/api` is proxied to the backend, with hot reload)
- Tests: `go test ./...`; for Semgrep rules also run `semgrep --test semgrep/rules`
- **Mock preview (no backend)**: `cd web && NEXT_PUBLIC_MOCK=1 npm run dev` — the whole site runs on built-in sample data, no backend or database required.

### Agents and prompts

Agents fall into two categories, both configured on the "Agent management" page (prompt version, bound LLM, run budget, tool and skill visibility):

- **Orchestration loop**: `goals` (goal decomposition) / `planner` (planning, sole intent producer) / `worker` (executors ×N) / `mainagent` (human in the loop). Their default prompts live in `agent/{goals,planner,worker,mainagent}.go`.
- **Single-brain agents**: `standalone audit` (one agent walks the whole chain: code structure → endpoint inventory → permission determination → data-flow tracing → finding confirmation → report wrap-up), `finding re-review` (`retester`, started manually, tri-state verdict) and `automatic finding review` (`finding_reviewer`, started by the platform after a finding is persisted, tri-state verdict + black-box severity). Prompts live in `agent/promptcatalog.go`, `agent/retester.go` and `agent/finding_reviewer.go` respectively.

Preset prompts are **written only on first creation**, so your later edits in the UI are never overwritten by an upgrade; use the prompt version history to roll back to the defaults when needed.

### Demo data (Mock mode)

`NEXT_PUBLIC_MOCK=1` short-circuits the routes and data under `web/src/lib/mock/`, **requiring no backend or database**; it suits frontend integration work, empty / error / long-list validation and purely static previews.

> Note: `web/src/lib/mock/data.ts` is still sample data left over from an early version, intended only to validate UI rendering — it does not represent real audit output.

---

## Reference

https://github.com/oritera/Cairn

---

## License and disclaimer

### Open-source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; the full terms are in the [LICENSE](LICENSE) file at the repository root.

This means anyone may freely use, modify and distribute the project, but **derivative works must also be released under AGPL-3.0**; in particular, **if you modify this project and provide it to users over a network (e.g. as an online service), you must also publish the complete corresponding source code to those users**.

> ⚠️ **Important**: the open-source license itself does not restrict how the software is used. The "usage restrictions" and "disclaimer" below are the author's additional stipulations and solemn statements to users, and must be observed.

**SCA Audit performs static source analysis only: it issues no network requests, executes no system commands and touches no running system.**

### Permitted use

- Auditing code **you own** or code for which you have **explicit written authorization from the rights holder**;
- Reading, studying and researching this project's source, and verifying technical principles in an **isolated local environment**;
- Personal learning, academic research, internal code review and self-assessment.

### Prohibited

- **Auditing code you neither own nor are authorized to audit** — including but not limited to commercial software obtained through improper means and other people's private source repositories;
- **Using this project's output for attacks, intrusion, ransomware or any destructive or criminal activity**, or disclosing vulnerability information without authorization, or for extortion;
- Using this tool for any actual penetration testing, red-team/blue-team exercise or change to production systems;
- Using this tool to engage in any activity that violates the laws and regulations of your country or region.

### Compliance responsibility

Users must comply with all laws and regulations of their country or region concerning cybersecurity, data protection and computer crime (in mainland China, including but not limited to the Cybersecurity Law, Data Security Law, Personal Information Protection Law and the relevant judicial interpretations). **All legal responsibility and consequences arising from the use of this tool are borne solely by the user.**

### Disclaimer

This project is provided "AS IS", without any express or implied warranty. **This tool generates audit conclusions with an LLM and may miss or misreport issues; it constitutes no security guarantee or compliance endorsement of any kind** — always verify manually before making decisions based on it. The author and contributors accept no liability for any direct or indirect loss, data loss, system damage or legal dispute caused by using this tool, whether or not used properly. **Downloading, installing or using this project means you have read, understood and agreed to all of the above.**
