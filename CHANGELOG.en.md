# Changelog

**English** ｜ [简体中文](CHANGELOG.md)

Important changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.4.7] - 2027-01-02

### Finding Presentation (Export)

- **Chinese export filenames are no longer garbled or cut mid-character**: every download response now builds `Content-Disposition` through `contentDisposition` — safe ASCII names stay as-is, while names containing Chinese / spaces / special characters emit an ASCII fallback `filename="..."` plus RFC 5987 `filename*=UTF-8''...` (percent-encoded, never `+`). The frontend parses `filename*` first and decodes it as UTF-8, falling back to the legacy `filename` form. `report.FindingFilename` truncates zip-entry Markdown names on UTF-8 rune boundaries while preserving the `_#id.md` suffix, so long Chinese titles no longer produce invalid UTF-8.

### Static Scan Lead Hardening

#### Fixed

- **Rule fixes (reverse sanitizers / missed cases / focus / framework coverage)**: removed the false exclusions/sanitizers that treated `new Yaml(new Constructor(...))`, `LdapUtils.convertLdapException`, PHP `in_array(...)` whitelists and `base64_decode` as safe (MIME checks and `in_array` no longer hide upload/command-injection leads); `yaml.load` with `SafeLoader`/`BaseLoader`/`CSafeLoader` (keyword or positional), `torch.load(weights_only=True)`, `defusedxml` and `XMLParser(resolve_entities=False)` are now correctly treated as safe. Added missing coverage for Java (`prepareStatement`/`createQuery`/`queryForMap`, `$RT.exec($SINK)`, `new File($SINK, ...)`, `Files.copy/move` targets, `new Template(name, source)`, `@ModelAttribute/@RequestPart`, `getParameterValues/getPathInfo/getParts`, RestTemplate/WebClient/OkHttp SSRF, `RedirectView`/`redirect:`, Jackson whitelist exclusion), Go (anonymous gin handlers, `mux.Vars`/`r.PathValue`/`Header`/`Cookies`/`Form` sources, `Prepare`/GORM, `os.Rename`/`Symlink` and gin uploads, tar-slip, and removal of the semantically wrong `$CLIENT.Do($SINK)` SSRF sink), JS (tainted program name in `spawn`/`execFile`, list forms `sh -c`/`cmd /c`/`powershell -Command`, two-argument `shell:true`, Next.js `cookies()/headers()`), Python (interpreter-list command injection, `os.replace`/`shutil`/`pathlib` targets, `render_template_string` focusing only on the template argument, XXE threat model split between lxml and stdlib) and PHP (`copy`/`rename` targets, `unserialize(base64_decode(...))`, Laravel/Symfony request sources and `filter_input`, Smarty string resource, `Location` header/`redirect`, `extract`/`parse_str`); Java rules drop the Kotlin declaration (keeping only `languages: [java]`; the MyBatis XML rule remains `[generic]`; Kotlin is not covered yet), and the rule count stays at 60 (the subsequent rule audit adds two more for 62; see below). Generic secret rules cover quoted values (including JSON quoted keys and camelCase keys), unquoted config keys (`.yml`/`.properties`/`.ini`/`.conf`/`.env`/`.toml`/`.tfvars`/`.sh`), private-key blocks (including PGP), AWS keys, vendor tokens (including `sk-proj-`/`sk-ant-`) and credentialed connection strings (including JDBC / query parameters).
- **Upload extraction safety and GitLab zero-byte fix**: ZIP extraction shares the Store/Deflate/bzip2/Zstandard compatibility decompressors and validates the entry compression method before extracting; declared sizes are compared in uint64 space and actual written bytes are re-checked, fixing a `UncompressedSize64` overflow that bypassed the size limit; extraction honours request/job context cancellation per chunk; fixed the GitLab unlimited-import path where `io.LimitReader(rc, -1)` turned every extracted file into 0 bytes; oversized upload filenames are truncated on a UTF-8 rune boundary.
- **Scan lifecycle, INDEX block and reuse**: deleting/archiving a task or shutting down cancels in-flight scans and waits for the CLI to exit (with Linux `Pdeathsig` as a backstop); `WriteLeadsIfExists` returns `ErrTargetGone` when the task directory is gone and never recreates `sourceref/`; `leads.txt`/`INDEX.md` are written atomically via same-directory temp files + rename, `INDEX.md` read-modify-write is locked and shares the per-task lock with srcindex, and srcindex preserves the Semgrep marker block on rebuild; `unavailable`/`skipped` rewrite an existing `INDEX.md` block with a "not scanned/unavailable" warning; startup reuse requires an `ok` run, an unchanged rules hash, `leads.txt` and the complete `INDEX.md` marker block; each scan uses its own `settings-*.yml` (removed when done); a completed scan with leads wakes a running task's planner via a `leads` trigger event; manual rescans have a 5-second cooldown.
- **Prompt migration and injection hardening**: existing databases get a one-time hash-safe upgrade of built-in planner/worker prompts still owned and untouched by the system (adding `leads.txt` guidance, the interrogation paragraph and the untrusted-data declaration; user edits are preserved); planner/worker prompts now declare untrusted data and require `Grep(..., output_mode="content")`; Write/Edit/MultiEdit are confined to the task/intent working directory and reject `source/`, `sourceref/`, `deps/`, absolute paths, escapes and symlinks; Grep is confined to the task working directory.
- **Frontend state and error states**: the system settings page shows a Semgrep engine availability badge (`semgrep_available`, with a "re-detect" action) and updates it from the settings returned by save; `GET /api/tasks/{id}/leads` now returns fixed-phrase `leads_error` (leads read failure / missing file), rendered as its own error state alongside `run_error` instead of being shown as "not scanned yet" / "no hits".
- **Backend hardening**: `childEnv` now inherits only a minimal allowlist (no host DB DSN/LLM keys/proxies), forcing `PYTHONSAFEPATH=1`/`PYTHONUTF8=1`/`PYTHONNOUSERSITE=1` and offline flags; rule files must be regular files of at most 4 MiB, the built-in rule cache is reused only when file names and content hash match exactly (corrupt/incomplete caches are re-extracted), and rule directories under `data/tasks` are rejected; `semgrep_bin`/`semgrep_rules_dir` settings are fully validated before being written in one transaction (atomic save), and the settings payload returns `semgrep_available`; scan output is capped at 128 MiB and decoded as a stream, stderr keeps only a tail, `paths.skipped` is parsed into a coverage warning, every `leads.txt` column is sanitized on write, and failure details are mapped to fixed phrases that never leak host paths; engine version probes are cached by path+mtime+size; rescan cooldown/config read failures return explicit status codes.

#### Second review fixes (rules / backend / lead disposition / frontend)

- **Rule tightening and coverage**: Java / PHP / Python / JS sinks for SSRF, XXE, template injection, SQL and ProcessBuilder now constrain the receiver/parameter; Java adds chained XXE construction, WebFlux sources, Jackson allowlist handling and MyBatis XML paths; PHP adds framework SSRF (`wp_remote_*` / `Http` / Guzzle / `SoapClient`), upload-entry hints with variable `tmp_name`, backticks / variable functions / `escapeshellarg`; Python excludes `string.Template`, handles `defusedxml` aliases and focuses pathlib targets; Go adds `r.Body`, Fiber, gin `ShouldBind*` and `text/template`; JS adds Koa, Next namespaces, `_.set`, deserialization, fs and DOM XSS; Generic adds new key names, any-scheme connection strings, fixed negated regexes and unified exclusions. Confidence values were recalibrated in review (e.g. Java `xxe`/`template`/`expression`/`ldap`, PHP `upload`/`xxe` and Python `xxe` lowered to LOW); the rule count for this round remains 60 (the subsequent rule audit adds two more for 62; see below) and fixtures were extended accordingly.
- **Subprocess and rule-directory hardening**: `childEnv` adds `GIT_CONFIG_COUNT/KEY_0/VALUE_0` (disabling `core.fsmonitor`), `GIT_CONFIG_NOSYSTEM`/`GIT_CONFIG_GLOBAL`/`GIT_CONFIG_SYSTEM`/`GIT_TERMINAL_PROMPT=0` and `NoDefaultCurrentDirectoryInExePath=1`, and drops relative/empty PATH entries; relative `semgrep.bin` paths are absolutized and relative runners rejected; `rules_dir` rejects the data directory `data` itself, its children (`data/tasks`/`data/uploads`/`data/cache` etc.) and ancestors, validates YAML and required `id`/`subcategory`/`confidence`/`audit-hint` metadata, and invalid configs no longer silently fall back to built-ins; default excluded dirs, `max-target-bytes` skips and the 200-entry `.env` cap all produce warnings; `--version` output is capped at 4 KiB; only exit codes 0/1 are accepted; `ErrorDetail` paths are relativized and `oneLinePath` preserves spaces while stripping bidi/zero-width runes; rename retries, post-write cancellation records `ok`; `HasIndexSuccessBlock`, disabled/unconfigured runs rewrite the old INDEX block, and unavailable/skipped runs retain previous metadata; corrupt rule caches are moved aside and rebuilt, and reuse compares EngineVer.
- **API and settings page**: `GET /leads` adds `rules_stale` / `config_error`; an invalid `rules_dir` returns 200 + `config_error` instead of 503; manual rescan 429 carries `Retry-After` and an invalid rule directory returns 409; a failed `BeginSemgrepRun` returns an error and cleans up inflight state; degraded settings views keep `Stored`/`RulesStored`; the settings page shows detection / disabled / read-only timeout, missing `Files` renders as "未提供", and INDEX parse errors appear as ⚠️ warnings.
- **Lead disposition ledger and end-to-end flow**: new `task_lead_dispositions` table and `db/lead_dispositions.go`; `report_finding` with `source_lead` records confirmed, `record_fact` with `lead_ref` records refuted, and `add_intent`/`prove_goal` accept `lead_ref`/`lead_refs`; `graph_overview` exposes disposed/unseen_error/unseen_warning/errors and planner/interrogator/worker prompts were updated; `prove_goal`/`goal_met` gate on undisposed ERROR leads (`ARTEX_LEAD_GATE=off/0/false/disabled/no` disables it); `source_lead` normalization and example rule ids fixed, dedupe keys unified as `loc:path:line:vulnclass`, DB dedupe backfills source fields, and false-positive/ignored/duplicate findings can be re-reported; `IndexWarn` recognizes parse errors; Grep guidance adds `head_limit=50`; history/version modes state that leads only cover head/baseline, and `baselineSourceLeadsPath` validates scan status; `list_facts` `q` matches summary/detail/evidence and `list_findings` supports `q`/`source_lead`/`source_rule_id`; Markdown/HTML/CSV exports include source fields; archive snapshots include `task_semgrep_runs` and `task_lead_dispositions`; a findings-status trigger syncs the exploration node, `findings_total`/the recent-confirmed window exclude false-positive-class findings, and automatic review refuted verdicts write a negative fact; prompt migration flags were bumped to `prompts_semgrep_leads_v2`, `retester.leads_source_v2` and `tool_schema_refresh_v9_leads_disposition`.
- **Frontend**: request-sequence-guarded polling and 409 recovery, `rules_stale` / scan-time hints, finding↔lead source display, ordering consistent with the backend, a hint when the run row is missing but leads exist on disk, unavailable wording, settings-page detection/disabled/timeout display, mock sync, preserved expanded state, search and batched rendering.
- **Tests and CI**: release `checks` adds the PostgreSQL-free `./server` Semgrep/lead/export subset, `./report`, and the `Dedupe|Finding|Lead|Archive|SanitizeSemgrep` subset of `./db`; rules are still validated by CI's semgrep 1.157.0 with `--validate` / `--test`.

#### Rule audit and end-to-end hardening (2026-12-31)

- **62 rules and new rules**: added `audit.js.deserialization-taint` (split from command-taint: `yaml.load` / `unsafeLoad`, `node-serialize` / `serialize.unserialize`, `v8.deserialize`; the hint notes js-yaml v4's `load` is safe by default) and `audit.python.xss-taint` (`mark_safe` / `Markup` / `HttpResponse` / `flask.Response` HTML output sinks). Total rules 60 → 62 (Python 10 / Go 7 / JS 10 / Java 18 / PHP 11 / Generic 6).
- **Rule quality and contract**: tightened receiver/argument constraints and hints across languages; `audit-hint` is now capped at 400 runes after whitespace folding (current maximum about 389 runes; PHP `command-taint` compressed to 344), enforced by a Go test that walks the built-in rules; custom-rule metadata fields `category` / `subcategory` / `confidence` / `impact` / `audit-hint` must be YAML string scalars (numbers/booleans are rejected at save validation; the parser tolerates Semgrep JSON types). On 2026-12-31 all 62 rules were verified locally in an isolated environment with semgrep 1.157.0: `--validate` 0 errors (62 rules) and `--test` passed for every language (Go 7/7, JS 10/10, Python 10/10, Java 17/17 + XML 1/1, PHP 11/11, all Generic fixtures); CI still re-verifies them on 1.157.0.
- **Config, rules directory and scan hardening**: `InspectRulesDir` validates that the directory exists, is readable and contains valid rules, enforces ≤4 MiB per file, ≤500 rule files and ≤32 MiB total, and rejects symlink entries; saving an invalid directory returns 400 and rejects the whole update, while an already-saved invalid configuration makes `GET /leads` return 200 + `config_error` and the settings API return `semgrep_config_error`, with the settings page showing the error and downgrading the engine badge; an engine-version cache miss (upgrade/switch/restart) no longer reuses old results; after `leads.txt` is written, a canceled scan still patches `INDEX.md` under an independent short timeout; a transient DB read failure no longer rewrites an old successful INDEX block as not scanned; root-level `.npmrc` / `.netrc` / `.git-credentials` / `.pypirc` are scanned explicitly alongside `.env`; Windows hidden targets use relative paths to stay under the command-line limit and `taskkill.exe` is invoked by absolute path; review snapshots validate `source_leads` against the INDEX success block and rules hash (stale is not the current baseline).
- **Lead disposition, gate and exports**: `GET /leads` now returns each lead's `key`, plus `dispositions` (`key`/`status`/`finding_id`), `stats` (disposed / unseen ERROR, WARNING, INFO) and `dispositions_error`; `record_fact(lead_ref=...)` records `refuted` and unblocks the ERROR gate only with `confidence=observed` — `inferred` and other weak evidence do not; the lead gate recognizes stale states from INDEX / `task_semgrep_runs` (not scanned this run / failed / disabled / unconfigured, or failed/unavailable/skipped) and does not block on old leads, while a ledger read failure fails closed with a retry hint; marking a finding false-positive/ignored/duplicate or an automatic review verdict of `refuted` syncs the linked `confirmed` disposition to `refuted`, and deleting a finding detaches `finding_id` and downgrades `confirmed` to `refuted` (trigger plus code fallback); the task report Markdown also outputs source rule/lead; findings search covers `source_lead` / `source_rule_id`; `Files=-1` is preserved in the DTO and displayed as "not provided".
- **Frontend and end-to-end**: the leads tab shows disposition badges, stats and disposition filtering; the settings page shows the configuration error and downgrades the engine badge, and "re-detect" only writes back Semgrep fields without overwriting other unsaved edits; offline Go tests and the frontend build cover these paths.

## [0.4.6] - 2026-12-23

### Task Source Versions and Version Fix Verification

- **Multiple source versions per task**: the task detail page gains a Versions tab for uploading fixed `.zip` archives with custom labels (case-insensitive unique per task, up to 64 characters). The originally uploaded tree remains the read-only baseline; each candidate is isolated under `tasks/<id>/versions/<verID>/source` with a stable SHA-256 source-tree digest. Uploading only validates, extracts, hashes and records metadata — it never overwrites the baseline, creates a task, rebuilds indexes, re-runs dependency scans, launches a full audit or restarts the task. Oversized filenames are truncated on a UTF-8 rune boundary, so long multibyte names no longer fail registration as invalid UTF-8.
- **Space reclamation with safeguards**: unused candidates can be deleted as soft-deleted tombstones; the baseline is never deletable; a version referenced by a pending/running review returns 409 and its delete button is disabled. Deletion first renames the version directory atomically out of its canonical path, writes the tombstone, restores the directory if the database transaction rolls back, and physically removes it only after commit — a transient Windows lock can no longer leave an active version with half-deleted source. The version row is locked first and active references are then checked in a fresh statement, closing the stale-snapshot race with concurrent review creation. Only that version's directory is freed; findings and historical verdicts survive and history is marked source-purged. Archive/restore (format v4) preserves version rows, complete `finding_retests` history (target snapshot, verdict and evidence), and `fixed at version X` annotations; a conversation deleted during archival merely clears the optional link. v1–v3 packages remain restorable.
- **Optional target version in manual review**: the existing retest/review dialog gains an optional version picker. No selection keeps the original baseline three-state truth review. Selecting a candidate starts a static version fix verification: original `file:line` evidence belongs to the baseline, while `source_root` is the target version; the read-only `get_finding_version_changes` tool returns a file-level diff and the agent verifies the original causal chain per anchored entry point, concluding `fixed`, `still_vulnerable`, `partial` or `inconclusive`. Diff results support optional `offset`/`limit` pagination and report `has_more`/`next_offset`; tool hints and the default prompt forbid treating files omitted from a truncated page as unchanged. One-time migrations update the persisted tool schema and system prompt on existing databases.
- **Version-aware triage and regression**: a proven `fixed` verdict sets status `fixed` with structured `fixed_version_id/label/digest` and renders `已修复 · 版本 X`; `still_vulnerable`/`partial` set confirmed and clear any earlier fix annotation so regressions reopen correctly; `inconclusive` leaves triage unchanged. Sealing uses the current triage state read under the finding row lock, not the creation snapshot: if a human marks the finding false-positive/ignored/duplicate during review, a late conclusion is retained but does not overwrite that decision; if a human moves it to confirmed/in-progress during review, a verified `fixed` applies normally. Manual triage clears or avoids fabricated annotations, and version verification never changes severity, reports or evidence. Raw conclusions retained with a non-empty `error` are rendered as amber `未应用 · …` with the reason in the review panel, task sessions page and dialog instead of a green fixed badge. Range-mode findings and deleted/missing-source versions cannot be selected.
- **Verification**: real-PostgreSQL integration tests cover upload isolation/digests/duplicate labels/delete guards, visitor authorization, context/paginated diff ownership, all verdicts and triage transitions, conversation tool loop, human triage changed during review, concurrent review creation versus deletion, Windows locked-file delete rollback, archive round-trip preserving complete review history, legacy verdict/schema/prompt migrations, safe multibyte filename truncation and pagination completeness; the static frontend build passed.

### Hardened Grep Tool

- The code-search tool now lives in `internal/greptool`: every search path must resolve inside an explicit root allow-list; output is streamed and bounded so a broad pattern cannot make ripgrep (or the pure-Go fallback) emit an unbounded buffer; a per-call timeout and the caller's context terminate the search process instead of leaving an orphaned `rg`. The tool name, input schema and normal output format are unchanged, so existing prompts and database tool overrides keep working.

## [0.4.4] - 2026-12-21

### Archive extraction compatibility

- **Source and dependency ZIP uploads now decode bzip2 and Zstandard too**: the pure-Go ZIP compatibility decompressors already used by skill uploads are now shared, so source uploads (including GitHub / GitLab imports and history snapshots) and task dependency-pack uploads accept bzip2 (method 12) and Zstandard (method 20 / 93) entries in addition to Store and Deflate. Encrypted ZIPs and unsupported methods such as Deflate64, LZMA, XZ and PPMd are still rejected with a clear Chinese message before extraction; the existing size, file-count, path-traversal and symlink protections are unchanged.

### Read-only MCP Access

A **read-only data service** independent of the audit agent's inbound MCP client: `POST /mcp`, implementing only the stateless JSON-response mode of Streamable HTTP — `initialize` / `tools/list` / `tools/call` are plain request-response, with no SSE or session state.

- **Off by default, explicitly authorized**: an administrator enables "External service" under "Features → MCP access"; personal access tokens can carry an expiry and an optional project restriction, are shown in plaintext exactly once, and only a SHA-256 digest is stored
- **No token oracle**: unknown, expired and revoked tokens all return the same error, so callers cannot use error differences to probe for tokens
- **Credential boundary**: only `Authorization: Bearer <personal access token>` is accepted; browser login JWTs, cookies and query-string tokens never work on `/mcp`
- **Tools**: `list_projects` / `get_project` / `search_findings` / `get_finding`, filtered by the intersection of token and account permissions; search results carry endpoint access profiles and AI-inferred packet counts but never packet bodies, while the detail tool returns AI-inferred packets explicitly marked as non-evidence
- **Controlled vocabularies**: new five-level endpoint access values (`public` / `registered_user` / `authenticated_user` / `admin` / `internal`) and issue types; unrecognized free text keeps its raw label and maps to `unknown` — "not clearly labelled" is never treated as "public"
- Setup steps: [MCP只读接入说明.md](MCP只读接入说明.md)

## [0.4.2] - 2026-12-18

### Static Scan Leads (Semgrep)

- **Semgrep is no longer bundled and is now opt-in like Noir**: `build.sh` and the release workflow no longer download or package a CPython + semgrep runtime; the bundle dependency manifest/license copy and the built-in runtime resolution/bootstrap code are removed. The release archive keeps only the artex binary and the existing built-in assets, while the rule packs remain embedded via `go:embed`. Users who want the feature install Semgrep themselves (e.g. `pip install semgrep`) and point `semgrep.bin` in `config.json`, `ARTEX_SEMGREP_BIN`, or the new "System Settings → Static scan leads · Semgrep" card at the executable; a directory containing `semgrep(.exe)` or a virtual-environment root also works, and an explicitly entered `semgrep` command name is resolved through PATH.
- **An empty `semgrep.bin` means disabled; the engine is never discovered implicitly**: `ResolveRunner` no longer falls back to a `semgrep/` runtime next to the binary or to PATH. Without configuration no scan is scheduled and no run-status row is written; the task detail "Scan leads" tab says the feature is not enabled and shows how to configure it, and a manual rescan returns 409. The settings-page `semgrep_bin` is stored in the DB and overrides env/`config.json` (mirroring `noir_bin`), and is validated when saved; `disabled: true` / `ARTEX_SEMGREP=off` remains the highest-precedence off switch. A configured but unavailable path is still recorded as `unavailable` with the reason shown in the UI and never affects the audit task.
- **Rules can now be customized at runtime without rebuilding**: `config.json` gains `semgrep.rules_dir` (environment variable `ARTEX_SEMGREP_RULES_DIR`; the settings-page `semgrep_rules_dir` is stored in the DB and falls back when cleared). Empty = use the built-in packs embedded via `go:embed`; non-empty = use only the `.yml` / `.yaml` rule files under that directory (subdirectories included). The directory is re-read in place and re-hashed on every scan, so editing/adding/removing rules takes effect on the next upload, task start or manual rescan without a rebuild or restart. `semgrepLeadsReusable` compares the hash of the currently effective rule set; a configured custom directory that is missing, not a directory, or contains no rule files records a `failed` scan with the reason instead of silently falling back to built-ins. Saving from the settings page validates the directory, and `Run` absolutizes the `--config` path so it resolves correctly with the source root as cwd.
- **Release and test alignment**: release CI drops the bundled-runtime verification, asserts that the release zip contains no `semgrep/` runtime directory, and keeps validating rules/fixtures with a separately installed semgrep. Live `semgrep/` integration tests now run only when `SEMGREP_BIN` is explicitly set; new tests cover the explicitly configured end-to-end path and the "empty bin does not auto-enable" contract.

### Task Memory Consolidation (Dreamer)

A **task-level, background memory consolidation** feature, off by default. It condenses task activities and facts into reviewable candidates in batches; every candidate keeps its exact source excerpt, origin and confidence qualifiers instead of a model-written summary, and candidates are **read-only** — never persisted, never executed, never able to bypass approval. Writing them back requires operator confirmation and produces ordinary exploration nodes.

- Enablement, lease, usage and the read cursor are persisted per task; a candidate batch is an independent display snapshot, so later edits or deletions of the original records do not rewrite older references
- Consumed activities are tracked by ID, so activities committed later with smaller IDs are not skipped by a sequence cursor
- The task detail page gains a candidates panel and a settings panel; settings use revision-based optimistic concurrency
- Text is passed through outbound redaction (below) before it becomes candidate text

### Knowledge Base / Weapon Library

New `kb/` package and a read-only browser at `/system/kb`:

- Talks to an external `knowledge.db` (DSH's `poc` table) and **never ALTERs its schema**; supports keyword/category search, attachment preview and feeding an entry to the current task
- The platform's own polarity/category overrides live in the PostgreSQL side table `kb_entry_meta`, linked by stable code; browsing never counts as "reuse" — only the agent's `kb_get` does
- New `kb_curator` agent: verified findings are turned into knowledge-base entries automatically; dispatch state lives in `settings` rather than memory, so a restart does not re-dispatch the same findings
- Import / export and backfill for knowledge-base entries

### Chat Bridge Outbound Redaction

New `chatbridge` package that treats anything sent to a chat app as an **external data surface**:

- By default only fixed wording, titles, statuses, counts and links are sent; free-form text (e.g. a main-agent answer excerpt) requires an explicit opt-in and must pass through `SafeText`
- `SafeText` drops fenced and indented code blocks, replaces caller-supplied task credentials, masks private-key blocks, credentials in URLs, `Authorization` / `Cookie` headers, bearer tokens and JWTs, and truncates to a length bound

### Other

- Task archive/restore now covers the Dreamer tables (`task_dreamer_state` / `task_dreamer_activity` / `task_dreamer_batches`)
- The settings page gains a "Static scan leads · Semgrep" card (engine path / custom rules directory) sharing the same precedence chain as `config.json` and environment variables

## [0.4.1] - 2026-12-17

### Goal Interrogation (post-completion acceptance)

When the planner marks a goal as met, the platform now spins up a separate "interrogator" agent that treats the completion claim as material submitted by a vendor and **challenges it by default instead of signing it off**: even when every goal text is met and all metrics line up, it must dig out a concrete deeper audit direction and send the goal back, forcing the planner to keep digging.

- **Trigger and scope**: one enqueue per non-`met` → `met` transition in `prove_goal` (re-proving an already-met goal does not re-trigger). The interrogator loads the `pua` skill in its own session and answers five questions: is it really done (decompose the goal into acceptance items), what is the completion percentage (computed per item, not guessed), is it truthfully done (four self-deceptions: circular self-evidence, denominator gaming, summaries presented as evidence, scope drift), **what deeper layer is still unaudited (fault-finding across evidence depth, call-chain depth, vulnerability-mechanism depth, negative-conclusion depth, attack-surface depth and impact depth)**, and where are the gaps (each gap must be directly actionable). **`pass` is the exception**: only when every dimension has been tried and no further executable direction remains within scope; "already done, metrics match" is never a reason to pass. A `pass` that still lists non-empty `gaps` is mechanically downgraded to `reject`.
- **How the verdict lands**: `reject` → the goal returns to `open` and a `[拷打未通过 · 目标 #N]` fact carrying the gap list (including deeper audit directions) is written into the exploration graph, waking the planner to continue; every rejection requires evidence produced after it; if the task was already marked `done`, the server pulls it back to `running`. `pass` → the goal stays `met` and becomes the acceptance record; `insufficient` → the goal stays `met` but is recorded as **not effectively verified**, never as a pass.
- **Completion waits for acceptance**: while any interrogation for the task has not produced a verdict, the engine defers `done` (both the planner's "all goals met" path and the goalless finish path). "Done" therefore cannot become externally visible before the verdict exists (lists, reports and notifications may already treat it as final), and the UI no longer shows completed and then flips back to running minutes later.
- **Counts**: a new system setting "interrogation rounds" (`settings.interrogation_rounds`, 0 = off, default 1, max 5) meaning rounds **per goal** between being sealed and being accepted; counts live on the goal node payload (`exploration_nodes.payload.interrogations`). Once the budget is exhausted and the last round was a rejection, one **free** re-check round is granted (`MaxFreeInterrogationRounds`, one per goal) to confirm the gaps were actually closed; if that still rejects, the planner's claim is accepted but flagged "未经复审", and the task-completion summary states how many goals were never verified. The task detail page exposes the same value as a per-task override (`tasks.interrogation_rounds`, NULL = follow the system setting) behind a "拷打" button next to the model-config control.
- **Read-only by construction**: the interrogator's tool surface is read-only (situation, nodes, worker traces, assets, Read/Grep/Glob/LS) — no `add_intent` / `prove_goal` / `record_fact` / `report_finding`. It can only judge; the server applies the verdict.
- **Failures are never silent**: no usable LLM, no verdict submitted, a full queue, or an unreadable interrogation state all produce an explicit activity line **and** mark the goal "未经复核" instead of letting an absent check look like a pass. Runs that never started are not counted against the budget, so the next seal can ask again.
- **Survives restarts**: the queue itself is in memory, but "enqueued with no verdict yet" is persisted on the goal payload (`interrogations.pending`); startup and task resume requeue from it. Rounds skipped while a task is paused keep the same marker and run after resume.
- **Editable**: the prompt appears in Agent management under key `interrogator` (`agent.InterrogatorDefaultTmpl` is the default body), and the `pua` skill is bound to it during seeding; a user unbinding it is preserved across restarts. The session budget is fixed at `max_turns=14 / run_seconds=600` (backfilled on existing databases by a one-shot migration): "keep it under 12 tool calls" in the prompt is advisory, and since a single goroutine serves the queue for every task, one runaway round blocks interrogation platform-wide.


### Automatic Finding Review

#### Fixed

- **The `permission` label written by the audit side is no longer treated as fact for entry reachability (P1)**: the audit side ("no auth check and not in the allowlist ⇒ label it an internal endpoint") and the reviewer pulled in opposite conservative directions; stacked together they pushed genuinely internet-facing unauthenticated endpoints down to `low`. Section 3 of the reviewer prompt now runs in two steps: first verify the exposure surface in source (is the handler actually registered on a public HTTP route, do the auth middleware / annotations on that group really apply, do the gateway / context-path / management port block it), then walk the attack chain. `permission` becomes a lead only; on conflict, source wins.
- **"Unauthenticated" and "not externally reachable" are now judged separately**: no auth check in source only means unauthenticated, not unreachable. A five-value exposure surface (public unauthenticated / registration-reachable / login-reachable / admin-only / not externally reachable) feeds both the severity decision and `evidence`, whose first section must state "labeled X / actual Y / consistent or not / source file:line".
- **Severity table rewritten around the exposure surface**: `critical` narrowed to "publicly reachable unauthenticated + direct high impact"; `high` covers "publicly reachable unauthenticated, or open registration reachable, with clear impact"; `medium` narrowed to "controlled account (invite / review / real-name) or limited impact"; `low` includes "not externally reachable / can only read own data". Added: admin-only endpoints generally land at `low`, except privilege escalation from low privilege and admin-induced triggers (CSRF, stored XSS against the admin console), which are judged on actual impact.

## [0.4.0] - 2026-12-13

### Static Scan Leads (Semgrep)

#### Fixed

- **The bundled runtime is no longer started as a plain semgrep binary (P0)**: the server took the path returned by `Resolve()` and fed it back as `Options.Bin`, so `Run` re-resolved it with `ResolveRunner` — which dropped the bundled runtime's `-P -c <bootstrap>` and `ARTEX_SEMGREP_SITE`. The bundled CPython was started as `python.exe scan ...` and exited 2. Since the release package ships that runtime and the target host has no semgrep on PATH, **every task produced zero leads**; the integration tests pass no `Bin` at all, land on the PATH install, and stayed green. `Resolve()` is gone, replaced by an error-only `Available()`, so there is no path to feed back — the mistake is now impossible to write. The server passes the configured value through.
- **A relative data directory no longer guarantees a failed scan (P0)**: `Run` uses `srcRoot` as both the scan target and `cmd.Dir`, so a relative value resolved against itself (`srcRoot/srcRoot`) and semgrep refused the run with `Invalid scanning root`, exit 2. `config.BaseDir()` returns `"."` under `go run`, so dev-mode scans (`dev.sh`) never succeeded; the release package hid it behind an absolute executable path. `Run` now calls `filepath.Abs` first.
- **`// nosemgrep` can no longer silence a finding (P1)**: semgrep honours nosem comments by default, so the audited repository could delete its own leads with one line — and comments inherited from someone else's CI caused silent gaps without malice. The runner now always passes `--disable-nosem`. Same class of integrity problem as `.semgrepignore`, except that one can only be reported (the evidence tree is untouchable) while this one can be switched off.
- **The bundled runtime can no longer be hijacked by the audited code (P0)**: the scan starts via `python -c`, and CPython puts the **current working directory** at `sys.path[0]` for `-c`; that directory is the audited source root, so a `json.py` / `subprocess.py` shipped in the uploaded archive shadowed the stdlib and executed inside the scan process (which inherits the platform environment, DB DSN included). The runner now passes `-P`, and `childEnv` forces `PYTHONSAFEPATH=1`; either one blocks the vector on its own.
- **A repository-supplied `.semgrepignore` / `.gitignore` is reported instead of scanning silently empty**: both can produce `files=0 / findings=0` with exit code 0 (`--include` does not override them, and the JSON carries no `skipped` field). The scan now inspects the source root and surfaces the fact in `detail`, the `INDEX.md` block and a warning line in the UI — "no hits" is explicitly not "no problem" — without ever touching the evidence tree.
- **A timeout no longer leaves an orphaned `semgrep-core`**: `exec.CommandContext` kills only the direct child, so `semgrep-core` kept burning CPU and, on Windows, kept a handle on the source directory (making `RemoveAll` fail with "being used by another process" on task delete/archive). `cmd.Cancel` now kills the process tree (`taskkill /T` on Windows) and `cmd.WaitDelay` bounds the wait.
- **A read failure is no longer rendered as "not scanned yet"**: the tab has its own error state with a retry button, and the API reports `run_error` when the run record cannot be read instead of serving an empty `run`.
- **Polling survives a transient failure**: consecutive failures retry with 1s/2s/3s backoff; previously a single blip stopped the loop and left the page on "scanning".
- **`hint` is truncated by runes**: the 400-**byte** budget cut the 250-character (470-byte) tail of `audit.php.request-to-sink` — "已过 intval / 白名单的判误报", the very sentence that column exists for. `Message` / `ErrorDetail` share the same helper and are fixed with it.
- **The default flow no longer scans the same source twice**: starting a task reuses an existing `ok` run when the rules hash is unchanged and `leads.txt` is still present; the manual rescan button and re-uploading source are unaffected.
- **A failed scan rewrites the `INDEX.md` leads block**: previously only logged, so the agent — which uses the presence of that section as its only freshness signal — read the previous counts as this run's result. The block now states the failure, its reason and the time, and successful blocks carry a scan timestamp.
- **A failed `leads.txt` write no longer updates the DB counts**: the record keeps the previous numbers, so the DB describes the file the user and the agent actually see.
- Polling no longer re-reads the config file and re-runs PATH lookup every 3s (10s cache), and the API no longer echoes an absolute host path; the packaging wheel cache key now includes the Python version and ABI; the config comment lists `ARTEX_SEMGREP_CONCURRENCY`; the never-persisted `EndLine` field is gone.
- **CI now validates rules and the bundled runtime**: a new `checks` job runs `go build ./...`, `semgrep --validate` and `semgrep --test`; the release package is unzipped and really `import semgrep`-ed with a license check, and the Windows zip gets interpreter/site-packages checks.

## [0.3.6] - 2026-12-12

### Automatic Finding Review

#### Added

- **A review session starts automatically once a finding is stored**: after `report_finding` succeeds, the platform queues a new review agent (`finding_reviewer`) on a serial queue and re-checks the finding in its own session. Every finding triggers a review by default; duplicate reports (deduplicated) are not reviewed twice.
- **Loads the PUA skill for a blue-team self-attack**: the review agent can see the `pua` skill by default and uses its self-attack / teardown methods to challenge the original report line by line instead of endorsing it. When `pua` is not installed, an equivalent built-in prompt is used.
- **Severity is decided by whether the black-box attack chain closes**: a new three-part test — entry reachable → input controllable → impact achievable. When the endpoint is internal, the ids/tokens the chain needs are unobtainable on the black-box side, or an internal foothold is required, the chain does not connect and **downgrading is the correct conclusion**; the prompt requires stating which line of code or external condition breaks it.
- **Reviews can change severity, confirm findings, or flag false positives**: an automatic review that returns `confirmed` must also give a severity; the system rewrites `findings.severity` and the exploration-graph node payload in the same transaction and marks the finding confirmed. `refuted` marks it a false positive; `inconclusive` keeps the original state. Manual reviews only give a verdict and cannot set severity.
- **Evidence changes during review invalidate the conclusion**: before writing a conclusion the platform verifies that the finding's `status`/`severity`/`evidence_version` still match the snapshot; on mismatch the conclusion is kept but the finding is **not** updated, and the reason is recorded.
- **Severity changes are visible**: the review panel on the finding detail page distinguishes automatic from manual reviews and shows the original and reviewed severity (e.g. "high → low").

#### API & internals

- New `finding_reviewer` agent (display name "漏洞自动复核") with a built-in prompt, bound to `get_finding_retest_context` / `record_finding_retest_result` / `save_finding_packet`, and automatically bound to the `pua` skill once (a manual unbind is not overridden).
- `record_finding_retest_result` gains an optional `severity` argument (`critical|high|medium|low`) routed by session type to `RecordFindingReviewResult` / `RecordFindingRetestResult`; a one-off migration adds it to `tools.schema` on existing databases (otherwise the DB schema would overwrite the code definition and the model would never see the argument).
- `finding_retests` gains `automatic` and `reviewed_severity` columns; the "one automatic review per finding" unique index is dropped in favour of constraining only **in-flight** (`pending`/`running`) reviews, and whether a past conclusion still counts is decided by the `evidence_version` in its snapshot (`HasFreshAutomaticReview`) — reviews can be retried after a failure or an evidence update.
- Automatic reviews are consumed by a single-worker serial queue (capacity 1024; when full the item is dropped and logged) so dozens of findings cannot start sessions at once and exhaust the LLM quota.
- Session teardown now recognises both `retester` and `finding_reviewer`; previously only the former was handled, so a crashed automatic review would stay "reviewing" forever and block all later reviews of that finding.

## [0.3.5] - 2026-12-08

### Source History Audit

#### Added

- **Per-commit history auditing**: when creating a task and choosing "repository link", a new "history commits" option lets you page through the commits of an authorized **single branch** and select up to 12 of them for static auditing; no date range has to be filled in. The server pins the branch head SHA seen at preview time and prepares snapshots only for the selected commits, their first parents and the first 8 tags, so an entire history is never copied to disk; coverage gaps caused by size or upstream limits (which commit/tag is missing) are shown directly in the task details rather than being skipped silently.
- **Source impact on findings**: findings gain a `history_impact` field recording, per tag, "which commit/tag this issue exists on". Any version not verified against a snapshot is marked **unknown**, which does not mean "unaffected", and is not a judgement about released binaries or deployed instances.
- **New "source history" card in task details**: shows the commit window covered by this audit, the prepared/missing snapshots and the tag mapping, with the reason for each gap available in place.
- **Source impact included in exports**: Markdown and HTML reports list the source impact scope per finding and keep the wording that "unknown ≠ unaffected".

#### API and Internals

- New `POST /api/tasks/import/github/commits` (commit preview: pagination, tags, coverage hints); the task detail response gains `source_history`.
- New `internal/sourcehistory` package: `history/` directory layout, commit/tag manifests, time-window and SHA validation, snapshot descriptions.
- `githubsrc` gains history-related APIs (commit pagination, tag listing), available only for **public GitHub repositories**; GitLab and self-hosted instances do not support this entry point.
- The `findings` table gains a `history_impact JSONB` column, exported along with reports.

## [0.3.3] - 2026-12-05

### Finding Presentation (Export)

#### Added

- **HTML report export**: the findings page export gains an `html` format that produces a self-contained, offline-openable single-file report (styles and table-of-contents script inlined, no external resources). Content matches the Markdown export (summary, severity-ordered list, captured-traffic evidence, AI-inferred retest packets), plus a risk summary and table-of-contents navigation. The security boundary is stricter than Markdown: the body is first rendered through goldmark and then sanitized against a bluemonday allowlist, with a CSP that blocks external resource loading, so model-generated `<script>`, event attributes or external images cannot execute or call back under `file://`.

## [0.3.2] - 2026-12-05

### Finding Presentation (Retest Packets)

#### Added

- **New "retest packet coverage" indicator in the finding list**: the list API now reports packet generation per interface anchored by a finding (`packet_coverage`); complete / partially missing / missing is shown directly under the finding name, with `generated/total` when multiple interfaces are involved, so you no longer have to open the details to discover that some interfaces still lack a packet.
- **The "raw packet" panel now expands per interface**: each anchored interface gets its own row; interfaces with a generated packet expand to show the request/response packet, interfaces without one are clearly marked and offer an in-place entry to write it, and the data source (real capture / AI inference / interface template) is stated once at the top of the page. The first interface that already has a packet is expanded by default.
- **HTTP packet blocks support a toolbar**: `HttpCodeBlock` gains an optional `toolbar` (label + action area); the packet panel and the AI-inferred card share the same header style, and long packets wrap to the container width in narrow containers.
- **AI-inferred packet card folded into the interface row**: the notice bar becomes a lightweight info line, and actions such as copy, download `.http`, manual revision and delete move into the toolbar, reducing vertical space on the details page.

## [0.3.1] - 2026-12-04

Starting with this release the version number is reset to 0.3.1, and later iterations follow it (the 0.3.2 ~ 0.3.15 entries earlier in this CHANGELOG and git tag `v2.3.0` belong to another release line and are kept for reference).

### Finding Presentation

#### Added

- **Exports now carry AI-inferred retest packets**: packets inferred in the details page's "raw packet" panel (`finding_packets`) previously vanished from exports entirely — the PoC an Agent had written could only be viewed online and was gone once the report was sent out. All four export formats now include them — Markdown (summary and single finding), ZIP, CSV and JSON: the section title explicitly reads "AI-inferred retest packet (not captured evidence)", with source, validation result, source references and assumed values, and **errors / warnings are exported as-is** (packets that failed validation are still shipped; whether they are usable is up to whoever reads the report), while request/response packets are wrapped in fences. The ZIP additionally contains `packets/<findingID>/<interfaceID>/{request,response}.http` plus `packet.json`, strictly separate from the `evidence/` directory of captured evidence; CSV adds two columns, "retest packet count / retest packet interfaces" (`asset_id=0` is written as `0` rather than omitted); the JSON `FindingDTO` gains a `packets` field. Packets are still **not evidence**: they never enter the evidence table, never touch `evidence_version` and never mix into the `evidence/` directory.

#### Fixed

- **Packet metadata escaped as plain text**: source references, assumed values, validation messages and interface labels come from model output and were previously spliced into Markdown directly — links, images or emphasis markers written by the model were rendered by viewers as report content, and `![x](http://…)` could even fire an external request just by opening the export. Everything now goes through `mdEscapeText`, which escapes only the characters that change rendering (`` \ ` * _ [ ] ( ) ! < > | ~ & `` and leading block-level markers) and deliberately **does not escape** `/ . :` or non-ASCII text, since otherwise source references such as `src/main/java/com/x/UserController.java:88` would be broken up and could not be copied for verification. Body packets were already protected by adaptive fences and are unaffected.
- **Fixed quadratic complexity in packet fence generation**: `httpCodeBlock` used `for strings.Contains(body, fence) { fence += "`" }`, rescanning the whole body on every round; a 256 KB all-backtick packet (the packet size limit) measured 5.36 s for a single packet, so dozens of them in one export meant minutes of pegged CPU. It now uses `longestBacktickRun` to take "longest run of backticks + 1" in a single pass, bringing the same input down to milliseconds.
- **CSV export no longer reads every packet body for nothing**: `ListFindingsForExport` previously attached all packet bodies unconditionally while CSV only uses the count and interface IDs. A new `ListFindingPacketRefsForFindings` queries only `finding_id/asset_id`, `ListFindingsForExport` gains a `withPacketBodies` parameter decided by the export format, and a `DBFinding.PacketBodiesLoaded` marker is added — Markdown rendering, ZIP writing and the JSON DTO **all three check it**, otherwise packets from the lightweight path would be exported as empty packets on the assumption that "the model wrote no body". Unknown formats are always treated as "bodies wanted".
- **Packet preview no longer eats the blank line that ends the headers**: `httpCodeBlock` used `TrimRight(body, "\r\n")`, rendering `...Host: app.example.com\r\n\r\n` as `...Host: app.example.com` — the blank line separating headers from body was gone and a packet copied out of the Markdown was no longer a valid HTTP request. It is now preserved as-is, with a note that what is embedded is a "preview" and that the byte-exact original lives in `packets/*.http` of the ZIP.
- **Fixed broken heading hierarchy in exported reports**: in the summary report findings are `###`, but the "related traffic evidence" and "AI-inferred retest packet" subsections used `##`, one level above the finding they belong to, so they rendered like top-level sections independent of the finding. Both now render according to the level parameter (`####` in the summary report, `##` in the single-finding report).

### Evidence Storage

#### Fixed

- **Fixed evidence body writes failing on Windows**: after a body was written to disk, `evidence/store.go` called `Sync()` on a **directory** handle to persist the directory entry produced by the rename — the POSIX approach — but on Windows `FlushFileBuffers` always returns `ERROR_ACCESS_DENIED` for a directory handle opened read-only, so **the first write of any evidence body failed on Windows** (`sync <dir>: Access is denied.`). Existing bodies took the early-return path ("Stat hit, reuse") and skipped this step, which is why the problem stayed hidden. Directory fsync is now split per platform (`evidence/syncdir_other.go` / `evidence/syncdir_windows.go`): Unix keeps the original behavior, Windows becomes a no-op — NTFS metadata journaling already guarantees directory entry durability, so the step is neither possible nor necessary on Windows. After the fix, all 4 tests in the `evidence` package and the 4 server tests that depend on it pass.

### Dashboard

#### Fixed

- **Fixed the activity stream stalling on stale events (abnormal timestamps)**: the activity stream went through `/api/exploration/activity`, which, when no task was specified, resolved to "the single currently active task" and took the **earliest** 30 rows (`ORDER BY id LIMIT`), so the card showed events from dozens of hours earlier and looked frozen. A new cross-task endpoint `GET /api/exploration/activity/recent` (latest N rows in descending id order, with `task_id` / `task_description`) has been added, and the dashboard uses it; at the same moment the card went from "1 entry / 98 minutes ago" to "30 entries / 2 minutes ago, spanning 4 tasks", with the owning task shown inline.
- **Fixed relative times not refreshing and rendering incorrectly**: `fmtRel` produced `NaN ago` for missing or invalid timestamps and a negative duration for future timestamps, and relative times never advanced while the page stayed open. Everything now goes through `parseStamp` (seconds/milliseconds detected automatically, invalid values yield `NaN`), invalid values display "—", future values display "just now", and a new 10-second `useNow` timer lets "x minutes ago" advance by itself; hovering shows the exact time, and the "recent activity" column of the task table uses the same logic.
- **Findings block now shows time and permission information**: finding rows use the same relative-time logic with an exact-time tooltip and also show the finding's required-permission badge, so "is this privilege escalation" can be judged at a glance.

### Task Overview

#### Added

- **Test scope is now an interface list**: the overview's "test scope" previously maintained domain-type entries such as root domains / subdomains / IPs, which did not match "which interfaces does this task actually need to test". The card body is now an **interface list** (method badge + full URL + parameter count + required permission); interfaces can be added directly by filling in method/URL/permission (`POST /api/assets`, with `task_id`) and removed from this task (`DELETE /api/tasks/{id}/assets/{assetID}`, which only unbinds and does not delete the global asset). Interface coverage comes from the endpoint tier of coverage (tested X/Y).
- **Legacy authorization scope retained**: domain-type and other historical entries are still kept as the coverage denominator and folded into an "other authorization scope (IP / CIDR / company / ICP / keyword)" collapsible block where they can still be added or removed; the new dropdown no longer offers root domains or subdomains, so no more domains pile up. Coverage calculation semantics are unchanged.

### Task Dependencies

#### Added

- **Local Maven repository fetched on demand**: previously auditing a third-party dependency meant manually locating the jar and uploading it, leaving the thousands of jars in the local `.m2` unused. Point `java.local_repo` (or the `ARTEX_JAVA_LOCAL_REPO` environment variable) at the local `.m2/repository` and the dependencies page gains "import from local repository": paste one coordinate per line to pull the jar into this task (`POST /api/tasks/{id}/deps/import`); when a `-sources.jar` exists the source jar is fetched too and placed next to the main jar. With "also scan pom.xml in this task's source" checked, direct dependencies are completed from the declarations (skipping `test` scope and `type=pom`, and reporting `unresolved_version` instead of guessing when a version contains an unresolved `${...}`). The Agent-side `ensure_dependency_source` also falls back to the local repository when the same coordinate is missing, so it is **configured once and available to every task**. When unconfigured, the button is greyed out and the stats line shows "local repository: not configured" instead of failing silently. See [docs/java-m2依赖读取与反编译方案.md](docs/java-m2依赖读取与反编译方案.md).
- **Coordinates only, the repository is never walked**: imports are **on demand** — only the zip central directory is read to build the manifest and class-name index, and not a single jar is decompiled (decompilation only happens when a class is actually read). That is why there is deliberately no "import the whole .m2" entry point: it would pour hundreds of MB into the task directory and blow up the class index. Hard links are preferred (zero extra usage on the same disk) and copying is the fallback; the source repository is read-only. Coordinates are validated segment by segment, and out-of-bounds input such as `../../etc:passwd:1` is rejected with a reason given for each item.

### Finding Presentation (Retest Packet Generation)

#### Added

- **Findings record their required permission**: findings previously showed only the asset, with no way to tell "what identity is needed to exploit this". The list gains a "required permission" column and the details status card gains a "required permission" row, taken from the **interface asset** the finding is anchored to (public / registered user / logged-in user / admin permission / internal interface / other), with the interface URL shown alongside. Findings without a permission annotation display "—" with no guessing at all; findings that are annotated but not anchored to an interface are flagged with "this finding is not anchored to an interface asset".
- **New "raw packet" in finding details**: previously there was only the "related traffic → view packet" dialog, which showed the first 8 KB and could not copy the whole packet, so pasting it out for retesting required manual assembly. The details page now has a separate card below related traffic that switches between the evidence and request/response views and renders the **complete HTTP packet** (start line + headers + blank line + body, body capped at 1 MB), copyable in one click for pasting into a retest; it shows byte counts, truncation and binary-body hints, and supports "download .http" for the raw bytes (`GET /api/explorations/findings/{id}/traffic/{binding_id}/raw`, with `?download=1` for an attachment download).
- **Findings without bound traffic still get a retest template**: if a finding has no traffic bound but is anchored to an interface, a template is generated from the interface method/URL/required permission — `METHOD path HTTP/1.1` + Host + UA + Accept + `X-Required-Permission` + Cookie placeholders + a JSON body — and is explicitly labeled as a template that needs Cookie and body filled in before sending; when there is neither traffic nor an interface, an explicit empty state is shown.
- **Raw packets are now inferred by the Agent (not evidence)**: templates can only produce a skeleton with empty parameter values. `report_finding` gains an optional `retest_packet` (`raw_request` / `raw_response` / `grounded_refs` / `assumptions`), letting the reporting Agent infer a complete, paste-ready packet from **source code it actually read**: the path matches the anchored interface, parameters take real values from the source, credentials are always `<placeholder>`, every value cites its basis as "file:line", and uncertain values go into assumptions. The generation spec explicitly forbids actually issuing requests or compiling and running code just to produce a packet. The server splits headers from body at the first blank line and validates (method/path against the anchored interface, valid JSON body, credentials must be placeholders, Host within the enterprise scope), and **still saves packets that fail validation**, marking them `valid=false` with per-item reasons — an optional auxiliary artifact should not make an already confirmed finding disappear. The details page shows them in priority order "real capture > AI-inferred packet > interface template": when a real capture exists it is shown first, with a note that an inferred packet also exists; the inferred card is labeled "AI-inferred / not captured evidence" and carries the validation result, source references and assumptions, and supports copy, download `.http`, manual revision (`PATCH /api/exploration/findings/{id}/packet`) and deletion. Inferred packets are stored in a separate `finding_packets` table, do not participate in evidence versioning, do not enter the exported `evidence/` directory, and are cascade-deleted with the finding. See [docs/漏洞复测报文.md](docs/漏洞复测报文.md).
- **Retest packets are now one per interface**: previously an inferred packet was "one per finding" (`finding_packets` keyed by `finding_id`), while a finding often anchors **multiple interfaces** (the same defect reachable through several entry points) and the packet hard-coded host, path and parameters — so a single `/api/user` packet was treated as the retest case for every involved asset, `/api/order` and other interfaces were effectively left untested, and the details page gave no hint of the gap. Storage granularity is now `(finding_id, asset_id)`: `report_finding`'s `retest_packet` becomes a per-interface `retest_packets` array (each element requires `asset_id` + `raw_request`, one per interface, and interfaces that cannot be written can be left out); the server **validates only against the interface declared in the packet**, downgrades an `asset_id` that does not belong to this finding to "unspecified interface" and records an error, and records a warning when the interface is unspecified while the finding anchors multiple interfaces. The details page lists every anchored interface as a row, marks rows without a packet as "not generated", and gives a coverage summary (`interfaces 3 · generated 1 · missing 2`); legacy packets with `asset_id=0` are shown in their own block as "interface unspecified" instead of pretending to cover all assets. Existing packets are backfilled to the interface they "match exactly one of" (0 or multiple matches stay unspecified — no guessing), and the old `retest_packet` in the `tools` table is migrated to `retest_packets` through a one-time CAS migration (otherwise the schema the model sees would still be the single-packet one and it would keep writing only one). Retest snapshots also carry per-interface packets, so the retest Agent can reproduce against the corresponding interface. See [docs/漏洞复测报文.md](docs/漏洞复测报文.md).
- **The review Agent can revise retest packets**: previously the reviewer could only read packets and save conclusions, so on seeing "an interface has no packet" or "the packet's method/path/parameters do not match the source of the anchored interface" there was nothing to do but mention it in the conclusion. A new `save_finding_packet` tool lets the review Agent save or overwrite a source-grounded packet for **an interface anchored by this finding**; an `asset_id` that does not match this finding's interfaces is rejected outright (so retesting does not hit the wrong target). Ownership comes only from the session (the finding id is resolved by the server, so whatever the model passes cannot change which finding is being reviewed), and writing is **only allowed while this review round is still running** — the session can still be queried after the review, but editing then would bypass the "conclusion is sealed" semantics. Persistence goes through the same pipeline as manual revision (same validation, same per-interface overwrite, `revision` incremented), only with `source=llm` and `generator=retester`; packets are still **not evidence** and never write the evidence table, touch `evidence_version` or enter exports. Conclusions and revisions are deliberately kept as two separate tools: a conclusion is decided once, a revision has to be repeatable. The tool uses a new name instead of adding parameters to the old one (`SeedTool` is insert-only, so changing an existing tool's schema never reaches old databases); it is seeded automatically at startup and bound to `retester`, and the prompt migration `retester.packets_v1` only covers bodies never edited by users. The empty slots of the details page's "raw packet" card also gain a **manual authoring** entry (previously it only said "or write it here manually" with no editor at all, while `PATCH /packets/{asset_id}` already supported creation). See [docs/漏洞复测报文.md](docs/漏洞复测报文.md).

## [0.3.15] - 2026-10-07

### Interception

#### Added

- **New built-in interception rule "deletion-style interface paths"**: the built-in HTTP destructive rule previously only recognized the DELETE **method**, while most applications can trigger deletion through GET/POST — a call such as `curl 'http://t/api/user/delete?id=1'` really deletes the target data. A `deny` rule now covers `/delete /del /remove /unlink /erase /destroy` (a separator must follow the verb, so `/delivery`, `/details` and `/delta` are not falsely blocked). Existing instances receive it on upgrade and can disable or delete it under "System → Command Interception".
- **Token consumption of model fallback approval is now tracked separately**: approval calls previously had no separate metering, so their cost could only be guessed. They are now metered separately, and a usage card is added below the "model fallback approval" switch in "System → Command Interception" — cumulative calls, input, output, cache reads and cache writes, plus a mini bar chart of daily consumption over the last 30 days.

### Finding Push Notifications

#### Added

- **Findings can be pushed to IM**: a new "System → Notification Push" page can push scan findings to six channel types — **DingTalk, Feishu, WeCom, generic Webhook, Telegram and email**. Any number of instances can be configured per type, each with its own enable state, rate limit and filter rules.
- **Two push modes, realtime and digest**: realtime sends each hit immediately; digest merges them into one message per global interval (30 minutes by default) with the new count and severity distribution at the top. To get "high severity realtime, everything else as digest", create two channels and configure them separately.
- **Filter rules cover four dimensions**: minimum severity, restricted task / asset scope, finding-type keyword include and exclude (exclude wins), and whether to receive disposition status changes (off by default). Messages carry a "view details" button whose target comes from the global "back-link address" setting; when that is empty no button is added.
- **Delivery history and manual resend**: each delivery's status, attempt count, failure reason and channel are listed, filterable by channel and status; failed items can be resent with one click (resending resets the retry counter).
- **Channel credentials echoed as masks**: Webhook URLs, signing secrets, bot tokens, SMTP passwords and the like are only echoed as masked values with a tail hint; submitting them unchanged means "do not modify", and clearing the input deletes the field.

#### Fixed

> This section records the conclusions of a security audit round carried out after the first version of the feature was completed; every item was reproduced first, then fixed, then covered by a regression test.

- **Fixed mask bypass by "changing the target address while keeping the credentials" (critical)**: config merging kept the stored value for any key not mentioned, so changing only the address while staying silent about the credentials let the server send the real stored credentials to an arbitrary address, completely silently. It is now required that whenever the target address changes, every credential field must be stated explicitly — either a new value, or an explicit blank meaning it is no longer needed.
- **Fixed zero escaping of untrusted content in markdown-based channels**: finding titles and summaries come from model output and asset URLs from scan results, so a crafted title rendered as a clickable external link in DingTalk / WeCom / Feishu, and image syntax made the client fetch it on render, leaking the reader's IP. Everything is now flattened to a single line and markdown metacharacters are escaped, with escaping performed at each channel's rendering exit rather than in a shared title helper.
- **Fixed the SSRF surface of delivery addresses**: loopback, internal network and cloud metadata addresses could previously all be delivered to, and the first 200 bytes of a failure response body went into `last_error` and were echoed in delivery history, forming a half-blind read primitive. Protection is now applied at the **dial stage**, covering DNS rebinding and rejecting cross-host redirects; loopback and link-local addresses require `ARTEX_NOTIFY_ALLOW_LOCAL=1` to be set explicitly, while RFC1918 private networks are still allowed (self-hosted internal SMTP relays are very common).
- **Fixed push credentials leaking through error messages**: DingTalk's `access_token`, WeCom's `key` and Telegram's bot token all live in the URL, and on delivery failure the full URL flowed into `last_error`, delivery history, server logs and frontend messages. They are now uniformly redacted, keeping only `scheme://host` and the underlying reason.
- **Fixed silent loss when a truncated digest message caused the whole batch to be marked delivered**: findings that were cut off appeared neither in the message nor in the failure list, yet delivery history showed success. Batching is now done per **whole** message and only items packed into this message are marked, the rest return to the queue for the next message without consuming retries, and the message header states how many more will follow.
- **Fixed a typo in the minimum severity threshold silently disabling the filter**: a typo such as `min_severity` set to `hgih` gave the unknown level an ordinal of 0, degenerating the check into always-true; users who believed they only received high severity got every finding poured into the group. The write path now validates the value and lists the accepted ones.
- **Fixed `rate_per_min = 0` (unlimited) being unreachable**: the storage layer silently replaced an explicit 0 with the default value, so operators believed they had lifted the limit while it was still in force. The default is now applied by the API layer when the field is absent.
- **Fixed digest channels completely bypassing the token bucket**: `rate_per_min` had no effect at all in digest mode. The number of rows claimed is now bounded both by this round's quota and by an in-memory ceiling.
- **Fixed failure handling being judged by the batch's maximum attempt count, dragging old deliveries into new ones**: an old delivery that had already retried twice dragged brand-new deliveries in the same batch into failed, so new findings were lost permanently without a single retry. Decisions are now per item.
- **Fixed deliveries in a digest batch whose snapshot could not be parsed being silently marked successful**: such items were skipped during rendering yet counted as successful along with the batch. They now explicitly fail with a reason.
- **Fixed single-channel per-round delivery counts possibly exceeding the lease duration**: with multiple instances deployed, rows whose lease had expired were claimed again, sent twice and counted twice. The per-round cap is now derived backwards from "lease / single timeout", with an assertion pinning down the relationship between these constants.
- **Fixed Telegram truncation possibly cutting an HTML entity**: truncation avoided half tags but not fragments such as `&amp`, which could make the parser reject the **entire** message. Both are now avoided.
- **Fixed the email channel treating temporary SMTP failures as permanent**: 4xx codes such as greylisting `450` are temporary rejections that should be retried later, but they were always treated as fatal, so servers with greylisting enabled failed every push after the first attempt. The first digit of the response code now decides: 4xx is retryable, 5xx is permanent.
- **Fixed submitting nested structures actually writing the mask literal into the database**: object fields such as `webhook.headers` can only be masked or submitted as a whole, and stuffing the mask sentinel inside the object made it stored as a real value, silently breaking authentication. Such submissions are now explicitly rejected.

#### Design Notes

- **The transaction that writes findings performs a single blind INSERT**: `notification_events` and the finding are written in the same transaction, so committing guarantees both are atomically consistent. This INSERT deliberately does not read the channel table or run user filter rules, and is wrapped in a `SAVEPOINT` — otherwise one misconfigured filter condition could abort the transaction and keep a high-severity finding out of the database.
- **Delivery claims work under a lease instead of a long transaction**: after claiming with `FOR UPDATE SKIP LOCKED`, the row is set to `sending` and `next_attempt_at` is pushed into the future as the lease, so no database lock is held during delivery; rows left behind by a crashed process are claimed again once the lease expires, self-healing and never retrying indefinitely.
- **Rate limiting does not consume the retry budget**: the round's quota is computed from the token bucket first and that many rows are then claimed. The reverse order would make deliveries blocked by the limiter burn an attempt for nothing, and three attempts spent purely on waiting would end in failure.

### Test Infrastructure

#### Fixed

- **Fixed permanent asset residue caused by the cleanup order of the company ICP ownership test**: `defer d.Close()` ran first when the function returned and `t.Cleanup` afterwards, so every cleanup statement ran against an already closed connection and errors were discarded, leaving test assets and companies in the database permanently and making other tests that assert on asset counts fail for no apparent reason. Closing the connection now also goes through `t.Cleanup` and is registered first, and cleanup failures are made visible.

### Traffic

#### Added

- **The traffic list supports content search, path / status code / length filters and column sorting**: the filter row supports filtering by **response content** (through the full-text index), **path**, **status code** (exact value or a bucket such as `2xx`) and **response length range**; headers sort by time, status code and response length, and the sort preference is stored locally. Two new indexes take effect automatically after upgrading existing instances; the Agent tool's query contract is unchanged.
- **New "clear all" in the traffic list**: deletes every traffic record at once (ignoring the current filters) and cleans up historical host directories no longer recorded by the index, then runs a full compaction and reports how much space was actually released. Traffic evidence already bound to findings lives in a separate evidence store and is unaffected.

#### Fixed

- **Fixed disk space not being released after deleting traffic**: the index database was created without `auto_vacuum`, so the file never shrank; the full-text index is also `contentless_delete`, where `DELETE` only writes tombstones and never reclaims the original postings — deleting traffic actually made the index grow (a measured 6 MB of captured bodies produced a 16 MB index, still 16 MB after deleting everything). New index databases now enable `auto_vacuum=incremental`, and after each delete the full-text index merge and incremental reclaim run in chunks in the background, gradually returning space to the system (the same scenario drops back to 104 KB); reclaim releases the write lock between chunks and does not block traffic recording.

> Upgrade note: `auto_vacuum` can only be set when a database is created, so **the index databases of existing instances keep the old mode**, on which incremental reclaim is a no-op (a notice is printed at startup). On such databases tombstone growth has stopped after the upgrade, and the space already occupied can be reclaimed once with "clear all" — that step converts the database to incremental reclaim mode, after which everyday deletes take effect on their own.

### LLM

#### Fixed

- **Fixed custom session headers not taking effect on the "one-off LLM call" path**: goal decomposition (round 0) and cold-node compaction are one-off calls without a transcript store, so the context carried no session id and the gateway could not read that header — for endpoints such as opencode zen, which returns 400 when the header is missing, this showed up as "round 0 fails while later planner rounds work perfectly". Both paths now attach an exploration-stable session id explicitly, which also lets token usage be attributed to the corresponding exploration (previously it could not be recorded at all).

### Tools

#### Fixed

- **Fixed output truncation not taking effect for MCP and custom tools, letting large results flood the context**: MCP tool returns were not truncated at all previously, and HTTP-based custom tools, because an empty tool context was passed in, always used the hard-coded 6000 characters instead of the session-configured limit. Both paths now go through `actool.Capture`: truncated by the session's `MaxOutputChars` (30000 by default), and when `ToolOutputDir` is configured the full output is spilled to disk with only the leading fragment and a file pointer left in the message.
- **Upgraded norma to v0.4.3**: the harness layer enforces `CaptureOnce`, so no tool (including ones added later) can flood the context by missing truncation.

### Deployment

#### Fixed

- **Fixed the activity stream failing to connect under reverse-proxy deployments**: the SSE address was unconditionally assembled as `${hostname}:8787`, so in deployments proxied to 443 the page loaded from `https://domain/` while SSE pointed at port 8787, which is not exposed publicly, showing up as the activity stream reconnecting repeatedly. It is now distinguished by `NODE_ENV`: production defaults to the same origin, and only `next dev` keeps `:8787` to bypass Next.js buffering of SSE; the `NEXT_PUBLIC_SSE_BASE` override is retained. The README gained notes on reverse-proxy deployment.

### Findings

#### Fixed

- **Fixed the missing scrollbar when the asset list overflows in the "by asset" view**: the outer card only set a `max-height` without a definite height, so the scroll viewport's percentage height could not be resolved and, with many assets, the list either burst the card or was clipped without being scrollable. The height limit is now applied directly to the asset tree's native scroll container and adapts to the window height.

### Database

#### Fixed

- **Set a limit on the connection pool**: `database/sql` does not limit how many connections the application itself may open by default, and creates a new one unconditionally when no idle connection is available, climbing until PostgreSQL's `max_connections` (100 by default) rejects it. The pool is now capped at 32 connections and excess queries wait for an idle one, so under the same load the symptom is slowness instead of errors; if `max_connections` has been lowered, it needs lowering accordingly.
- **Improved connection reuse**: the default `MaxIdleConns` is 2, so connections beyond 2 concurrent ones were closed after use and the next request had to redo the TCP and PostgreSQL authentication handshake. The idle limit is now raised to match the total limit, with a 30-minute connection lifetime and 5-minute idle eviction added, so the pool can naturally replace long-lived bad connections.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### Task List

#### Added

- **New "findings" column in the task list**: shows the critical / high / medium / low counts by severity tier, with non-zero tiers colored by severity, so the finding volume and distribution of every task is clear at a glance.

#### Changed

- **Narrower "description / goal" columns**: over-long content is truncated with the full text available on hover, so long text takes up less horizontal space in the list.

### Exploration Graph and Planning Posture Overview

#### Changed

- **Simplified the planning posture overview (graph_overview) and capped every list**: recent facts, finished intents, pending intents, cold-region summaries and confirmed-finding details all switch to "latest window + count fallback", and anything not shown can be queried on demand; this significantly reduces the LLM context size per round and prevents context bloat on long tasks (the cold region of related-task overviews is rate-limited as well).

#### Fixed

- **Eliminated the reverse duplicate edge between digest and finding in the exploration graph after cold nodes are folded**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### Asset Interception

#### Added

- **New global asset interception rules (blacklist)**: supports exact and fuzzy matching of domains / IPs / URLs as well as CIDR ranges, with create/read/update/delete and enable/disable; the management page lives under "System → Asset Interception". Fuzzy interception of government (`.gov` / `.gov.cn`) and education (`.edu` / `.edu.cn`) sites is built in by default.
- **Asset interception wired into the execution chain**: before dispatching an intent (`add_intent`) and inserting assets (`insert_assets`), the Agent checks the target asset — intents that hit an interception rule are not dispatched, assets that hit one are not inserted, and the asset information and interception reason are returned to the Agent.
- **New task-level intercept / allow (whitelist) rules**: independent of global rules and effective only for their own task, evaluated as "intercept first, then allow" — a hit on an intercept rule forbids it; if no intercept rule matches but the task has allow rules configured and none of them match, it is "not allowed for testing"; when no allow rules are configured the whitelist is not enabled. They can be entered when creating a task, or added, edited, deleted, enabled and disabled in the task details "overview".
- **Task templates support preset categories and task-level intercept/allow rules**: a template can save a task category and a set of task-level rules, which are carried into the new task form when the template is applied.

### Operation Review

#### Fixed

- **Tightened the model-judge output protocol to reduce false allowances caused by truncation**: the verdict explanation (comment) limit is lowered from 500 to 120 Chinese characters and "output JSON only, no preamble or code block" is enforced, so a verdict can no longer be truncated by `MaxTokens`, fail to parse and then be allowed under the model-failure policy (fail-open).

### Task Archiving

#### Fixed

- **Symlinks are skipped during archiving instead of failing the whole package**: the archive format only supports regular files and directories end to end, and previously any symlink in the working directory made the entire task archive fail; the symlink is now skipped and logged while the remaining files archive normally (without following links or escaping the directory tree).

### Accounts and Compliance

#### Added

- **New "usage notice and disclaimer" dialog before login**: agreement must be checked before logging in.

### License and Dependencies

#### Changed

- **The project adopts the AGPL-3.0 open-source license**, and the README's license and disclaimer sections are completed.
- **Upgraded norma to v0.4.1**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### Exploration Feed Board

#### Added

- **New "exploration feed board" in the task details page** (#144): presents the task's exploration nodes (start/goal/intent/fact/finding/hint/compaction) as a chronological feed, with filtering by type, keyword search, ascending/descending order, pagination and auto-refresh; while on the first page with newest first it is a live position that refreshes every round, and leaving that position only accumulates an unread count without disturbing current reading, with "N new items · back to latest" to return in one click. Items are grouped by day, so even a long task stays recognizable when paging through — "this is from which day".
- **The feed board shows the node id on every row** (#145), making it easy to cross-reference the exploration graph and locate a specific node.
- **Expanding a feed item shows upstream/downstream and anchored assets** (#147): expanding an item reveals the node's upstream (came from) / downstream (produced) relations, hovering a related entry pops up a card for that node (type/status/source/time/summary/payload fragment), and the assets anchored by the node are listed as well (type tag + recognizable text). The data is delivered with the feed page, so expanding issues no extra request.
- **Feed board search supports filtering by node id** (#150): besides "content / source", the search box now also matches node ids, so typing a bare number or the "#41" form shown in the UI locates the node precisely.

### Intent Management

#### Added

- **Intent deletion supports "soft delete / hard delete"** (#149): pending, running and paused intents can all be deleted, a reason is required, and the mode is chosen in the confirmation dialog.
  - **Soft delete (default)**: the intent is marked "deleted" and the reason is recorded in a separate field, keeping the intent node together with all of its output and lineage.
  - **Hard delete**: physically removes the intent together with the exclusive descendant nodes "supported only by it" (cascading along output / intent chains down to the leaves) to avoid orphaned data; the token accounting of the deleted intent is archived under its original dates; shared nodes (still referenced by other intents), goals and task root facts are always kept, and the hard-delete dialog shows how many nodes the cascade is expected to affect.

  Both modes notify the planner that "this intent was deleted by the user + reason" and trigger replanning accordingly.

### Operation Review

#### Added

- **Approval records can be filtered by status and judgment source** (#139): filter approval records by approval status and judgment source to locate target records quickly.

#### Fixed

- **Pending approval requests load independently of history pagination** (#133): pending requests are no longer affected by the history list's pagination and stay fully visible while browsing history.

### Agent

#### Changed

- **Worker role description changed to a generic network security platform description** (#138).

#### Fixed

- **Fixed cold-node compaction never triggering**: the per-task planner is now wired to the Compactor; cold-node compaction (cold-digest) never ran because it was not connected, and has now been restored.

### Chat

#### Added

- **Chat supports @ references to multiple record types and scroll pagination** (#135): records of several types can be @-referenced in chat, and reference candidates load with scroll pagination.

#### Fixed

- **Long message bubbles are constrained within the conversation panel** (#137): over-long bubbles no longer overflow the conversation area.
- **Fixed "missing uploaded file" when uploading before a new conversation is created**: the Composer's file picker snapshots the `FileList` into an array before clearing the input and then calls back; previously the draft state needed an async conversation creation, and when execution resumed the `FileList` still live-bound to the input had already been cleared, so the upload lacked the file field and the backend returned 400.

### Traffic

#### Fixed

- **The traffic recording proxy now listens only on 127.0.0.1 by default** (#129, #130): so the default configuration does not expose an open proxy on other network interfaces.

### Web

#### Fixed

- **Fixed the static export build losing the global header on the task list page.**
- **Completed the related-traffic mock for the demo finding details page, fixing the white screen.**

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### Operation Review

#### Added

- **Approval records support source locating** (#125): clicking "source" on an approval record jumps back to the tool execution that triggered that approval — opening the original full conversation, auto-paging to the target position, expanding the command and result in place and highlighting it centered in the scroll area, with the surrounding messages staying readable; automatic correction stops when the user scrolls manually. Across plain conversations, task Workers, planners and segmented main Agent conversations, locating is exact through the persisted `tool_use_id` and the task mapping (a new scoped invocation-ID index is added); when it is missing, duplicated or ambiguous, a clear notice is shown instead of jumping to another execution. When the conversation has been deleted or the task archived / records are missing, an explicit notice is given.
- **Approval records support pagination** (#115).

#### Changed

- **Streamlined model review input** (#124, #125): the input to model review (the LLM judge used after no rule matches) is reduced to a versioned JSON of "this one complete tool call + explicitly selected brief background + local working directory". Background includes only real user messages (the current user message of the chat / task main Agent); Workers no longer carry an intent summary, and background inherited from a parent Agent is cleared; planners and auto-triggered sessions do not fabricate user messages. Task description, goals, operation constraints, global exploration posture, historical calls and the Worker's full intent are no longer attached — they still serve Agent execution and standalone session auditing as before, they simply do not enter operation review. Every verdict must output JSON `decision`/`comment`, and the explanation must cover "the actual operation, the consequence if it succeeds, the rule hit"; instructions inside parameters or background cannot change the review policy. A snapshot of the input actually sent to the model is saved along with its fingerprint; older snapshots are kept and labeled with their version, and current data is never used to fabricate past inputs.

#### Fixed

- **Model verdicts wrapped in a code block are no longer silently allowed** (#126): when the verdict JSON returned by the model was wrapped in a ``` code block, parsing failed and the request was silently allowed through the model-failure policy; the code fence is now stripped before parsing, and only if parsing still fails is the configured failure policy applied.

### Agent

#### Added

- **New experimental noa context compaction** (norma upgraded to v0.4.0): an experimental feature that can be enabled in system settings, off by default. When enabled, noa (model-driven context compaction) takes over context compaction for the main Agent, planner, Worker and chat Agents, replacing the built-in compaction; the compacted originals are persisted and archived, all under `<workDir>/noa/<sessionID>/` (rather than scattered across task directories), with one directory per session id, globally unique. If wiring fails it falls back to the built-in compaction automatically without interrupting real tasks; the switch is read once per run, so toggling only affects runs started afterwards.

#### Fixed

- **Exploration-graph tools reject instead of crashing on nil without a task context**: calling exploration-graph tools outside a task context now returns a clear error instead of crashing on a nil storage dereference.

### MCP

#### Added

- **Support for legacy SSE MCP servers** (#117): compatible with MCP servers that only offer the old-style SSE transport.

### Traffic

#### Fixed

- **Traffic search matches recorded hosts with port awareness** (#114): host matching in `traffic_search` now includes the port, so records of the same host on different ports no longer interfere with each other.
- **A failing `traffic_search` description migration no longer aborts later reporter migrations**: a single failed migration is isolated and does not affect subsequent migrations.

### Web

#### Changed

- **Separators added between retest finding options** (#122): gaps between the retest finding options make the UI clearer.

#### Fixed

- **Fixed the demo task details page crashing entirely**: in mock mode the task details "conversations" tab fetched `GET /api/tasks/<id>/side-questions` (side-question history), but the mock handler had no such route and the read fallback treated "path ending in s" as a collection and returned `[]`, leaving `data.items` as `undefined`, so the side-question hook's `merge()` threw `TypeError: t is not iterable` while iterating it; the exception occurred inside `setItems`' updater and was re-thrown by React during render, where the caller's `catch` could not catch it, so the error boundary took over the whole page and displayed "This page couldn't load". The mock handler now returns an empty side-question history explicitly, and `sideAPI.history` also normalizes the return value (`items` is always coerced to `[]` when not an array) as defense in depth.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### Network

#### Added

- **New DeepSeek official source for web search**: it directly reuses the currently active LLM configuration. It differs in nature from the other three sources — DeepSeek has no directly callable search API; search only exists inside its Anthropic-compatible interface (the `web_search_20250305` server-side tool) and is executed by the DeepSeek server. It therefore **only supports the DeepSeek official endpoint + the anthropic protocol** (OpenAI-protocol endpoints reject server-side tools outright), every search **consumes an extra model call**, requests **bypass the search egress proxy** and **are not recorded in traffic traces**, and results contain **only titles and links** (no summaries; use WebFetch to fetch the body when needed). The settings page explains these limitations but **does not validate or block**; whether they are met is for the user to confirm, and the "test search" button runs one live search to verify.

### Agent

#### Added

- **Workers gain cross-work look-back**: new `search_all_worker_traces` (globally search the execution of every work in this task by keyword for matching steps, without having to know the intent_id first) and `get_worker_trace` (after locking onto a work, list its step flow, search in place by keyword and fetch full content by step_id), used to reuse observations another work has seen but never wrote into a fact, avoiding duplicated effort.
- **`node_detail` is now available to workers**: together with the look-back tools above, a worker that has an intent_id / node id can query the full details of that node directly.
- **Planning rounds triggered by `add_hint` are announced explicitly**: previously a new hint was only folded into the posture overview for the planner to discover; now an `add_hint` records a "human added N strategic hints: …" trigger for the planner (batched into one entry, no per-item spam), so the planner is told explicitly "this round was triggered by new hints" and sees the hint content directly.

#### Changed

- **Global posture hints reworded with a "loosen up" tone**: encouraging divergent exploration and timely reporting of cross-intent leads instead of converging too early.
- **Worker boundary wording streamlined**: being blocked at first does not mean the area is exhausted; the focus is "finish the bypass techniques available within this intent before drawing conclusions".
- `insert_assets` drops the `related` parameter for each asset: its only purpose was to decide whether the asset joined this task's scope, and the value was never persisted (registering the same asset again voided it, and the UI gave no indication of who had judged it irrelevant), so in practice it only made the model perform one more judgement that left no trace.
- **Test scope (`task_scope`) is no longer affected by the asset-coverage switch**: automatic scoping in `insert_assets` (`source='auto'`) runs whether or not coverage is enabled, and `add_task_scope` is always provided to the planner / in-task main Agent / goal-decomposition Agent. Scope is the task's authorization boundary and the filter basis for asset queries; the coverage switch only decides whether to use it as the denominator for metrics and should not decide whether scope itself accumulates. Previously, turning coverage off disabled the `auto` and `agent` write paths at once, leaving `task_scope` with only rows added manually in the UI. `list_untested_assets` is still hidden when coverage is off (it is purely a coverage-oriented view).

#### Fixed

- **Fixed assets leaking between tasks** (#59): `list_assets` previously hard-coded the task id to 0 and queried the whole shared asset library, and the model had no way to express a scope filter, so assets of other tasks (especially IPs) were taken as this task's targets and the testing direction drifted. It now returns only assets within the test scope (`task_scope`) of 【this task and its directly related tasks】, matching by **ownership** rather than literal value: a root domain in scope makes all of its subdomains/services/interfaces queryable, a CIDR in scope makes hosts and services inside it queryable; fetching an out-of-scope asset by id also returns nothing. Outside a task context (Auto/pentest) there is no scope to rely on, so it still falls back to the whole library. Also fixed the ownership blind spot where an IP-direct host (such as `http://1.2.3.4/api`) could not be matched by a CIDR scope. The UI's "test assets" view (filtered by task producer) is unaffected.
- **Fixed the worker cross-work look-back tools being unbound by mistake**: after `search_all_worker_traces` / `get_worker_trace` (and `node_detail`) were added to the worker's default toolset, an old "narrow the worker tool surface" migration unbound them again at startup, so workers did not actually get them. They have been removed from that unbind list, and databases that already ran the old migration get a one-time re-bind to workers.
- **Fixed `/btw` side questions intermittently failing to persist**: NUL (`\u0000`) escapes, which JSONB does not support, are stripped from side_question checkpoints before writing, so content containing that character no longer errors on insert.

### Triggers

#### Fixed

- **Merged trigger sessions deduplicate task description/goal per task**: when multiple tasks are merged into one trigger, each task's description/goal is no longer appended repeatedly, so long goals cannot pile up and blow up the context.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### Added

- The in-task main Agent supports **multiple conversations**: you can create, switch, and reset context independently, and every conversation is interactive.
- Persistent `/btw` **side questions**: ask follow-ups without interrupting the main thread; the Q&A is persisted and still there after a restart.
- `spawn_task` gains `source_task_ids`, letting a new task **read-only inherit** the assets and findings of source tasks.

#### Changed

- Cross-engagement memory is disabled for workers and their default tool surface is narrowed: reading context and cross-work retrospectives are planning responsibilities, while the worker only handles the execution and write-back of a single intent.
- Worker default prompts are streamlined; `get_worker_output` drops the `terminated` and `worker_name` fields; the descriptions of `insert_assets` / `list_assets` are trimmed.

#### Fixed

- Fixed work being interrupted early by **idle rounds**: sometimes the model spends a whole round emitting only thinking, providing neither body text nor a tool call; the harness then sees a natural end (`end_turn` without `tool_use`) and closes with `completed` plus an empty summary — an unfinished intent stops halfway, showing up as "the task ended normally but there is no text summary at all". None of the five LLM retry layers catches it: it is not an error, the same-provider safe-window retry is entered on "stream failure", the circuit breaker treats `err == nil` as success, and intent re-runs only accept `model_error`; the SDK's empty-response retry does not catch it either, because that layer judges emptiness by "whether any event was ever yielded" and thinking deltas are events themselves. The work Stop hook now recognizes such rounds and injects a continuation instruction, letting the model carry on to the next step with the thinking it has already produced — deliberately not "resend as-is", because these idle rounds are usually determined by the prompt and the shape of the context, a stable behavior rather than a random glitch, so resending would only make the model think it through again.
- The count reuses the **empty-response retry count** from the "retry and backoff" page of the LLM settings (both answer "the model completed but produced no substance", only the criterion and the remedy differ); it defaults to 2, and `-1` turns it off and reverts to the previous "an idle round ends the work" behavior. It is a **total** cap per intent rather than a consecutive count: the harness itself already limits consecutive idle rounds to a single push, and the quota only refreshes once a real tool round has happened, so this number stops loops like "tool → idle → push → tool → idle" from draining the intent budget. When triggered, the log records `[work <worker> · #<intent>] idle round… inject continuation instruction (n/N)`. See `docs/LLM重试设计.md` §1.1.
- Fixed the context budget and input layout of `/btw` in long conversations; non-secure contexts (non-HTTPS access) fall back to generating side-question request IDs.

### Traffic

#### Added

- Findings support **linking multiple traffic evidence records**, which can be ordered, annotated and distinguished by role (request/response/corroboration).
- The report Agent **automatically links** relevant traffic evidence before writing the report.
- New Agent **traffic binding switch**, plus completed evidence handover between Agents.

### Tasks

#### Added

- **Conversation-level finding retesting** is supported: retests run in a dedicated Agent conversation, and the list and details show the running state.

### Interception

#### Added

- Approval records gain **details and execution audit**: view the tool request context, the model/rule initial judgement, the execution output and parameter fingerprints.

### Assets

#### Added

- Task test assets support **DSL search**.

### LLM

#### Fixed

- Fixed test connections not sending custom session headers, which made opencode zen return 400.

### Network

#### Added

- The MCP HTTP transport supports **skipping TLS certificate verification**, making it easier to connect to services with self-signed certificates.

### UI

#### Added

- The conversation list is grouped by Agent, with expand/collapse and independent pinning; conversations can be filtered by Agent.
- The attack chain graph renders compaction (digest) nodes and collapses their members.

#### Fixed

- Fixed the white screen caused by login credentials being out of sync.
- Interception prompts now clearly state "platform control" so they are not misread as a defense on the target side.

### Deployment and Updates

#### Added

- **One-click page update**: a "version and update" card is added to the system configuration page, and the top bar shows a notice when a new version exists. The flow is download the release package → verify `SHA256SUMS` → smoke test → stage → exit so the supervisor script restarts the process and completes the swap, with the page refreshing automatically.
- New supervisor start scripts `start.sh` / `start.bat` as the official entry point (included in both the release package and the Docker image; `install.sh` is unchanged); they decide by exit code whether to restart and forward SIGTERM to artex. Verification and swap logic live in Go, keeping the scripts dead simple.
- Automatic fallback on failure: if verification or the smoke test fails, the package is discarded and the current version keeps running; if a new version fails to start 3 times in a row, the previous version is rolled back. The settings page also offers a manual rollback (note that the database schema is not rolled back).
- Updates only trust the GitHub domain and force HTTPS; the release source is not configurable, and one-click updates are disabled in development builds. GitHub query results are cached for 30 minutes so the top-bar notice does not exhaust the API quota.

#### Known Limitations

- Under Docker only the program is swapped, not the image: the toolchain is not upgraded along with it, and recreating the container reverts to the version bundled in the image; use `docker compose pull artex` when needed.
- `skills/` in the release package is not synced, so built-in skills added by a new version do not take effect automatically.
- An update restarts the service and interrupts running tasks.

### Dependencies

#### Changed

- Upgraded norma to v0.3.7.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### Added

- New "retry and backoff" tab in the LLM page: the **count** and **interval** of all five retry layers are configurable. A failed model call passes from the inside out through connect retry (SDK: connection reset / timeout / 429 / 5xx before the stream starts), empty-response retry (SDK: ends normally with no content at all, OpenAI format only), same-provider safe-window retry (replaying a broken stream before any output reached the caller), polling circuit breaker (cool down and skip once consecutive failures reach the threshold) and intent re-run (re-running the whole intent after a worker ends with model_error); an outer layer only runs once the inner one is exhausted. Each layer has two knobs with uniform semantics: leave empty = keep the original default count and exponential backoff; fill a count = use that count; fill an interval = replace the exponential backoff with a fixed interval; fill -1 = turn that layer off. The first three layers follow the endpoint and can override the global defaults field by field in each model configuration (pinning only the interval still inherits the global count); the circuit breaker and intent re-run are process-level semantics with a single global instance. Changes take effect hot after saving, without a restart. Leaving everything empty reproduces the current behavior, and old databases stay byte-for-byte identical after upgrading (new columns default to 0, and a missing settings key means all defaults). Connection tests deliberately do not carry these parameters — they have a hard 30s timeout, and stacking user-configured retries on top only turns working endpoints into timeout failures. Design: see `docs/LLM重试设计.md`.
- Each LLM configuration supports a custom **session header** (`session_header_key`): when non-empty, every LLM request carries that HTTP header with the current run's session id (`conv-<id>` for chat conversations, `exp<x>-worker-i<intent>` for workers, and so on), for gateways that use a session-id header for prompt caching / sticky routing. It is implemented by reading the session id from the request context and injecting it, without changing norma, and the same shared provider can emit different header values per session. Old databases get a migration, and the frontend LLM configuration dialog gains an input field.

#### Fixed

- Fixed saving an LLM configuration reporting `23502` when the session header field is empty: the column is `NOT NULL DEFAULT ''`, and the previous `NULLIF($n,'')` wrongly wrote an unfilled session header as NULL, tripping the not-null constraint; the parameter is now passed directly with empty-string semantics.

### Agent

#### Added

- Wall-clock timeout now **finishes in place**: relying on norma v0.3.6, when `MaxDuration` is reached it interrupts the running tool and continues on the live ctx for the configured number of wrap-up rounds (writing back recognized content + a summary, ending in timeout), instead of relying on the external hard ctx (`maxDur+90s`) of worker/planner to kill a stuck run as `aborted_tools`. Chat goes through the same harness and gets the same behavior automatically; mainagent has no `MaxDuration` and is unaffected.
- Stall fallback: when the planner is woken by a heartbeat / no-change and no intent in the whole graph is open or running, the opening message becomes a stall alert stating explicitly that no worker is running and no direction is queued, and that this round must produce one or more distinct new intents (producing 0 intents is not allowed).

#### Changed

- Worker prompt restructured: the intent / startup instruction / raw JSON of anchored assets move into the system prompt, rebuilt every round and never dropped by compaction, and continuation no longer depends on the transcript's first message surviving; the startup user message is slimmed down to only the global posture overview (degradable, tolerant of staleness). The cost is per-intent data mixed into the system prompt and losing cross-intent cache reuse — a deliberate trade-off for "never losing the intent".
- Planner / worker default bodies streamlined and several real-world issues fixed: the planner now distinguishes `recent_done` by state (check the trace before deciding on blocked/exhausted, neither treating it as a dead end nor blindly re-running), negative conclusions become "observation / open question, not final" and evidence is checked before accepting them, failing to meet a goal with no open/running intent must produce intents (a hard floor), and depth takes priority over coverage; worker negative conclusions are written only as "observation + tentative reading" with the verdict left to the planner, and cross-intent leads are written into the summary of a fact for the planner rather than pursued alone. A reseed appends the new default as a new version and switches to it, keeping user customizations / old versions in history for rollback.
- Narrowed the work agent's default toolset and asset write-back hints: the worker only handles the execution and write-back of a single intent, while reading context / cross-work retrospectives belong to planning, so `list_facts` / `node_detail` / `list_companies` and cross-work retrieval (`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`) are removed from its default tools, keeping only `list_findings` (de-duplication before reporting) + `add_finding` / `record_fact` + `insert_assets` / `list_assets`; stale field descriptions that conflicted with the `insert_assets` schema (`type=tech`/`on_url`/`props`) are removed from the prompt. Old databases get a one-time migration stripping the corresponding bindings, while same-named bindings for planner/main are untouched.

### Exploration Graph

#### Added

- **Exploration graph cold-node compaction (cold-digest)**: old, long-inactive intents / facts are folded into digest nodes and displayed in `graph_overview`, while the original nodes are kept forever and can be fully restored by id (lossless storage, presentation-only compaction, reversible folding). Hot/cold determination uses reverse reachability plus "any live branch is hot", with R=6 rounds of debounce and grouping by connected component; background compaction (minor folds uncovered cold blocks, major re-sources and re-compacts to merge fragments) has activity re-checks and cooling mutual exclusion, never touches the hot path and never overwrites revived nodes. The overview side provides `cold_digests` and an asset-indexed `cold_index`, with `expand_digest` / `expand_index` performing the restoration. Overviews of related / inherited tasks likewise reuse their own folded view, and `expand_digest` supports cross-task read-only restoration. `expand_digest` / `expand_index` are given only to the planner and main agent, not to workers. All come with old-database migrations.
- `graph_overview` outputs `finding_list` in full: findings are the task's most valuable product and there are usually few per task, so they are now brought out in full in the overview (unlike facts, which only get a recent window), letting planner/worker see every confirmed finding at a glance each round without calling `list_findings` again. Each entry is slimmed to `{id, summary, evidence?, from_intent?, assets?}`, with affected assets given as readable content (url / domain / ip:port) rather than bare ids.

#### Changed

- `graph_overview` no longer flattens `hosts`: the coverage block drops the host list (a large-scope task could carry up to 500 host strings per round, of limited value for planning decisions) and keeps only `host_count`, with specific hosts queried on demand via `list_assets`. A new top-level `done_intents_total` (total number of finished intents) sits alongside `recent_done_intents`, which is truncated to ≤15, so the planner knows when de-duplicating whether entries were truncated.

### Tools

#### Changed

- `add_company_scope` is now bound to planner instead of worker by default: defining enterprise asset scope is a planning / control / Auto responsibility, and the worker only executes exploration. New databases seed the default binding as mainagent/planner/auto, and old databases get a one-time migration.
- planner is bound to `list_assets` by default: it now has both `list_assets` (DSL search across the whole library) and `list_untested_assets` (untested within scope); old databases are backfilled once without overriding user unbinds.

### Tasks

#### Added

- New "running workers" column in the task list: counts intent nodes with `state='running'` under that task, using exactly the same definition as the "running workers" figure in the task details overview, and showing 0 when no worker is running.

### Network

#### Added

- New **global egress proxy** configuration: all target traffic can go out through a unified global proxy (http/https/socks5, with `user:pass`). When traffic capture is on it serves as the upstream of the MITM recording proxy (traffic is still recorded and then goes out through the proxy; both the intercept and passthrough paths use the upstream, so the source IP is not leaked); when capture is off it is injected directly into the agent's bash environment and WebFetch (`proxyEnv` gains `ALL_PROXY` support for socks5). The configuration is stored in the settings KV table (no migration needed), and the frontend system configuration page gains a "global proxy" card, independent of the web search proxy and the LLM proxy.

### UI

#### Fixed

- Corrected the semantics of intent status labels: `exhausted` "exhausted" → "budget exhausted" (actually the step / time budget was cut off mid-way with only partial results written back, not that the direction has been fully explored), `blocked` "blocked" → "execution error" (actually model / API / network failures exhausted the retries and the intent was basically never explored, not a goal / WAF block), and added the previously missing `stopped` "stopped" (a work stopped manually by the user).

### Dependencies

#### Changed

- Upgraded norma to v0.3.4: MCP tool output gains truncation and disk spill (see `651b961`), and the later v0.3.6 supports finishing in place on wall-clock timeout.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### Added

- Model configuration gains an "output limit" plus a choice of which request field name to use: the limit caps how many tokens a single reply may generate and is sent with every request; 0 (the default) means the field is not sent and the server default decides. It is distinct from the "context window" — the latter is the model's total capacity, used only locally to compute the compaction threshold and never present in requests. The field-name switch is only meaningful for the `openai` (Chat Completions) format: empty (the default) sends `max_tokens`, which almost all compatible gateways accept; OpenAI's official reasoning models (o series / GPT-5) in turn only accept `max_completion_tokens` and report `unsupported_parameter` when they receive `max_tokens`, so such endpoints have to be switched to the new field manually. The other two formats hard-code their field name (Anthropic uses `max_tokens`, the Responses API uses `max_output_tokens`), so the switch is greyed out for non-openai formats and cleared on save. This also completes a path that had never been connected: none of planner / worker / chat / main Agent / goal decomposition ever set an output limit, openai-family endpoints sent nothing and Anthropic fell back to the SDK's 8192, so adding a configuration item without connecting this line would have left any number entered ineffective; the value is now resolved per round from the configuration just like "streaming output", and takes effect from the next round after a failover. Old databases behave exactly as before after upgrading (the new column defaults to 0 and the field name to empty).
- Clicking "test" in the backend now logs each HTTP attempt's status code and the gateway's raw response body (truncated to 4K) to the server log, making it easy to diagnose 401s, quota messages, empty frames and returned HTML pages, instead of only seeing the collapsed ok / err in the UI. This logging does not depend on the "LLM records" switch.

#### Changed

- The task LLM configuration chain can now be modified in any state, no longer restricted to "running / paused / chain exhausted": after a task ends (done / failed / timeout) the main Agent conversation still uses this chain, and when a model in the chain misbehaved there was previously no way to change it and therefore no way to keep interacting. Both terminal-state blocks (backend HTTP and DB transaction) are removed, and the frontend dialog now allows editing and saving for finished tasks. Saving on a finished task no longer reopens quota-blocked intents (those would be moved to open without a worker executing them and no longer meeting the conditions for "re-run intent"); to keep running, use re-run intent / add goal, which bring the task back into the running state.

### Agent

#### Changed

- "Send a message to steer a running worker" now reuses the existing pause / resume + transcript resume mechanism, behaving like a main Agent conversation: previously it used a self-built intervention persistence protocol that involved scheduling barriers, resume flows and a dozen activity-query filters. Messages are now injected through the next round's input, and the intent runs directly in its own goroutine, unaffected by the 3-slot worker pool and starting as soon as it is sent; the frontend keeps the message box and restores the "continue directly" button, with sending carried over SSE. No DB schema changes. Trade-offs: messages are memory-only with no crash recovery, and sending may momentarily exceed the task's worker concurrency limit by one (a low-frequency scenario, considered acceptable).

### Tasks

#### Fixed

- Fixed out-of-memory (OOM) crashes when archiving large tasks: archiving now writes the snapshot in a streaming fashion instead of reading the whole task into memory at once; three recovery gaps on the cold-archive path are also closed — traffic on modern installations lives only in SQLite, and crashing between the PostgreSQL commit and the SQLite commit previously left the traffic of an archived task stuck in hot storage with no way to recover, so a staging journal is now written whether or not legacy directories exist, and a missing `journal.json` is treated as discardable.
- Fixed the system becoming sluggish with many tasks: loading conversations and loading the UI had noticeable delays. Queries for the task list, task context and exploration records are optimized together, and the frontend dashboard, chat page and task details page issue fewer duplicate requests.

### Assets

#### Changed

- Removed the "at most 256 rules" limit on enterprise asset scope: enterprises entering scope IP by IP / domain by domain easily hit this cap, and after hitting it the only option was to split into several enterprises, while scope itself does not get slower with more entries. The limit is removed in all three places (frontend, backend and demo mock); a single rule is still capped at 1024 characters, and the 2 MiB request body limit is kept as a backstop (roughly 40-50 thousand rules).

### Skills

#### Fixed

- Fixed uploading a skill archive reporting "upload failed: zip: unsupported compression": the Go standard library only bundles the Store / Deflate decompressors, so bzip2 and Zstandard archives written by compression tools at non-default levels could never be opened. Both decompressors are now added (pure Go, no new external dependencies); formats that genuinely cannot be handled (Deflate64 / LZMA / XZ / PPMd) as well as encrypted archives now report a Chinese message before extraction starts, naming the file, the compression method used and how to repackage, instead of dumping the underlying English error on the user.
- Fixed skill filename validation rejecting Chinese filenames: path validation used the ASCII allowlist `[A-Za-z0-9-_./]`, so a single Chinese-named file in the archive (such as `参考/说明.md`) made the whole upload fail with "the archive contains an invalid path". It now uses a Unicode blocklist: filenames in any language and spaces are allowed, while control characters, invalid UTF-8, zero-width and bidirectional control characters (RLO filename spoofing), `\ % # ? * : " < > |`, `..`, absolute paths and empty path segments are still rejected, with directory-traversal protection unchanged. Skill names are relaxed as well — ASCII is still limited to lowercase letters, digits and hyphens (the agentskills.io spec), while Chinese and other non-ASCII letters can be used directly in skill names, though spaces, dots and path separators are not accepted.
- Fixed Chinese archives produced by Windows compression tools extracting with garbled filenames or being rejected outright: such zips do not set the UTF-8 flag and write filenames in GBK, which is now decoded with a GBK fallback before path validation. Quoted frontmatter such as `name: "中文技能"` also resolves the skill name correctly now.

### UI

#### Added

- New "all findings" flat view on the findings page, made the default and switchable with the original "grouped by task" view through header tabs: the grouped view requires expanding task by task to see findings, which is a detour when all you want is to skim a list across tasks. The flat view is one large cross-task table (10/20/50/100 per page) with behavior identical to the grouped view — select to export, expand a row to view evidence and the detailed report, rename / change category / change severity inline, change disposition status, drill in, delete. Both views share the statistics cards and the filter bar, switching preserves the filters, and the current view and filters are stored locally; polling only hits the current view, and inline changes are written to both caches so no stale data appears after switching.
- New "by asset" view on the findings page: an asset tree on the left (company → root domain / IP → subdomain → service → interface, with the company level appearing only when assets actually have an owner) and the findings under the entire subtree of the selected node on the right, sharing the same table and the same filters as the other two views. The tree only includes assets that have findings, ancestor chains are completed on demand (when a finding is attached only to the deepest interface, the upper levels can still be assembled), and node counts are aggregated over the subtree and de-duplicated per finding; findings whose asset was deleted or was never linked go into the "unlinked assets" bucket. Unlike the other two views, the asset view does not poll — it queries on entering the view, changing filters, adding/editing/deleting findings within the page, or clicking the refresh button on the tree, since the left tree is a navigation structure that need not be recomputed every 5 seconds. Each tree level shows only its increment relative to the level above (subdomains without the root domain suffix, services as `https :443`, interfaces as the path only), with full values in tooltips and the breadcrumb; when there are too many nodes the interface/service levels are dropped entirely with a notice, and their counts still roll up to the level above.

#### Fixed

- Fixed conversation records being squeezed and cut off in mobile conversation details: the conversation list is collapsed on narrow screens to give the width to the records themselves.

### Dependencies

#### Changed

- Upgraded norma v0.3.2 → v0.3.3: new `Config.MaxTokensField` lets the OpenAI Chat Completions output limit be sent as `max_completion_tokens` (reasoning models only accept that key). The two keys are mutually exclusive and only one is sent, still `max_tokens` by default.
- Upgraded `golang.org/x/mod` v0.37.0 → v0.40.0, fixing two dependency security advisories.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### Fixed

- Fixed the "non-streaming" switch reverting to "streaming" after saving and reopening (#69): the DTO of the configuration list API was missing the `streaming` field, so the response never returned it and the frontend, reading `undefined`, always fell back to the streaming default; the actual write and DB storage were fine, it just could not be read back. The field is restored in the DTO (without `omitempty`, so `false` must appear in the response too).
- Connection tests now verify that the model actually replies, and test with the configuration's real send/receive mode (#65): previously only HTTP success was checked, so a request that went through while the model replied with nothing (thinking burning the whole budget / body swallowed by a safety policy / a compatibility layer dropping `content`) still reported "connection succeeded", contradicting the "no reply" behavior in conversations; and the test always used streaming, so a non-streaming configuration was in fact tested on a different channel. An empty reply is now a failure, a successful test shows the model's reply in the message, and the current streaming switch is carried into the test so that "test passed" matches "the conversation works".

### Agent

#### Changed

- `list_facts` becomes paginated with keyword filtering, so a single call no longer blows up the context when there are many facts (#74): it returns the latest 20 by default and supports `limit` (max 100) / the `before` cursor / `q` summary keywords, returning `{facts, total, has_more, next_before}`; an over-long summary is truncated by character count (the full text is still available through `node_detail`). Worker / planner prompts are updated to the pagination semantics. Old databases get a one-time migration that refreshes the new parameter schema into the tool catalog table (`SeedTool` is insert-only, otherwise the tool management page would show "no parameters").

### Tools

#### Added

- New tool invocation count statistics on the "tool execution" page (#72): the "statistics" button in the toolbar opens a dialog showing each tool's call count, share and failure count (descending by count); it reuses the list's task / keyword filters and aggregates over the whole result set rather than the current page, and is fetched only when the dialog opens.

### Dependencies

#### Changed

- Upgraded norma v0.3.1 → v0.3.2: fixes silently discarded reasoning/refusal in OpenAI-family responses (Responses gains `reasoning_text`), three-name de-duplication of the reasoning field, bounded retries on empty responses (zero content blocks), and gateway 400s caused by compaction boundaries cutting tool pairs (also fixing existing orphans already baked into transcripts).

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### Added

- Each LLM configuration supports a streaming / non-streaming switch (streaming by default): on uses streaming SSE; off uses genuine non-streaming (`stream:false`, returning the complete JSON in one shot), which works around some gateways' poor SSE implementations (empty frames, dropped thinking fields) at the cost of losing live progress and live token counts during the run. worker / planner / mainagent / chat / goals all resolve the value dynamically from the currently active configuration; the three Provider wrappers in `llmpool` / `llmrec` / task runtime all support non-streaming; `llm_profiles` gains a `streaming` column with an `ALTER` for old databases (default `true`, transparent for existing configurations).
- Support for the OpenAI Responses API format in LLM configurations: each configuration gains a third format `openai-responses` (hitting `POST /v1/responses`), alongside Chat Completions / Anthropic; `BaseURL` normalization, default model `gpt-5`; the `format` constraint of `llm_profiles` includes `openai-responses`, with an idempotent migration for old databases; the frontend format dropdown gains "OpenAI (Responses API)". Dependency upgraded to norma v0.3.1 (including the `reasoning_content` echo fix).
- Recording the raw HTTP of LLM requests/responses: the real wire body is captured at the HTTP transport layer, preserving the tool schema, `tool_use` blocks and raw SSE frames that are invisible in the normalized view; the multiple attempts of internal norma retries are kept one by one; `llm_records` gains `raw_request` / `raw_response` columns with an `ALTER` for old databases; the recording page's detail panel gains a "raw" view toggle and copy buttons for request/response (with an `execCommand` fallback for non-secure contexts).

### Conversations

#### Changed

- Multi-select in the conversation list becomes a "multi-select" mode switch: the default list no longer keeps a checkbox on every row (a cleaner look) and the header becomes "N total + multi-select"; clicking "multi-select" enters selection mode (checkboxes, select all, batch delete), "done" exits and clears the selection, and a fully successful batch delete exits automatically (staying in selection mode on failure, for easy retry); single-item rename / pin / delete still go through each row's ⋯ menu.

### UI

#### Changed

- Enhanced the task management, conversation operation and traffic viewing experience (#57): column sort preferences in the task list are remembered persistently, in-row rename is triggered directly by an icon (no longer through a menu), and sheet interactions and traffic viewing details are refined.

#### Fixed

- Worker asset tags show only the domain and IP, and the empty-tag case is handled correctly.

### Agent

#### Added

- The planner gains a "quantitative acceptance check" when judging goals: when a goal contains quantifiable acceptance criteria (asset test coverage reaching X%, obtaining N flags, gaining a certain permission), `prove_goal` must first check the measured values from `graph_overview` (`coverage.pct`, finding counts and so on); if the measured values fall short, `prove_goal` is forbidden and intents must be dispatched to close the gap, and marking met early on the grounds of "the main part is done / largely achieved" is not allowed. This fixes the case where a goal required 100% coverage, the measurement was only 40%, yet it was judged complete.

#### Changed

- Rewrote the basis for "0 intents this round" in the planner prompt: the original text described 0 intents as "the most common and most important principle", which made the planner stop early while goals were unmet and untested surface remained in scope. It is now limited to two specific situations — ① every direction thought of is already covered by open/running/recent_done intents; ② the next step depends on the output of currently running work and that output has not appeared yet (wait for it to finish and for the graph to update before planning again). A reverse constraint is added: when a genuinely uncovered new direction exists that does not depend on running work, or the goal is unmet with untested surface remaining, do not stop because "0 intents is common".
- Strengthened the "evidence threshold for negative conclusions" in the worker prompt: for negative conclusions that could make the planner abandon an entire direction — "not injectable / port closed / no login entry" — reasonable means available within that intent (other encodings/parameters/paths/methods) must be exhausted before concluding, and anything with exhausted means or weak evidence must be marked `confidence=inferred`, so a hasty `observed` negative does not weld the whole route shut (a wrong denial early in a task is especially misleading and hard to self-heal).
- The above planner / worker default prompt changes are appended as a new version through one-time migrations (`reseedPlannerPrompt` / `reseedWorkerPrompt`, each guarded by a settings flag) and switched to as the current version; old versions stay in the version history, so users who had customized prompts can restore them from the version records.

### Operations

#### Added

- New `reset-password.sh` to reset the administrator password (username fixed as `ARTEX`): supports both local and docker deployments, with connection information either specified explicitly or read automatically from `--dsn` / `$ARTEX_PG_DSN` / `config.json`; it generates a bcrypt hash inside the database with `pgcrypto` that is compatible with backend login and writes it back to `settings.auth.password_hash`, so no service restart is needed after the reset. The password is passed through an environment variable, never enters the process argv, and is escaped against injection.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### Added

- After selecting multiple tasks in the task list, their category can be changed in bulk, with "uncategorized" as a target category to move tasks out of their current category; the whole batch is written within one transaction, and the only failures are tasks that were deleted after being selected.

#### Changed

- The "task category" field when creating a task changes from a dropdown to a searchable input: typing filters existing categories, a name not in the database is created and selected immediately on Enter (or by clicking "create" in the dropdown), and the selection is shown as a removable tag; still limited to a single category.

### Conversations

#### Fixed

- Fixed messages being blocked with "LLM not configured, cannot chat" when a conversation had an LLM configuration selected but there was no globally active configuration. The pre-send check only looked at the globally active configuration while actual execution prefers the conversation's selected configuration; the two resolution paths were inconsistent and now share one (conversation/Agent binding first, global as fallback).
- The "cannot chat" message is now differentiated by state: no configuration at all suggests "add a configuration", a configuration that exists but is not active suggests "activate one or specify one for this conversation", instead of always showing "not configured", which makes diagnosis easier.

### Agent

#### Added

- For tasks whose goals have all been met, intents dispatched by the main Agent through `add_intent` can be claimed and executed by a Worker until they finish: the Planner no longer runs (a task with no open goal does not enter planning), so it cannot re-judge goal attainment and cancel the intent that was just dispatched; once the frontier is drained the task returns to completed. Before dispatching an intent, the main Agent asks the user whether to register it as a formal goal based on its content; if registered, the task resumes regular autonomous planning.

#### Changed

- `get_worker_trace` / `get_task_worker_trace` no longer error out when `step_ids` exceeds the per-call limit (5); they return the full content of the first 5 steps and report through `returned_step_ids` / `omitted_step_ids` / `notice` which ones were taken and which were not, along with the note "no need to fetch more if this suffices". Duplicate and invalid ids are de-duplicated and removed before counting.

#### Fixed

- The task list is now ordered by descending task id (newest created first), replacing the previous ordering by creation time. Multiple tasks created at the same moment share a timestamp and sort unstably, and together with 10-second polling and random in-memory map iteration they frequently swapped positions in the list.

### Assets

#### Fixed

- Fixed enterprise ownership recomputation being broken by a single dirty row: when `assets.ip` stores a hostname (written by the Agent or the asset API), `a.ip::inet` throws `22P02`, making adding/editing enterprise asset scope and deleting an enterprise fail and roll back. It now uses the safe cast `try_inet()`, skipping invalid values instead of aborting the whole statement.
- Unparseable `ip` values are no longer skipped silently: after saving an enterprise scope the UI now states how many assets' `ip` is not a valid IP (with the specific ids and values), warning that these assets will not be attributed by IP/CIDR rules; the same information is written to the server log, covering paths without a frontend response (deleting an enterprise, scopesentry sync, Agent writes).
- IP/CIDR matching for task test scope also switches to `try_inet()`, replacing the previous regex guard that only checked the character set (`abc.def`, a hostname made of hex letters, would still slip through and trigger the same error).

#### Changed

- The `ip` field of `ip`, `service` and `endpoint` assets no longer accepts hostnames: `insert_assets` and the asset API return a per-item error carrying an `index` plus the fix (use `type=subdomain` with `domain`, or resolve the A/AAAA record first), so the Agent can correct it and re-insert on its own. Other assets in the same batch are unaffected and are stored as usual.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### Added

- Running Workers support per-item pause, resume and cancel; pausing keeps the intent, facts and findings, while cancelling transactionally cleans up the current intent and its direct products after execution exits.
- Adds a `paused` intent state, execution fences and named termination reasons, preventing late blackboard writes after a pause, cancel or task deletion.
- Adds an optional task concurrency limit; new tasks, resumptions, finding drill-downs and queue refills all go through a persistent FIFO admission path.

#### Changed

- The default wall-clock duration of a single Worker run is changed from 600 to 1200 seconds; a timed-out task that is revived starts counting again on its next real execution.
- The real execution states of Worker, Planner and the main Agent now uniformly drive the task status badge, fixing the problem where a running Worker still showed "idle".
- The Worker conversation keeps per-item controls and the current conversation's token summary, with the model name moved next to the current conversation title.

#### Removed

- Removed the Worker multi-select, select-all and batch pause/resume UI, along with the Worker batch control API and mock contract.
- Removed the token badge and tooltip from Worker list rows; the underlying full token ledger and task aggregation API are retained.

### LLM

#### Added

- Tasks support an ordered LLM configuration chain; on clearly identifying insufficient provider quota it automatically switches to the next configuration and persists the current configuration, exhaustion state and error summary.
- Running and paused tasks support editing the full configuration chain, adjusting the order and manually switching the current configuration, effective from the next LLM call.
- Automatic switching, manual switching and full-chain exhaustion are written as structured system activities, with a de-duplicable notice surfaced through the task activity stream.
- Added a task role model resolution API that uniformly resolves the configuration and model used by the next call of the Main Agent, Planner and Worker.
- Added an optional global LLM Pool supporting a configured call order, fallback on a specified model's failure, health state, cooldown recovery and manual reset.
- Added an always-on LLM usage ledger aggregating input, output and cached tokens by task, conversation, model and configuration.

#### Changed

- Goal decomposition, Planner, Worker and the main Agent share a task-level LLM runtime (resolution priority below).
- Failover only responds to explicit quota, balance or billing errors; ordinary rate limiting, authentication, network, server and context errors do not trigger a switch.
- The LLM configuration page changes to a list of configuration cards with a right-side drawer editor, and provides pool polling order, priority, exclusions, health state and recovery actions.
- Configuration chain exhaustion messages wrap on narrow screens; the current model moves from an icon in the conversation list to a text label with a full tooltip next to the current conversation title.
- The LLM resolution order for roles within a task is adjusted to "Agent binding → task configuration chain → global": roles with an explicitly bound model always run on that model, only unbound roles fall to the task chain, and only when the task chain is empty do they fall to global.
- Leaving the outbound proxy empty means a direct connection and no longer falls back to the `HTTP_PROXY`/`HTTPS_PROXY` environment variables (an explicit `ARTEX_LLM_PROXY` is unaffected); the proxy input supports `socks5://user:pass@host:port` with credentials.

#### Fixed

- Transient streaming failures before submission (before any output was produced) are safely retried with backoff on the same provider, significantly reducing the cases of "interrupted after only one or two tools, no summary, final state `model_error`"; quota exhaustion, context too long and deterministic 4xx errors are not retried and are still handled by failover and compaction recovery respectively.

#### Removed

- Removed the LLM icon marker from the conversation list to avoid confusion with Worker status icons.

### UI

#### Added

- Tasks support creating, renaming, deleting and filtering global categories; a category can be selected directly when creating a task.
- Added global task template CRUD and a right-side management drawer; a new task can load preset descriptions and goals, and current content can be saved as a template.
- Creating a task supports linking multiple source tasks and multiple enterprise asset scopes; the enterprise scope is recognized automatically from a single multi-line text box (domains, URLs, IPs, CIDRs, ICPs and enterprise keywords).
- Task test assets support real-time addition and deletion, recording sources such as manual, enterprise, inherited or Agent-discovered; the current test asset and a source summary are shown next to the Worker conversation title.
- The findings page groups by task with independent pagination within each group, and supports filling in a description for a finding and creating a high-priority drill-down intent.
- Conversations support rename, pin, unpin and delete; the task list supports batch pause and resume on the current page.
- Traffic details and tool execution details move to a right-side drawer; HTTP packets gain `Host` and highlight the request line, status code, headers, JSON and markup bodies.
- The task list action column gains "details" and "pause/resume" buttons; the conversation send key can be configured in system settings (`Enter` / `Cmd+Enter` etc.), and the web search area gains a proxy input.
- The badge next to the conversation title now shows the LLM configuration name, with the model ID moved into a hover tooltip; tasks can be given an optional name, and the task list gains a name column and search (falling back to the description when empty).
- The skills page adds usage counts, last-used time and missing-dependency statistics, making it easier to spot skills that are not taking effect or are not installed.

#### Changed

- Task titles become focusable links to the details; task assets, enterprise assets, finding task groups and in-group findings use real server-side pagination, stable sorting and exact totals.
- Adding an enterprise moves to a right-side drawer, with scope entry unified as multi-line text and real-time recognition, validation and type preview.
- The main Agent input supports auto-growth, `Enter` to send, `Shift+Enter` for a newline, and avoids sending by mistake during IME composition.
- Agent previews, task reports and related details uniformly use the shared Markdown renderer; delete confirmations, long errors and mobile drawer widths are fixed uniformly.
- The task template selector displays and searches by template name and submits by template ID; the original system font size is restored, and the application version is displayed uniformly as `0.3.3`.
- Task totals and the current conversation's tokens highlight only input, cache read and output values; the send button uses a simpler up-arrow icon.
- The test scope in the task overview shows enterprise names instead of IDs.

#### Fixed

- Ordinary text containing dots is no longer misidentified as an ICP filing number.
- Fixed duplicate keys rendered in the Agent editor's variable list when a variable directory collides with a global runtime variable (such as `{{.Now}}`).

#### Removed

- Removed the separate "enter" button on task cards; clicking the task title now enters the details.
- Removed the dashboard's "new task" button, the Logo URL input when adding an enterprise, and the finding-count badges at the top of the findings page and in task groups.
- Reverted the global 10% font enlargement and removed the Worker selector, model icon and row-level token statistics from the conversation list.

### Agent

#### Added

- A new task can directly link multiple existing tasks, inheriting in real time and read-only the goals, facts, findings, completed intents, asset scope and blackboard context of its direct source tasks.
- Blackboard read tools support on-demand queries of source task nodes, facts, findings and execution traces; inherited nodes carry a source marker and all write tools refuse to modify them.
- Enterprise scope tools support domains, URLs, IPs, CIDRs, ICPs and enterprise keywords; keywords serve only as Agent scope hints and do not participate in automatic asset attribution.
- The finding drill-down action creates a high-priority manual Worker intent with asset anchors and `derived_from` edges in the original task.
- The overview gains a "goal management" card supporting manual viewing, adding, editing and deleting of goals; adding or editing notifies the Planner and revives the task, while deleting hard-deletes the goal node (cascading edge and anchor deletion) without reviving.
- The main Agent gets the `steer_work` tool by default, allowing real-time corrective instructions to a running Worker without interrupting it or losing progress (the intent is still checked to belong to this task).

#### Changed

- Source task intents do not enter the new task's frontier; the new task keeps its own exploration, execution queue, working directory and conversation history.
- Deleting a running intent no longer destroys data: it is stopped as `stopped`, a deletion reason is required, the reason is attached to the intent as a fact and written into the payload, and the planner perceives it as a `cancelled` trigger (keeping the intent content and the reason).
- Main Agent conversations are driven by a server-side activity stream, so a failed send can restore the input; opening a conversation sticks to the bottom automatically and keeps the last reply visible after lazy details load.
- Pausing a task terminates the current Main Agent, Planner and Worker calls, but does not stop the user from proactively starting new main Agent orchestration conversations while paused.
- Cancellation, closure and streaming interruption uniformly retain the real termination reason, generated content, run rounds, elapsed time, tokens and tool calls that never returned.

#### Removed

- Removed optimistic message echo on the main Agent client, avoiding duplicate messages and cross-conversation bleed under pause, failure or concurrency.

### Constraints

#### Added

- The goal decomposition stage first extracts operation constraints (allow/deny) and then decomposes goals, and the main Agent can add constraints at runtime; constraints are injected into the Planner and Worker system prompts at the highest priority, and after debiasing, diversity and surface-expansion exploration explicitly defer to the constraints.
- The overview gains a "constraint management" card and add/delete/edit APIs; the constraint injection scope can be toggled separately for Planner / Worker (both on by default, read every round, effective immediately). The new `task_constraints` table uses `CREATE TABLE IF NOT EXISTS`, so old databases create it automatically.

### Interception

#### Added

- Command interception adds model fallback approval on top of regex/string rules: when no rule matches, the model makes a semantic `ALLOW`/`ASK`/`DENY` decision, with a configurable failure fallback action and approval timeout action; the interception page is split into "interception rules / model configuration" tabs, and model decisions are prefixed with `[model]` and a reason.

#### Fixed

- Hardened parsing of judge output so a correct `DENY` verdict is not mistaken for an allowance.

### Traffic

#### Changed

- Traffic recording now stores the whole exchange in SQLite (large bodies spill into hash-deduplicated blob buckets) and builds a trigram full-text index on text bodies, supporting arbitrary substring and Chinese search; deletion degrades to a single SQL transaction, dropping from hours to milliseconds without stalling recording in the meantime. Adds streaming download of large bodies and a full-text parameter for `traffic_search`; legacy file-tree data needs no migration and remains readable, searchable and deletable.

### Tasks and Assets

#### Added

- Task creation gains an "asset coverage feature" switch (on by default): when off, coverage is neither computed nor displayed, the posture graph shows assets only, `task_scope` is not accumulated automatically, and the related tools are removed from the Planner / main Agent; enterprise linkage is unaffected by this switch.
- `insert_assets` gains a `related` marker per asset (default `true`): effective only when coverage is enabled; `false` only stores the asset in the shared library without counting it toward this task's coverage (such as a neighbouring site or an irrelevant asset discovered along the way).
- Enterprise scope and task test assets uniformly support recognition of domains, URLs, IPs, CIDRs, ICPs and keyword text; domains/IPs can create or reuse global assets, while CIDRs/ICPs/keywords are kept as task scope context.

### Build

- `build.sh --release` supports building Linux amd64/arm64, macOS amd64/arm64 and Windows amd64 in one go, and produces zip release packages containing `skills/`, configuration examples and the README.
- Uses the Go linker to strip debug information and produce zip release packages; UPX becomes explicitly optional, avoiding segfaults at startup in some Linux environments caused by its self-extracting ELF.
- The Release Workflow runs a startup smoke test on the Linux amd64 binary and ships `SHA256SUMS` with the release package.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- Creating a task supports linking multiple existing tasks, inheriting in real time and read-only the facts, findings, completed intents, asset scope and blackboard context of its direct source tasks; the new task still uses an independent execution queue, working directory and conversation history.
- Tasks support an ordered LLM configuration chain. On clearly identifying insufficient provider quota it automatically switches to the next configuration and persists the current configuration, exhaustion state and structured audit activities.
- Running and paused tasks support editing the LLM configuration chain, adjusting the order and manually switching the current configuration; automatic switching, manual switching and full-chain exhaustion are surfaced on the task details page.
- Running Workers support pause, resume and cancel. Pausing keeps the blackboard data, while cancelling transactionally cleans up the intent and the facts, findings and execution records it directly produced once the Worker has stopped writing.
- Deleting a task can optionally clean up the associated assets, traffic, findings and task working files, with a delete barrier, concurrency protection and auditable deletion statistics.
- Adds an optional task concurrency limit; new tasks beyond the limit queue in FIFO order and start automatically once a running slot is freed.
- Adds mock contracts for task asset pagination, company asset pagination, task category statistics and paginated intents.
- Adds a `build.sh` single-binary build script supporting static frontend export, resource embedding, cross-platform targets and build version injection.

### Changed

- Task-level explicit LLM configuration chains coexist with the existing global LLM Pool; explicit chains keep strict quota failover semantics, and without an explicit chain the Agent binding and global configuration rules apply.
- The main Agent input supports auto-growing multi-line input, `Enter` to send, `Shift+Enter` for a newline, and avoids sending by mistake during IME composition.
- Planner, Worker and the main Agent share a task-level LLM runtime; the task chain uses the smallest context window among the candidate models as the safe compaction threshold.
- The task details page shows running, idle and paused states according to the real LLM call state; facts, findings, intents, asset references and graph nodes of source tasks are uniformly marked with their source and kept read-only.
- Agent previews, task reports and related detail views uniformly use the shared Markdown rendering component.
- LLM model configuration uses card and drawer interactions, with the model list scrolling independently inside the drawer.
- Pausing a task no longer blocks main Agent conversation: main Agent orchestration conversations are independent of task pausing, and new messages can still be sent while paused (pausing only terminates the round currently in progress).
- The default wall-clock duration of a single Worker run is changed from 600 to 1200 seconds.

### Fixed

- Removed optimistic echo from the main Agent console in favor of pure server-side data rendering, fixing scrambled messages and content bleeding into other conversations under pause or failed sends.
- Opening a main Agent conversation now scrolls to the bottom by default and shows the last reply in full: the last reply's full content sticks to the bottom automatically after lazy expansion, no longer pushed off screen.
- Fixed the main Agent conversation continuing to run after a task was paused, and the orchestration Agent not stopping the main Agent when pausing the task.
- Fixed the task status badge and action button states being out of sync when the task completes or when the Planner, Worker or main Agent is actually running.
- Fixed possible late blackboard writes or leftover files between Worker cancellation, task deletion and concurrent writes.
- Fixed broken Markdown previews, long text overflowing in delete confirmations, mobile widths and some task details buttons not being aligned.
- Added named termination reasons to all Agent cancellation paths, so activity details can show the canceling party, the final state, run rounds, elapsed time, token usage and tool calls that never returned.
- Fixed the race where the parent context could override the named `shutdown` reason ahead of time when the backend shuts down, and garbled text caused by truncating Chinese activity summaries by bytes.
- Fixed cancellation events with partial streaming output losing the real termination reason, while keeping the content generated before the cancellation.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/Autumn-27/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
