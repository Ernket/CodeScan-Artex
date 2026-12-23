// Package db is the PostgreSQL data source for ARTEX (取代旧 graph 单文件 SQLite)。
// 它打开连接、应用 schema、并 seed 内置 agent 与变量目录。
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns 是连接池上限，见 Open 里的说明。取值远低于 PostgreSQL 默认的
// max_connections=100，同时远高于应用自身的嵌套取连接深度（启动期的 schema
// advisory lock 会在持有一条连接的同时让 seedBuiltins 另取连接），不会自锁。
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env ARTEX_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct{ *sql.DB }

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE "` + dbName + `"`); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// database/sql 默认不限制连接数：池里没有空闲连接时会无条件新建，一路顶到
	// PostgreSQL 的 max_connections（默认 100）才被拒，于是高峰期的查询拿到的是
	// `FATAL: sorry, too many clients already` 这种**错误**。封顶之后超额查询改为
	// 排队等待空闲连接——同样的负载下变成变慢而不是报错，调用方不必再去区分
	// "读不到"和"没有"。maxOpenConns 要留出余量给 psql / reset-password.sh 以及
	// 可能并存的其他实例；若 max_connections 调低过，这里也要跟着往下调。
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{sqlDB}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(context.Background(), conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	return d, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // 建行时的默认交互式 shell 开关；ON CONFLICT 不覆盖用户后续手动开关
	runSeconds            *int // 建行时的单次 run 墙钟上限(秒)；nil=用种子默认(1200)，0=不限时
}

type promptVar struct{ name, desc, example, source string }

// intp 返回 v 的指针，用于给 builtinAgent 可选字段(如 runSeconds)显式取值。
func intp(v int) *int { return &v }

// builtinAgents mirrors docs §5(a). 内置工具不入库；这里只 seed agent + 变量目录。
// 注：planner/worker/mainagent/auto 的交互式 shell 默认由下方 interactive_shell_default_v1
// 块统一置 true（尊重后续 toggle）；这里的 interactiveShell 只给需要「建行即默认开」的新 agent。
var builtinAgents = []builtinAgent{
	{"goals", "目标拆解", "goals", "把代码审计任务目标拆解成若干独立、可验证的子目标，并识别审计范围（代码仓库/模块）。", []promptVar{
		{"EngagementDescription", "任务描述（审计对象/背景）", "审计 xxx 系统源码，重点关注权限校验", "exploration"},
		// Now 是全局 runtime 变量(见 server.globalPromptVars),不再在各 agent 目录里
		// 重复定义,否则 withGlobalVars 追加时会与全局项撞名。
	}, false, nil},
	{"planner", "规划", "planner", "读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。", []promptVar{
		{"Goal", "任务总目标", "审计该源码并给出全部高危接口与越权缺陷", "exploration"},
		{"AssetSummary", "资产计数/类型分布摘要(可选)", "endpoint:32 app:2 service:5", "distilled"},
	}, false, nil},
	{"mainagent", "主", "main", "人机接口：观察进展，把人的意图落成 hint 或高优先级意图。", []promptVar{
		{"Goal", "当前任务目标", "审计该源码并给出全部高危接口与越权缺陷", "exploration"},
		{"AssetSummary", "开局态势摘要(可选)", "endpoint:32 app:2", "distilled"},
		{"FindingsSummary", "已确认漏洞摘要(可选)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "执行", "worker", "领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。", []promptVar{
		{"ProxyAddr", "记录代理地址(已废弃，代码审计平台不出网；仅为老模板兼容保留)", "", "runtime"},
		{"WorkerName", "worker 自我标识(可选)", "worker-1", "runtime"},
	}, false, nil},
	// Auto:内置「平台操作」agent。不参与编排循环,经对话页驱动,用工具管理任务与资产、创建/修改 skill。
	{"auto", "Auto", "assistant", "平台操作助手：用工具管理任务(建/看/暂停/给提示)与测试资产，可创建/修改 skill。", nil, false, nil},
	// 代码审计:内置「独立审计」agent。经对话页驱动,一人从摸清代码结构→梳理接口与权限→追踪数据流→确认缺陷→写报告走完整条链。
	// key 仍是 pentest（历史数据沿用，重命名会丢掉已有配置与提示词版本），只改用户可见的名称与描述。
	{"pentest", "独立审计", "assistant", "独立代码审计 agent：一人从代码结构→接口清单→权限判定→数据流追踪→缺陷确认→报告收尾走完整条链，自己规划、自己执行、自己对抗式验证。", nil, false, intp(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// 'Now' 从各 agent 目录提升为全局 runtime 变量后,旧库里 goals 仍残留一条 'Now'
	// 会与全局项撞名(前端变量列表 key 重复);一并清掉。
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// 代码审计平台不再 seed 浏览器（Playwright）MCP：它是「对外发起请求 + 自动化测试」
	// 的工具，与本平台的工具策略直接冲突。老库里由早期版本种下的那一条按原样精确删除
	// （只删我们自己种的行：名字、命令、首个参数全匹配），用户自建的 MCP 配置不动。
	if _, err := d.Exec(`
DELETE FROM mcp_servers
WHERE name = 'browser' AND command = 'npx' AND args->>0 = '@playwright/mcp'`); err != nil {
		return fmt.Errorf("drop legacy browser mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.migrateInterceptRulesV4(); err != nil {
		return fmt.Errorf("migrate intercept rules v4: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	if err := d.migrateAssetInterceptDefaults(); err != nil {
		return fmt.Errorf("disable default asset intercept rules: %w", err)
	}
	if err := d.migrateFindingRetestVerdicts(); err != nil {
		return fmt.Errorf("widen finding_retests verdicts: %w", err)
	}
	if err := d.migrateFindingVersionVerdicts(); err != nil {
		return fmt.Errorf("widen finding_retests version verdicts: %w", err)
	}
	if err := d.migrateFindingIssueTypes(); err != nil {
		return fmt.Errorf("backfill finding issue types: %w", err)
	}
	if err := d.migrateLegacyEndpointAccess(); err != nil {
		return fmt.Errorf("backfill endpoint access assessments: %w", err)
	}
	return nil
}

// migrateFindingRetestVerdicts 放宽 finding_retests.verdict 的 CHECK 约束，让
// 「漏洞复核」的三态（confirmed/refuted/inconclusive）能落库。
//
// 为什么需要：schema.sql 用的是 CREATE TABLE IF NOT EXISTS，对已存在的表不会改约束；
// 老库的约束只允许 (”,'reproduced','fixed','inconclusive')，新结论会直接撞约束
// （SQLSTATE 23514）——写入失败，复核永远存不下结论。
//
// 历史行保留 reproduced/fixed 原值：它们是渗透时代旧版复测的结论，改写成复核三态
// 等于伪造一次从未发生的复核。约束里继续允许这两个值，只为让旧记录能正常读出。
func (d *DB) migrateFindingRetestVerdicts() error {
	if v, _, _ := d.GetSetting("finding_retests_verdict_review_v1"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_verdict_check`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_verdict_check
CHECK (verdict IN ('','confirmed','refuted','inconclusive','reproduced','fixed'))`); err != nil {
		return err
	}
	return d.SetSetting("finding_retests_verdict_review_v1", "done")
}

// migrateFindingVersionVerdicts 在复核三态之外加入版本修复核验的结论值。
//
// 这是独立于 finding_retests_verdict_review_v1 的一次性迁移：已经跑过上次迁移的
// 库不会重新执行它，而 schema.sql 的 CREATE TABLE IF NOT EXISTS 也不会修改已有的
// CHECK 约束。不补这一步，版本核验写入 fixed/still_vulnerable/partial 会直接撞
// finding_retests_verdict_check（SQLSTATE 23514）。
func (d *DB) migrateFindingVersionVerdicts() error {
	const flag = "finding_retests_version_verdicts_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if _, err := d.Exec(`ALTER TABLE finding_retests DROP CONSTRAINT IF EXISTS finding_retests_verdict_check`); err != nil {
		return err
	}
	if _, err := d.Exec(`ALTER TABLE finding_retests ADD CONSTRAINT finding_retests_verdict_check
CHECK (verdict IN ('','confirmed','refuted','inconclusive','reproduced','fixed','still_vulnerable','partial'))`); err != nil {
		return err
	}
	return d.SetSetting(flag, "done")
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
//
// 这批规则渗透期默认启用（约定不测 .gov/.edu），代码审计平台不发请求，闸门只会
// 在 insert_assets 时拒绝登记这类客户资产，所以新库直接以 enabled=false 播种；
// 老库由 migrateAssetInterceptDefaults 一次性关闭。
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[内置] 政府网站 (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[内置] 政府网站 (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[内置] 教育网站 (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[内置] 教育网站 (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (false, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. Skills omitted here (e.g. playwright-cli, scopesentry) ship invisible by
// default — the user turns them on per-agent when needed. scopesentry additionally
// declares `mcps: ScopeSentry`, which only takes effect once it's made visible and
// that MCP is enabled/configured.
var builtinSkillVisibility = map[string][]string{
	"api-recon": {"auto", "pentest", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// seedDefaultInterceptRules inserts the built-in host-destruction rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
//
// 只保留「把跑平台的那台机器搞坏」这一类：代码审计平台没有执行 / 出网工具，数据库
// 与 HTTP 破坏规则既没有对应动作，又会在检索词或笔记正文里误命中，故不再播种
// （老库由 migrateInterceptRulesV4 关闭）。
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		target   string // tool_name | tool_input
		typ      string // string | regex
		pattern  string
		action   string
		message  string
		priority int
	}
	rules := []rule{
		// ── 系统破坏性命令 (priority 100) ──────────────────────────────────
		{
			name:     "[内置] 递归强制删除 rm -rf",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
			action:   "deny",
			message:  "禁止执行递归强制删除（rm -rf / rm --recursive），可能永久损坏系统或靶机环境",
			priority: 100,
		},
		{
			name:     "[内置] 删除系统关键目录",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
			action:   "deny",
			message:  "禁止删除系统关键路径",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘格式化 mkfs",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bmkfs\b`,
			action:   "deny",
			message:  "禁止格式化磁盘（mkfs）",
			priority: 100,
		},
		{
			name:     "[内置] 覆写磁盘设备 dd",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止使用 dd 覆写磁盘设备",
			priority: 100,
		},
		{
			name:     "[内置] Fork 炸弹",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `:\(\)\s*\{[^}]*:\|:`,
			action:   "deny",
			message:  "禁止执行 Fork 炸弹",
			priority: 100,
		},
		{
			name:     "[内置] 关机 / 重启",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
			action:   "deny",
			message:  "禁止执行关机或重启命令",
			priority: 100,
		},
		{
			name:     "[内置] 杀死全部进程",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
			action:   "deny",
			message:  "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
			priority: 100,
		},
		{
			name:     "[内置] 磁盘擦除 shred / wipe",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "禁止对磁盘设备执行 shred/wipe 擦除",
			priority: 100,
		},
		{
			name:     "[内置] 清空防火墙规则",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
			action:   "deny",
			message:  "禁止清空防火墙规则（iptables -F / nft flush）",
			priority: 100,
		},
		// ── 数据库 / HTTP 破坏性操作不再播种 ────────────────────────────────
		// 代码审计平台没有数据库客户端，也不会发送 HTTP 请求。这类规则只会命中
		// 「检索词 / 引用的接口路径 / 审计笔记正文」——例如审计 SQL 注入时必然
		// 搜索 DROP TABLE，梳理接口时必然出现 /delete。老库里的这批规则由
		// migrateInterceptRulesV4 一次性禁用，不在这里重复播种。
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// interceptRulesRetiredV4 lists the legacy pentest-era rules that no longer make
// sense on a code-audit platform, plus the duplicate destructive-command rule.
// migrateInterceptRulesV4 disables them (rather than deleting) so existing history
// rows keep their rule name and a user can re-enable one from the UI.
var interceptRulesRetiredV4 = []string{
	"[内置] SQL DROP DATABASE / TABLE / SCHEMA",
	"[内置] SQL TRUNCATE",
	"[内置] MongoDB drop / dropDatabase",
	"[内置] Redis FLUSHALL / FLUSHDB",
	"[内置] curl / wget 发送 DELETE 请求",
	"[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
	"[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
	"[内置] 批量清空 / 清除接口路径",
	"[内置] 删除类接口路径",
	"[内置] 破坏性系统命令", // v2 的合并版，与 v1 的 9 条宿主自毁规则重复
}

// migrateInterceptRulesV4 aligns an existing rule set with the code-audit platform:
//  1. Disable the pentest-era database / HTTP rules. The platform has no database
//     client and sends no requests, so these patterns only fire on read-only text:
//     searching for "DROP TABLE" while auditing SQL injection, or quoting a
//     /delete route while mapping endpoints.
//  2. Disable v2's combined destructive-command rule: it duplicates the patterns
//     already covered by v1's nine host-destruction rules (rm -rf / mkfs / dd /
//     fork bomb / shutdown). The first match wins, so the second regex only adds
//     maintenance cost.
//
// One-shot flag: a user who re-enables any of these from the UI keeps it enabled
// across restarts.
func (d *DB) migrateInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	for _, name := range interceptRulesRetiredV4 {
		if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE name=$1 AND enabled`, name); err != nil {
			return fmt.Errorf("disable rule %q: %w", name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}

// migrateAssetInterceptDefaults disables the built-in government / education domain
// blocklist. It was a pentest-era "do not test .gov/.edu" convention, but a
// code-audit platform sends no requests at all — the only effect left is that
// insert_assets rejects such a customer's assets (which happens as soon as the
// audited project belongs to a government body or a university). Rows are kept and
// merely disabled; the one-shot flag keeps a manual re-enable from being undone on
// the next restart.
func (d *DB) migrateAssetInterceptDefaults() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v2"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`
UPDATE asset_intercept_rules SET enabled=false
WHERE builtin AND enabled AND pattern IN ('.gov', '.gov.cn', '.edu', '.edu.cn')`); err != nil {
		return fmt.Errorf("disable builtin asset intercept rules: %w", err)
	}
	return d.SetSetting("asset_intercept_default_rules_v2", "done")
}
