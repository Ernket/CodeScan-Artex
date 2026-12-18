package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sourcehistory"
	"github.com/Autumn-27/artex/semgrep"
)

// =====================================================================
// 静态扫描线索层（Semgrep）
//
// 定位：给 srcindex 换一个高保真的实现。产出物仍然是「带 file:line 的候选面」，
// 落在 sourceref/index/leads.txt，与 routes/auth/sinks 并列，Agent 用同一套方式读。
//
// 三条不变量：
//  1. **绝不阻断任务**。扫描是异步的、可失败的；失败只写一条状态，任务照常跑。
//  2. **绝不进 Agent 的工具面**。扫描在平台侧完成（与 enrich/ dnsx、srcindex 同级），
//     Agent 仍然只有 7 个本地文件工具，红线不动。
//  3. **不产生漏洞**。lead ≠ finding。这里一条 finding 都不写，否则三态复核队列会被
//     扫描器的误报灌满，而复核是整个平台最贵的环节。
// =====================================================================

// semgrepInflight marks tasks with a scan currently running, so a create→upload→start
// burst (three call sites can reach this) starts one scan, not three.
var semgrepInflight sync.Map // taskID string -> struct{}

// semgrepGate bounds how many scans run at once across ALL tasks.
//
// semgrepInflight is per-task, so it does nothing about ten tasks uploaded together: each
// one starts its own semgrep process with its own Jobs workers. Since the scan is a
// goroutine, no request ever waits, so nothing else would throttle them — the host would
// simply get 40 processes. Capacity comes from config (semgrep.concurrency, default 2).
//
// A channel's capacity cannot change, so a config edit takes effect after a restart. That
// is the right trade: rebuilding the gate live would need to drain in-flight scans.
var (
	semgrepGateOnce sync.Once
	semgrepGate     chan struct{}
)

func semgrepGateFor(n int) chan struct{} {
	semgrepGateOnce.Do(func() {
		if n <= 0 {
			n = 1
		}
		semgrepGate = make(chan struct{}, n)
	})
	return semgrepGate
}

// settingSemgrepBin is the settings-page override for the optional Semgrep executable.
// An empty stored value means "no override": config.json / env still applies. Turning
// the feature off for good is done in config (semgrep.disabled / ARTEX_SEMGREP=off),
// exactly like Noir keeps its on/off decision out of a UI sentinel.
const settingSemgrepBin = "semgrep_bin"

// settingSemgrepRulesDir is the settings-page override for a user-maintained rule
// directory. Empty stored value = no override (config.json/env or the built-in packs).
const settingSemgrepRulesDir = "semgrep_rules_dir"

type semgrepSettingsView struct {
	Stored         string
	Config         string
	Effective      string
	Timeout        int
	Disabled       bool
	RulesStored    string
	RulesConfig    string
	RulesEffective string
}

// semgrepSettings resolves the effective settings with precedence:
//
//	settings page (DB)  >  env / config.json  >  disabled
//
// Semgrep is an external tool: it is never bundled and never searched on PATH
// implicitly. An empty Bin means the feature is not enabled. A bare command name such
// as "semgrep" is resolved through PATH only when configured explicitly. A directory
// is accepted and expanded to the executable inside it (see semgrep.ResolveBinary).
//
// RulesDir follows the same override chain. Empty = built-in rule packs embedded in
// the binary; non-empty = an absolute path to the user's own rule directory, read
// fresh on every scan so edits take effect without recompiling.
func (s *Server) semgrepSettings() config.Semgrep {
	cfg := config.SemgrepSettings()
	cfg.Bin = strings.TrimSpace(cfg.Bin)
	cfg.RulesDir = strings.TrimSpace(cfg.RulesDir)
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting(settingSemgrepBin); err == nil && ok {
			if v = strings.TrimSpace(v); v != "" {
				cfg.Bin = v
			}
		}
		if v, ok, err := s.m.pg.GetSetting(settingSemgrepRulesDir); err == nil && ok {
			if v = strings.TrimSpace(v); v != "" {
				cfg.RulesDir = v
			}
		}
	}
	// Disabled is a hard off: even a stored UI override or a configured path cannot
	// re-enable scanning while semgrep.disabled / ARTEX_SEMGREP=off is in effect.
	if cfg.Disabled {
		cfg.Bin = ""
		cfg.RulesDir = ""
		return cfg
	}
	cfg.Bin = semgrep.ResolveBinary(cfg.Bin)
	if cfg.RulesDir != "" {
		// cmd.Dir during a scan is the audited source root, so the directory handed to
		// semgrep --config must be absolute. Relative config values are resolved against
		// the server process's working directory (the same rule as a relative bin path).
		if abs, err := filepath.Abs(cfg.RulesDir); err == nil {
			cfg.RulesDir = abs
		}
	}
	return cfg
}

func (s *Server) semgrepSettingsView() semgrepSettingsView {
	stored, storedRules := "", ""
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, _, err := s.m.pg.GetSetting(settingSemgrepBin); err == nil {
			stored = strings.TrimSpace(v)
		}
		if v, _, err := s.m.pg.GetSetting(settingSemgrepRulesDir); err == nil {
			storedRules = strings.TrimSpace(v)
		}
	}
	cfg := config.SemgrepSettings()
	eff := s.semgrepSettings()
	return semgrepSettingsView{
		Stored:         stored,
		Config:         strings.TrimSpace(cfg.Bin),
		Effective:      eff.Bin,
		Timeout:        eff.TimeoutSeconds,
		Disabled:       eff.Disabled,
		RulesStored:    storedRules,
		RulesConfig:    strings.TrimSpace(cfg.RulesDir),
		RulesEffective: eff.RulesDir,
	}
}

// validateSemgrepBin checks a settings-page value before it is stored. An empty value
// is valid (it clears the override). Non-empty values must already resolve to a usable
// executable: the path is handed to exec, and a typo should surface here instead of
// silently leaving every later scan unavailable.
func validateSemgrepBin(v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	return semgrep.Available(v)
}

// normalizeSemgrepRulesDir validates a settings-page rule directory and returns the
// canonical absolute path to store. Empty clears the override. A non-empty value must
// be an existing directory containing at least one .yml/.yaml rule file.
func normalizeSemgrepRulesDir(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", nil
	}
	abs, _, err := semgrep.InspectRulesDir(v)
	if err != nil {
		return "", err
	}
	return abs, nil
}

// launchSemgrepScan marks the task running and scans it in the background, waiting for a
// global slot first.
//
// The wait happens INSIDE the goroutine on purpose: callers are HTTP handlers and the
// task-create path, and a scan takes minutes — blocking there would turn "start an audit"
// into a request that hangs. The per-task inflight marker stays held while queued, so one
// task cannot queue twice.
func (s *Server) launchSemgrepScan(id, srcRel string, cfg config.Semgrep) {
	// Mark running BEFORE queueing: the slot may be minutes away, and an unscanned task
	// and a queued one look identical in the UI — which reads as "no leads found".
	// BeginSemgrepRun also has to precede any Finish, because Finish is UPDATE-only and
	// silently affects zero rows when the row was never created.
	if taskID, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64); err == nil && taskID > 0 {
		if berr := s.m.pg.BeginSemgrepRun(taskID, "semgrep"); berr != nil {
			log.Printf("[semgrep] task %s 标记运行中失败: %v", id, berr)
		}
	}
	gate := semgrepGateFor(cfg.Concurrency)
	go func() {
		defer semgrepInflight.Delete(id)
		gate <- struct{}{}
		defer func() { <-gate }()
		s.runSemgrepScan(id, srcRel, cfg)
	}()
}

// semgrepCacheDir returns the rule-extraction / settings cache under the data dir.
func (s *Server) semgrepCacheDir() string {
	return filepath.Join(s.m.dir, "cache", "semgrep")
}

// semgrepRulesFor resolves the rule pack one scan must use:
//
//   - semgrep.rules_dir / ARTEX_SEMGREP_RULES_DIR / the settings-page override set:
//     the user's own directory, validated and hashed in place. It replaces the
//     built-in packs completely and is re-read on every scan, so editing/add/removing
//     .yml/.yaml files takes effect on the next scan without rebuilding anything.
//   - empty: extract/reuse the built-in packs embedded in the binary under the data
//     directory's cache and return their content hash.
func (s *Server) semgrepRulesFor(cfg config.Semgrep) (dir, hash string, err error) {
	if dir := strings.TrimSpace(cfg.RulesDir); dir != "" {
		return semgrep.InspectRulesDir(dir)
	}
	return semgrep.PrepareRules(s.semgrepCacheDir())
}

// semgrepRulesHash returns only the digest of the rules that would be used for cfg.
// It is used by the task-start reuse check, which must not extract the built-in packs
// just to ask whether the previous result is still current.
func (s *Server) semgrepRulesHash(cfg config.Semgrep) (string, error) {
	if dir := strings.TrimSpace(cfg.RulesDir); dir != "" {
		_, hash, err := semgrep.InspectRulesDir(dir)
		return hash, err
	}
	return semgrep.RulesHash(), nil
}

// semgrepLeadsReusable reports whether the last completed scan still describes this
// task's source with the rules that would be used right now (the configured custom
// directory when set, otherwise the embedded packs).
//
// The default web flow scans twice otherwise: attachUploadToTask scans as soon as the
// source lands (so the tab has content before the user clicks 开启), and launchTask scans
// again when it does. On a small repository both complete in seconds and the second run
// re-parses the whole tree for an identical answer.
//
// The condition is deliberately conservative — status ok, rules hash equal to the
// current effective rule set, and leads.txt still present — because a wrong "yes" means the agent
// reads a lead set for different code. Re-uploading source always rescans (that path
// calls EnsureSemgrepLeads directly), and the manual 重新扫描 button bypasses this
// entirely. Mirrors EnsureSourceIndex's "already built, reuse it" semantics.
func (s *Server) semgrepLeadsReusable(t *Task) bool {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return false
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64)
	if err != nil || taskID <= 0 {
		return false
	}
	cfg := s.semgrepSettings()
	if cfg.Disabled || cfg.Bin == "" {
		return false
	}
	want, herr := s.semgrepRulesHash(cfg)
	if herr != nil || want == "" {
		return false
	}
	run, rerr := s.m.pg.GetSemgrepRun(taskID)
	if rerr != nil || run == nil {
		return false
	}
	if run.Status != pgdb.ScanStatusOK || run.RulesHash != want {
		return false
	}
	srcRoot, ok := s.taskSourceAbs(t)
	if !ok {
		return false
	}
	fi, serr := os.Stat(filepath.Join(filepath.Dir(srcRoot), SourceRefDirName,
		semgrep.DirName, semgrep.LeadsFile))
	return serr == nil && !fi.IsDir()
}

// EnsureSemgrepLeads kicks off a background scan for a task. Returns immediately.
//
// Best-effort by design, matching EnsureSourceIndex: a missing binary, a bad config or a
// crashing CLI must degrade to "no leads", never to "task won't start".
//
// This always means "scan". Callers on the task-start path should ask
// semgrepLeadsReusable first — see the comment there.
func (s *Server) EnsureSemgrepLeads(t *Task) {
	if s == nil || s.m == nil || t == nil {
		return
	}
	cfg := s.semgrepSettings()
	if cfg.Disabled || cfg.Bin == "" {
		return
	}
	id := strings.TrimSpace(t.ID)
	srcRel := strings.TrimSpace(t.SourcePath)
	if id == "" {
		return
	}
	if _, busy := semgrepInflight.LoadOrStore(id, struct{}{}); busy {
		return
	}
	// 只捕获 id 字符串，不捕获 *Task：Task 的生命周期字段会被其它 goroutine 改写，
	// 在读侧共享指针迟早会被 -race 抓到。
	s.launchSemgrepScan(id, srcRel, cfg)
}

// runSemgrepScan is the synchronous body of one scan. It is separated from the goroutine
// so tests can call it directly.
func (s *Server) runSemgrepScan(taskIDStr, srcRel string, cfg config.Semgrep) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	if cfg.Disabled || strings.TrimSpace(cfg.Bin) == "" {
		log.Printf("[semgrep] task %s 跳过扫描：静态扫描未启用（未配置可执行文件或已关闭）", taskIDStr)
		return
	}
	record := func(status, detail string, res *semgrep.Result) {
		leads, total, files, errs := 0, 0, 0, 0
		ver, hash := "", ""
		if res != nil {
			leads, total, files, errs = len(res.Leads), res.Total, res.Files, res.Errors
			ver, hash = res.Version, res.RulesHash
		} else if prev, perr := s.m.pg.GetSemgrepRun(taskID); perr == nil && prev != nil {
			// 失败/未安装/跳过时没有新结果，但上一次的 leads.txt 还在磁盘上、界面也还在
			// 展示它。把旧计数照抄回去，DB 才仍然描述「用户看到的这份清单」——否则
			// 一次失败的重扫就会让 DB 说 0 条、文件里却有几百条。
			leads, total, files, errs = prev.Leads, prev.Total, prev.Files, prev.Errors
			ver, hash = prev.EngineVer, prev.RulesHash
		}
		if ferr := s.m.pg.FinishSemgrepRun(taskID, status, leads, total, files, errs, ver, hash, detail); ferr != nil {
			log.Printf("[semgrep] task %s 写入扫描状态失败: %v", taskIDStr, ferr)
		}
	}

	if srcRel == "" {
		record(pgdb.ScanStatusSkipped, "任务没有源码目录，无静态线索可扫", nil)
		return
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(srcRel))
	if fi, serr := os.Stat(srcRoot); serr != nil || !fi.IsDir() {
		record(pgdb.ScanStatusSkipped, "源码目录不存在或不可读", nil)
		return
	}
	// 区间模式（change_range）没有完整源码树，只有变更组；正则索引在这种情况下也跳过，
	// 这里保持一致，否则会对着半棵树给出一份"看起来完整"的线索清单。
	if h := readSourceHistory(filepath.Dir(srcRoot)); h != nil && h.Mode == sourcehistory.RangeMode {
		record(pgdb.ScanStatusSkipped, "区间模式没有完整源码树，跳过静态扫描", nil)
		return
	}

	outDir := filepath.Join(filepath.Dir(srcRoot), SourceRefDirName)
	// patchIndexFailure 只在"真的尝试扫了但失败"时调用：unavailable / skipped 是配置与
	// 输入状态，不是失败，给它们写失败块只会让没装 semgrep 的部署每个任务都多一行噪音。
	patchIndexFailure := func(detail string) {
		if perr := semgrep.PatchIndexMDFailed(outDir, detail); perr != nil {
			if !errors.Is(perr, semgrep.ErrNoIndex) {
				log.Printf("[semgrep] task %s 更新 INDEX.md 失败（不影响任务）: %v", taskIDStr, perr)
			}
			return
		}
		log.Printf("[semgrep] task %s INDEX.md 已标注本次扫描失败，Agent 不会把旧线索当成本次结果", taskIDStr)
	}

	// 可用性探测。cfg.Bin 来自 semgrepSettings()：只可能是用户显式配置并解析出的
	// 可执行文件（目录已展开）；留空在上面就按「未启用」返回了，不会走到这里写状态行。
	// 配置了但路径失效仍是 unavailable（配置状态，不写 INDEX.md 失败块）。
	if rerr := semgrep.Available(cfg.Bin); rerr != nil {
		log.Printf("[semgrep] task %s 跳过扫描：%v", taskIDStr, rerr)
		record(pgdb.ScanStatusUnavailable, rerr.Error(), nil)
		return
	}

	cacheDir := s.semgrepCacheDir()
	rulesDir, rulesHash, perr := s.semgrepRulesFor(cfg)
	if perr != nil {
		// 自定义规则目录配置了却不可用（路径没了、目录里没有规则文件）属于失败，
		// 不是「未启用」；也绝不静默回退内置规则，否则扫出来的不是用户要的规则集。
		log.Printf("[semgrep] task %s 准备规则失败: %v", taskIDStr, perr)
		record(pgdb.ScanStatusFailed, "规则准备失败: "+perr.Error(), nil)
		patchIndexFailure("规则准备失败: " + perr.Error())
		return
	}
	// 再写一次 running：launch 那次是「已受理」，这一次是「真的开始扫」——把
	// started_at 重置到实际起点，否则排队等待的时间会被算进扫描耗时。
	if berr := s.m.pg.BeginSemgrepRun(taskID, "semgrep"); berr != nil {
		log.Printf("[semgrep] task %s 标记运行中失败: %v", taskIDStr, berr)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		record(pgdb.ScanStatusFailed, "缓存目录不可写: "+err.Error(), nil)
		patchIndexFailure("缓存目录不可写: " + err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.TimeoutSeconds)*time.Second)
	defer cancel()

	res, runErr := semgrep.Run(ctx, srcRoot, semgrep.Options{
		// 已解析的显式配置可执行文件（内置运行时与隐式 PATH 回退均已移除）。
		Bin:       cfg.Bin,
		Rules:     rulesDir,
		RulesHash: rulesHash,
		Timeout:   time.Duration(cfg.TimeoutSeconds) * time.Second,
		MaxLeads:  cfg.MaxLeads,
		Jobs:      cfg.Jobs,
		// 私有的 settings 文件：semgrep 每次启动都用 mkstemp+rename 重写默认设置文件，
		// Windows 上连续扫描会撞 PermissionError（见 semgrep/README.md §8）。
		SettingsFile: filepath.Join(cacheDir, "settings.yml"),
	})
	if runErr != nil {
		log.Printf("[semgrep] task %s 扫描失败（不阻断任务）: %v", taskIDStr, runErr)
		record(pgdb.ScanStatusFailed, runErr.Error(), nil)
		patchIndexFailure(runErr.Error())
		return
	}

	if _, werr := semgrep.WriteLeads(outDir, res); werr != nil {
		log.Printf("[semgrep] task %s 写 leads.txt 失败: %v", taskIDStr, werr)
		// res 传 nil：writeFileAtomic 失败时磁盘上仍是上一次的文件，DB 必须描述用户
		// 与 Agent 实际看到的那一份，所以照抄上一次的计数（record 会在 res==nil 时
		// 回读旧记录）。此前这里是传 res，于是 DB 说"本次 37 条"、文件里还是旧的 12 条。
		record(pgdb.ScanStatusFailed, "写线索文件失败: "+werr.Error(), nil)
		patchIndexFailure("写线索文件失败: " + werr.Error())
		return
	}
	// INDEX.md 补一段指路：Agent 只读那一份文档，没人指路的文件等于不存在。
	if perr := semgrep.PatchIndexMD(outDir, res); perr != nil {
		if errors.Is(perr, semgrep.ErrNoIndex) {
			// srcindex 没建成索引（它失败时只记日志、不阻断任务）。线索文件在，但
			// Agent 读不到指路——这是「扫描白跑了」的唯一路径，必须留痕。
			log.Printf("[semgrep] task %s 线索已写入，但 %v（srcindex 未生成索引，Agent 不会主动读它）", taskIDStr, perr)
		} else {
			log.Printf("[semgrep] task %s 更新 INDEX.md 失败（不影响线索文件）: %v", taskIDStr, perr)
		}
	}

	// detail 承载"这次结果可能不完整"的唯一说明位：仓库自带 .semgrepignore / .gitignore
	// 会把扫描面收窄，而 results=0 在界面上和"代码很干净"长得一模一样。
	// 截断（total > leads）不进 detail：它已经由计数、INDEX.md 的 ⚠️ 行和日志三处表达，
	// 再抄一遍只会让这一列变成两件事的混合体。
	record(pgdb.ScanStatusOK, strings.Join(res.Warnings, "；"), res)
	log.Printf("[semgrep] task %s 扫描完成 → sourceref/index/%s：命中 %d（保留 %d）/ 文件 %d / 报错 %d / 版本 %s / 规则 %s（%d ms）",
		taskIDStr, semgrep.LeadsFile, res.Total, len(res.Leads), res.Files, res.Errors,
		res.Version, res.RulesHash, res.ElapsedMS)
}

// ---------------------------------- API ----------------------------------

// taskLeadsDTO is what the 扫描线索 tab renders. It merges the persisted run record with
// the leads read back from disk, so the list can never disagree with what the agent saw.
type taskLeadsDTO struct {
	Run       *pgdb.SemgrepRun `json:"run,omitempty"`
	Leads     []semgrep.Lead   `json:"leads"`
	Truncated bool             `json:"truncated"`
	LeadsPath string           `json:"leads_path,omitempty"`
	Engine    string           `json:"engine"`
	// Available reports whether the CONFIGURED semgrep executable is resolvable right
	// now. The UI uses it to turn "scan failed" into an actionable hint instead of a
	// mute red badge. Always false when nothing is configured.
	Available bool `json:"available"`
	// Configured reports whether scanning is opted in: not disabled and an explicit
	// executable is configured. Semgrep is never bundled or auto-detected; false means
	// no scan is scheduled and the tab should explain how to enable it instead of
	// promising an automatic scan.
	Configured bool `json:"configured"`
	// Stale marks a 'running' record that cannot still be alive. The UI uses it to stop
	// polling and re-enable 重新扫描 instead of disabling the button forever.
	Stale bool `json:"stale"`
	// Disabled reports semgrep.disabled / ARTEX_SEMGREP=off, so the tab can say so
	// instead of promising "任务有源码后会自动扫一次".
	Disabled bool `json:"disabled"`
	// RunError is set when the run record could not be read. Without it the tab shows
	// "尚未扫描" for a database failure — the exact confusion this feature exists to
	// avoid. The leads list is still served from disk, so the tab stays useful.
	RunError string `json:"run_error,omitempty"`
}

// semgrepProbeTTL bounds how stale the cached availability probe can be.
//
// The 扫描线索 tab polls GET /leads every 3s while a scan runs. Settings are resolved
// fresh on each request (config.json + optional DB override, both cheap), so enabling
// or disabling scanning or changing the configured path takes effect immediately. Only
// the executable probe (a few Stats / one LookPath) is cached, keyed by the resolved
// bin: changing the configured path misses the cache at once, while polling an
// unchanged config does not re-stat the engine every 3s.
const semgrepProbeTTL = 10 * time.Second

var semgrepProbe struct {
	mu        sync.Mutex
	at        time.Time
	bin       string
	available bool
}

// semgrepProbeCached returns the effective settings plus whether the configured engine
// is resolvable, reusing a recent probe for the same executable. The executable path is
// intentionally not returned to the browser: the DTO has no use for it, and echoing an
// absolute host path would be a gratuitous leak.
func (s *Server) semgrepProbeCached() (config.Semgrep, bool) {
	cfg := s.semgrepSettings()
	if cfg.Disabled || cfg.Bin == "" {
		return cfg, false
	}
	semgrepProbe.mu.Lock()
	defer semgrepProbe.mu.Unlock()
	if !semgrepProbe.at.IsZero() && semgrepProbe.bin == cfg.Bin && time.Since(semgrepProbe.at) < semgrepProbeTTL {
		return cfg, semgrepProbe.available
	}
	available := semgrep.Available(cfg.Bin) == nil
	semgrepProbe.bin, semgrepProbe.available = cfg.Bin, available
	semgrepProbe.at = time.Now()
	return cfg, available
}

// semgrepRunStale reports whether a 'running' record is certainly dead.
//
// Startup now rewrites such rows (db.RecoverSemgrepRuns), so this covers what that cannot:
// the queue wait. started_at is written before the global gate is acquired, so a record
// can legitimately sit in 'running' for a long time while earlier scans finish. The
// slack is therefore generous — a false positive only re-enables a button whose POST
// still returns 409 while the scan is genuinely in flight.
func semgrepRunStale(run *pgdb.SemgrepRun, timeoutSeconds int) bool {
	if run == nil || run.StartedAt == nil {
		return false
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 600
	}
	return time.Since(*run.StartedAt) > time.Duration(2*timeoutSeconds+300)*time.Second
}

// taskLeads returns the last scan's status plus the leads it produced.
func (s *Server) taskLeads(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	cfg, available := s.semgrepProbeCached()
	configured := !cfg.Disabled && cfg.Bin != ""
	dto := taskLeadsDTO{
		Engine:     "semgrep",
		Leads:      []semgrep.Lead{},
		Disabled:   cfg.Disabled,
		Configured: configured,
		Available:  configured && available,
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64)
	if err == nil && taskID > 0 {
		run, rerr := s.m.pg.GetSemgrepRun(taskID)
		if rerr != nil {
			// 只记日志会让界面把「读库失败」显示成「尚未扫描」，而这个 Tab 的全部价值
			// 就是区分这两种情况。错误随响应带出去，线索照常从磁盘读。
			log.Printf("[semgrep] task %s 读取扫描状态失败: %v", t.ID, rerr)
			dto.RunError = rerr.Error()
		} else if run != nil {
			dto.Run = run
			dto.Truncated = run.Total > run.Leads
			dto.Stale = run.Status == pgdb.ScanStatusRunning && semgrepRunStale(run, cfg.TimeoutSeconds)
		}
	}
	if srcRoot, sok := s.taskSourceAbs(t); sok {
		outDir := filepath.Join(filepath.Dir(srcRoot), SourceRefDirName)
		if leads, lerr := semgrep.ReadLeads(outDir); lerr == nil && leads != nil {
			dto.Leads = leads
		}
		if _, serr := os.Stat(filepath.Join(outDir, semgrep.DirName, semgrep.LeadsFile)); serr == nil {
			dto.LeadsPath = SourceRefDirName + "/" + semgrep.DirName + "/" + semgrep.LeadsFile
		}
	}
	writeJSON(w, 200, dto)
}

// rescanTaskLeads re-runs the scan in the background. 202 + the current state, so the UI
// can poll instead of holding a request open for minutes.
func (s *Server) rescanTaskLeads(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	cfg := s.semgrepSettings()
	if cfg.Disabled {
		writeErr(w, 409, "静态扫描已在配置中关闭（semgrep.disabled / ARTEX_SEMGREP=off）")
		return
	}
	if cfg.Bin == "" {
		writeErr(w, 409, "静态扫描未启用：请先安装 Semgrep，并在系统设置或 config.json 的 semgrep.bin（或环境变量 ARTEX_SEMGREP_BIN）中配置可执行文件")
		return
	}
	id := strings.TrimSpace(t.ID)
	if _, busy := semgrepInflight.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "该任务已有扫描在进行中")
		return
	}
	srcRel := strings.TrimSpace(t.SourcePath)
	s.launchSemgrepScan(id, srcRel, cfg)
	writeJSON(w, 202, map[string]any{"status": pgdb.ScanStatusRunning})
}
