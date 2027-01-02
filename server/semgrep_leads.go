package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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

// semgrepScanHandle tracks one in-flight scan goroutine so delete/archive/shutdown can
// cancel it and wait until the CLI process has actually exited. Without this, a task
// rename on Windows fails while semgrep holds the source directory open, and on Unix a
// late WriteLeads can recreate the already-deleted task directory.
type semgrepScanHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
}

var (
	semgrepScansMu sync.Mutex
	semgrepScans   = map[string]*semgrepScanHandle{}
)

// semgrepShutdownWait bounds cancelAllSemgrepScans when the caller's ctx has no deadline.
const semgrepShutdownWait = 10 * time.Second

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

// semgrepRescanCooldown throttles manual rescans per task. The global gate already
// caps concurrent scans, but a write-permission user could hammer POST rescan to keep
// the gate saturated with the same task; a short cooldown keeps that cheap.
const semgrepRescanCooldown = 5 * time.Second

var (
	semgrepRescanMu sync.Mutex
	semgrepRescanAt = map[string]time.Time{}
)

func semgrepRescanRemaining(taskID string) time.Duration {
	semgrepRescanMu.Lock()
	defer semgrepRescanMu.Unlock()
	now := time.Now()
	for id, at := range semgrepRescanAt {
		if now.Sub(at) >= semgrepRescanCooldown {
			delete(semgrepRescanAt, id)
		}
	}
	at, ok := semgrepRescanAt[taskID]
	if !ok {
		return 0
	}
	if d := semgrepRescanCooldown - now.Sub(at); d > 0 {
		return d
	}
	return 0
}

func semgrepMarkRescan(taskID string) {
	semgrepRescanMu.Lock()
	semgrepRescanAt[taskID] = time.Now()
	semgrepRescanMu.Unlock()
}

type semgrepSettingsView struct {
	Stored         string
	Config         string
	Effective      string
	Timeout        int
	Disabled       bool
	RulesStored    string
	RulesConfig    string
	RulesEffective string
	// Available mirrors semgrep.Available(effective bin) for the settings page.
	Available bool
}

// semgrepConfigValidationError marks a configuration that was read successfully but
// failed validation (currently: an invalid rules_dir), as opposed to a database read
// failure. HTTP handlers treat the two differently: a DB failure is 503 "retry later",
// while a bad rules_dir is a configuration state the admin must fix (200 + config_error
// on GET, 409 with actionable text on rescan), and background paths must keep the
// configured RulesDir so the scan fails at rule preparation instead of silently falling
// back to the built-in packs.
type semgrepConfigValidationError struct{ err error }

func (e *semgrepConfigValidationError) Error() string { return e.err.Error() }
func (e *semgrepConfigValidationError) Unwrap() error { return e.err }

func isSemgrepConfigValidationError(err error) bool {
	var ve *semgrepConfigValidationError
	return errors.As(err, &ve)
}

// semgrepConfigInvalidMsg is the fixed user-facing phrase for an invalid rules_dir.
const semgrepConfigInvalidMsg = "静态扫描规则目录配置无效"

// semgrepRun / semgrepWriteLeadsIfExists are seams for tests; production always uses
// the real semgrep package functions.
var (
	semgrepRun                = semgrep.Run
	semgrepWriteLeadsIfExists = semgrep.WriteLeadsIfExists
)

// absSemgrepBin absolutises an explicit executable path/directory while leaving bare
// command names ("semgrep") untouched — those are resolved through PATH at run time.
// A relative explicit path must not be left relative: cmd.Dir during a scan is the
// audited source root, so it would resolve against uploaded source instead of the
// server's working directory.
func absSemgrepBin(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if filepath.VolumeName(v) == "" && !strings.ContainsAny(v, `/\`) {
		return v
	}
	if abs, err := filepath.Abs(v); err == nil {
		return abs
	}
	return v
}

func (s *Server) semgrepDataDir() string {
	if s == nil || s.m == nil {
		return ""
	}
	return s.m.dir
}

// validateSemgrepRulesDir rejects a rule directory that lives under (or is an ancestor
// of) the manager's data directory. data/ holds audited source code and uploads; treating
// any of it as a rule pack would feed arbitrary YAML into semgrep and leak source paths
// as rule files. Being an ancestor of data/ is equally dangerous: semgrep would walk the
// task source tree as rules. Symlinks and (on Windows) case differences are resolved
// before comparison.
func validateSemgrepRulesDir(dir, dataDir string) error {
	dir = strings.TrimSpace(dir)
	dataDir = strings.TrimSpace(dataDir)
	if dir == "" || dataDir == "" {
		return nil
	}
	cleanDir := resolvePathForCompare(dir)
	cleanData := resolvePathForCompare(dataDir)
	if pathWithin(cleanData, cleanDir) {
		return errors.New("规则目录不能位于数据目录（data，含 data/tasks 与 data/uploads）下")
	}
	if pathWithin(cleanDir, cleanData) {
		return errors.New("规则目录不能是数据目录（data）的上级目录")
	}
	return nil
}

func resolvePathForCompare(p string) string {
	p = filepath.Clean(p)
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	return p
}

// pathWithin reports whether child is parent itself or lies inside it. On Windows the
// comparison is case-insensitive because the filesystem is.
func pathWithin(parent, child string) bool {
	fold := func(p string) string {
		if runtime.GOOS == "windows" {
			return strings.ToLower(p)
		}
		return p
	}
	rel, err := filepath.Rel(fold(parent), fold(child))
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// semgrepSettingsFromDB resolves the settings with precedence:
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
//
// A DB read failure is returned to callers instead of being swallowed: HTTP handlers
// must tell the user the settings could not be read rather than silently pretending
// the config file values are authoritative. Background paths use the wrapper below
// and degrade to config/env with a log line.
func (s *Server) semgrepSettingsFromDB() (cfg config.Semgrep, storedBin, storedRules string, err error) {
	cfg = config.SemgrepSettings()
	cfg.Bin = strings.TrimSpace(cfg.Bin)
	cfg.RulesDir = strings.TrimSpace(cfg.RulesDir)
	if s != nil && s.m != nil && s.m.pg != nil {
		v, ok, gerr := s.m.pg.GetSetting(settingSemgrepBin)
		if gerr != nil {
			return config.Semgrep{}, "", "", fmt.Errorf("读取 %s 设置失败: %w", settingSemgrepBin, gerr)
		}
		storedBin = strings.TrimSpace(v)
		if ok && storedBin != "" {
			cfg.Bin = storedBin
		}
		v, ok, gerr = s.m.pg.GetSetting(settingSemgrepRulesDir)
		if gerr != nil {
			return config.Semgrep{}, "", "", fmt.Errorf("读取 %s 设置失败: %w", settingSemgrepRulesDir, gerr)
		}
		storedRules = strings.TrimSpace(v)
		if ok && storedRules != "" {
			cfg.RulesDir = storedRules
		}
	}
	return cfg, storedBin, storedRules, nil
}

// resolveSemgrepConfigBase normalizes the disabled flag and path fields without
// touching the rules directory contents. Kept separate from resolveSemgrepConfig so
// rescan can report disabled / unconfigured before a rules_dir configuration error.
func (s *Server) resolveSemgrepConfigBase(cfg config.Semgrep) config.Semgrep {
	cfg.Bin = strings.TrimSpace(cfg.Bin)
	cfg.RulesDir = strings.TrimSpace(cfg.RulesDir)
	// Disabled is a hard off: even a stored UI override or a configured path cannot
	// re-enable scanning while semgrep.disabled / ARTEX_SEMGREP=off is in effect.
	if cfg.Disabled {
		cfg.Bin = ""
		cfg.RulesDir = ""
		return cfg
	}
	cfg.Bin = absSemgrepBin(semgrep.ResolveBinary(cfg.Bin))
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

func (s *Server) resolveSemgrepConfig(cfg config.Semgrep) (config.Semgrep, error) {
	cfg = s.resolveSemgrepConfigBase(cfg)
	if cfg.Disabled || cfg.RulesDir == "" {
		return cfg, nil
	}
	if err := validateSemgrepRulesDir(cfg.RulesDir, s.semgrepDataDir()); err != nil {
		// Return the partially resolved cfg alongside the error: background paths
		// keep RulesDir so the scan fails at rule preparation instead of silently
		// using the built-in packs.
		return cfg, &semgrepConfigValidationError{err: err}
	}
	// Content-level validation: a configured rules directory must exist, be a
	// directory, contain at least one .yml/.yaml rule file and parse as valid Semgrep
	// YAML. Without this, a missing/empty/invalid directory resolves as "configured"
	// and the scan fails only minutes later, while the leads tab and settings page
	// cannot surface the configuration error to the admin.
	if _, _, err := semgrep.InspectRulesDir(cfg.RulesDir); err != nil {
		return cfg, &semgrepConfigValidationError{err: err}
	}
	return cfg, nil
}

// semgrepSettingsRawE resolves the settings without validating the rules directory.
// rescan uses it to report disabled / unconfigured before a rules_dir configuration
// error, so "功能关闭" is never hidden behind a rules_dir message.
func (s *Server) semgrepSettingsRawE() (config.Semgrep, error) {
	cfg, _, _, err := s.semgrepSettingsFromDB()
	if err != nil {
		return config.Semgrep{}, err
	}
	return s.resolveSemgrepConfigBase(cfg), nil
}

// semgrepSettingsE is the error-returning resolver for HTTP handlers. On a validation
// error it still returns the resolved cfg so callers can report the configured state.
func (s *Server) semgrepSettingsE() (config.Semgrep, error) {
	cfg, _, _, err := s.semgrepSettingsFromDB()
	if err != nil {
		return config.Semgrep{}, err
	}
	return s.resolveSemgrepConfig(cfg)
}

// semgrepSettingsConfigError returns the fixed user-facing phrase when the scanning
// configuration is invalid (e.g. rules_dir missing/empty/invalid YAML), and "" when
// it is valid or could not be read. It never leaks raw errors or host paths.
func (s *Server) semgrepSettingsConfigError() string {
	_, err := s.semgrepSettingsE()
	if err != nil && isSemgrepConfigValidationError(err) {
		return semgrepConfigInvalidMsg
	}
	return ""
}

// semgrepSettingsResolved is the background settings resolver with a degraded flag.
// degraded=true means the DB-backed overrides could not be read and the returned
// config is only the config.json/env fallback. Callers must not treat an empty
// bin/disabled in that state as "the admin turned scanning off": the DB may still
// hold a working configuration, and rewriting INDEX.md as "本次未扫描" would erase
// a perfectly current lead set.
func (s *Server) semgrepSettingsResolved() (config.Semgrep, bool) {
	cfg, err := s.semgrepSettingsE()
	if err == nil {
		return cfg, false
	}
	if isSemgrepConfigValidationError(err) {
		log.Printf("[semgrep] 静态扫描配置校验失败，保留规则目录配置（不回退内置规则）: %v", err)
		return cfg, false
	}
	log.Printf("[semgrep] 读取静态扫描配置失败，降级使用配置文件/环境变量: %v", err)
	base := config.SemgrepSettings()
	base.Bin = strings.TrimSpace(base.Bin)
	base.RulesDir = strings.TrimSpace(base.RulesDir)
	fallback, ferr := s.resolveSemgrepConfig(base)
	if ferr != nil {
		// 配置文件/环境变量里的规则目录无效：保留它，让后台扫描在规则准备阶段明确失败，
		// 而不是悄悄退回内置规则集。
		log.Printf("[semgrep] 配置文件/环境变量中的规则目录校验失败，保留该配置: %v", ferr)
	}
	return fallback, true
}

// semgrepSettings is the best-effort wrapper for background scan paths: a DB/config
// problem is logged and the feature degrades to config/env rather than failing a task.
// A rules_dir validation failure is NOT degraded to the built-in rules: the configured
// directory is preserved so the scan fails explicitly at rule preparation, matching the
// documented "never silently fall back" contract.
func (s *Server) semgrepSettings() config.Semgrep {
	cfg, _ := s.semgrepSettingsResolved()
	return cfg
}

func (s *Server) semgrepSettingsViewE() (semgrepSettingsView, error) {
	cfg, storedBin, storedRules, err := s.semgrepSettingsFromDB()
	if err != nil {
		return semgrepSettingsView{}, err
	}
	eff, err := s.resolveSemgrepConfig(cfg)
	if err != nil {
		return semgrepSettingsView{}, err
	}
	base := config.SemgrepSettings()
	available := eff.Bin != "" && !eff.Disabled && semgrep.Available(eff.Bin) == nil
	return semgrepSettingsView{
		Stored:         storedBin,
		Config:         strings.TrimSpace(base.Bin),
		Effective:      eff.Bin,
		Timeout:        eff.TimeoutSeconds,
		Disabled:       eff.Disabled,
		RulesStored:    storedRules,
		RulesConfig:    strings.TrimSpace(base.RulesDir),
		RulesEffective: eff.RulesDir,
		Available:      available,
	}, nil
}

// semgrepSettingsView is the best-effort view for settingsPayload. Handlers that need
// an explicit error use semgrepSettingsViewE.
func (s *Server) semgrepSettingsView() semgrepSettingsView {
	view, err := s.semgrepSettingsViewE()
	if err == nil {
		return view
	}
	log.Printf("[semgrep] 读取设置视图失败，降级展示: %v", err)
	// Still surface the stored overrides so the settings page keeps the admin's inputs
	// instead of rendering empty fields they might accidentally overwrite.
	_, storedBin, storedRules, derr := s.semgrepSettingsFromDB()
	if derr != nil {
		log.Printf("[semgrep] 降级展示时读取已保存的静态扫描设置失败: %v", derr)
	}
	base := config.SemgrepSettings()
	eff := s.semgrepSettings()
	available := eff.Bin != "" && !eff.Disabled && semgrep.Available(eff.Bin) == nil
	return semgrepSettingsView{
		Stored:         storedBin,
		Config:         strings.TrimSpace(base.Bin),
		Effective:      eff.Bin,
		Timeout:        eff.TimeoutSeconds,
		Disabled:       eff.Disabled,
		RulesStored:    storedRules,
		RulesConfig:    strings.TrimSpace(base.RulesDir),
		RulesEffective: eff.RulesDir,
		Available:      available,
	}
}

// validateSemgrepBin checks a settings-page value before it is stored. An empty value
// is valid (it clears the override). Non-empty values must already resolve to a usable
// executable: the path is handed to exec, and a typo should surface here instead of
// silently leaving every later scan unavailable.
func validateSemgrepBin(v string) error {
	v = absSemgrepBin(strings.TrimSpace(v))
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

// normalizeSemgrepRulesDir is the server-aware variant that also rejects directories
// under data/tasks.
func (s *Server) normalizeSemgrepRulesDir(v string) (string, error) {
	abs, err := normalizeSemgrepRulesDir(v)
	if err != nil || abs == "" {
		return abs, err
	}
	if err := validateSemgrepRulesDir(abs, s.semgrepDataDir()); err != nil {
		return "", err
	}
	return abs, nil
}

// normalizeSemgrepSettingsUpdate validates BOTH settings-page fields before either is
// written. This is what makes PUT /api/settings atomic for the semgrep pair: a bad
// rules_dir no longer leaves a freshly-saved semgrep_bin behind.
func normalizeSemgrepSettingsUpdate(bin, rulesDir *string, dataDir string) (binSet bool, binVal string, rulesSet bool, rulesVal string, err error) {
	if bin != nil {
		v := strings.TrimSpace(*bin)
		if verr := validateSemgrepBin(v); verr != nil {
			return false, "", false, "", fmt.Errorf("可执行文件不可用：%w", verr)
		}
		binSet, binVal = true, absSemgrepBin(v)
	}
	if rulesDir != nil {
		v := strings.TrimSpace(*rulesDir)
		if v != "" {
			abs, _, ierr := semgrep.InspectRulesDir(v)
			if ierr != nil {
				return false, "", false, "", fmt.Errorf("规则目录不可用：%w", ierr)
			}
			if verr := validateSemgrepRulesDir(abs, dataDir); verr != nil {
				return false, "", false, "", fmt.Errorf("规则目录不可用：%w", verr)
			}
			v = abs
		}
		rulesSet, rulesVal = true, v
	}
	return binSet, binVal, rulesSet, rulesVal, nil
}

const semgrepSettingUpsertSQL = `INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`

// applySemgrepSettingsPatch writes the already-validated semgrep settings through exec
// (a transaction in the HTTP handler, so a failed second write rolls the first back).
func applySemgrepSettingsPatch(binSet bool, binVal string, rulesSet bool, rulesVal string, exec func(query string, args ...any) error) error {
	if binSet {
		if err := exec(semgrepSettingUpsertSQL, settingSemgrepBin, binVal); err != nil {
			return err
		}
	}
	if rulesSet {
		if err := exec(semgrepSettingUpsertSQL, settingSemgrepRulesDir, rulesVal); err != nil {
			return err
		}
	}
	return nil
}

// launchSemgrepScan marks the task running and scans it in the background, waiting for a
// global slot first.
//
// The wait happens INSIDE the goroutine on purpose: callers are HTTP handlers and the
// task-create path, and a scan takes minutes — blocking there would turn "start an audit"
// into a request that hangs. The per-task inflight marker stays held while queued, so one
// task cannot queue twice.
//
// It returns an error when the initial BeginSemgrepRun write fails, so callers can
// report the failure instead of silently returning 202 for a scan that will never be
// tracked (or leaving a stale row).
func (s *Server) launchSemgrepScan(id, srcRel string, cfg config.Semgrep) error {
	if s == nil || s.m == nil {
		return errors.New("服务未就绪")
	}
	if cfg.Disabled || strings.TrimSpace(cfg.Bin) == "" {
		return errors.New("静态扫描未启用")
	}
	// Mark running BEFORE queueing: the slot may be minutes away, and an unscanned task
	// and a queued one look identical in the UI — which reads as "no leads found".
	// BeginSemgrepRun also has to precede any Finish so the row's started_at reflects
	// when the task was accepted (Finish upserts if this write failed, but then loses it).
	if taskID, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64); err == nil && taskID > 0 && s.m.pg != nil {
		if berr := s.m.pg.BeginSemgrepRun(taskID, "semgrep"); berr != nil {
			log.Printf("[semgrep] task %s 标记运行中失败: %v", id, berr)
			return fmt.Errorf("标记扫描运行中失败: %w", berr)
		}
	}
	parent := context.Background()
	if s.ctx != nil {
		parent = s.ctx
	}
	scanCtx, cancel := context.WithCancel(parent)
	handle := &semgrepScanHandle{cancel: cancel, done: make(chan struct{})}
	semgrepScansMu.Lock()
	semgrepScans[id] = handle
	semgrepScansMu.Unlock()
	gate := semgrepGateFor(cfg.Concurrency)
	go func() {
		defer func() {
			cancel()
			semgrepInflight.Delete(id)
			close(handle.done)
			semgrepScansMu.Lock()
			if semgrepScans[id] == handle {
				delete(semgrepScans, id)
			}
			semgrepScansMu.Unlock()
		}()
		select {
		case gate <- struct{}{}:
		case <-scanCtx.Done():
			// Cancelled while queued: record the terminal state without starting a process.
			s.runSemgrepScanCtx(scanCtx, id, srcRel, cfg)
			return
		}
		defer func() { <-gate }()
		s.runSemgrepScanCtx(scanCtx, id, srcRel, cfg)
	}()
	return nil
}

// cancelSemgrepScan asks the in-flight scan for taskID (if any) to stop. It returns
// true when a scan handle was found and cancelled.
func (s *Server) cancelSemgrepScan(taskID string) bool {
	semgrepScansMu.Lock()
	handle := semgrepScans[taskID]
	semgrepScansMu.Unlock()
	if handle == nil {
		return false
	}
	handle.cancel()
	return true
}

// waitSemgrepScan waits for the scan goroutine that is (or was) registered for taskID
// to exit, bounded by ctx.
func (s *Server) waitSemgrepScan(ctx context.Context, taskID string) error {
	semgrepScansMu.Lock()
	handle := semgrepScans[taskID]
	semgrepScansMu.Unlock()
	if handle == nil {
		return nil
	}
	select {
	case <-handle.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// semgrepScanActive reports whether a scan goroutine is still registered for taskID.
func (s *Server) semgrepScanActive(taskID string) bool {
	semgrepScansMu.Lock()
	handle := semgrepScans[taskID]
	semgrepScansMu.Unlock()
	if handle == nil {
		return false
	}
	select {
	case <-handle.done:
		return false
	default:
		return true
	}
}

// CancelAllSemgrepScans cancels every in-flight scan and waits for all scan goroutines
// to exit. Used on process shutdown so no orphan semgrep CLI survives the server.
func (s *Server) CancelAllSemgrepScans(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, semgrepShutdownWait)
	defer cancel()
	semgrepScansMu.Lock()
	handles := make([]*semgrepScanHandle, 0, len(semgrepScans))
	for _, h := range semgrepScans {
		handles = append(handles, h)
		h.cancel()
	}
	semgrepScansMu.Unlock()
	for _, h := range handles {
		select {
		case <-h.done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Server) cancelAllSemgrepScans(ctx context.Context) error {
	return s.CancelAllSemgrepScans(ctx)
}

// taskDeletingOrArchiving reports whether the task is in a delete barrier or has an
// archive/restore job queued or running. Used to reject new scans and suppress writes.
func (s *Server) taskDeletingOrArchiving(taskID string) bool {
	if s == nil {
		return false
	}
	if s.engine != nil && s.engine.IsDeleting(taskID) {
		return true
	}
	if s.m == nil || s.m.pg == nil {
		return false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	if err != nil || n <= 0 {
		return false
	}
	item, aerr := s.m.pg.GetTaskArchiveByTask(n)
	if aerr != nil || item == nil {
		return false
	}
	switch item.State {
	case pgdb.ArchiveQueued, pgdb.Archiving, pgdb.RestoreQueued, pgdb.Restoring:
		return true
	}
	return false
}

// semgrepTaskWritable reports whether the scan may still write its artifacts: the task
// is not being deleted/archived and its source directory is still on disk.
func (s *Server) semgrepTaskWritable(taskID, srcRel string) bool {
	if s == nil {
		return false
	}
	if s.taskDeletingOrArchiving(taskID) {
		return false
	}
	if strings.TrimSpace(srcRel) == "" {
		return true
	}
	if s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return false
	}
	fi, err := os.Stat(filepath.Join(s.m.dir, filepath.FromSlash(srcRel)))
	return err == nil && fi.IsDir()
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
		if verr := validateSemgrepRulesDir(dir, s.semgrepDataDir()); verr != nil {
			return "", "", verr
		}
		return semgrep.InspectRulesDir(dir)
	}
	return semgrep.PrepareRules(s.semgrepCacheDir())
}

// semgrepRulesHash returns only the digest of the rules that would be used for cfg.
// It is used by the task-start reuse check, which must not extract the built-in packs
// just to ask whether the previous result is still current.
func (s *Server) semgrepRulesHash(cfg config.Semgrep) (string, error) {
	if dir := strings.TrimSpace(cfg.RulesDir); dir != "" {
		if verr := validateSemgrepRulesDir(dir, s.semgrepDataDir()); verr != nil {
			return "", verr
		}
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
	cfg, degraded := s.semgrepSettingsResolved()
	if degraded {
		// DB read failed: the fallback config/env is not authoritative. Do not reuse
		// (nor claim non-reuse) based on it.
		return false
	}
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
	srcRoot, ok := s.taskSourceAbs(t)
	if !ok {
		return false
	}
	onDisk := semgrepLeadsOnDisk(filepath.Join(filepath.Dir(srcRoot), SourceRefDirName))
	cachedVer, _ := semgrep.CachedVersion(cfg.Bin)
	return semgrepReuseDecision(run, want, cachedVer, onDisk)
}

// semgrepReuseDecision is the pure reuse predicate: the stored run must be a successful
// scan of the same rule set, the on-disk leads + success block must be present, and when
// the engine version is known it must be confirmed by a matching cached probe.
//
// A cache miss (engine upgraded/switched or server restarted) is NOT treated as a
// version match: the cached version is the only cheap proof that the recorded run came
// from this binary, so a miss conservatively forces a rescan. A recorded run without a
// version (older data or a failed version probe) is still tolerated.
func semgrepReuseDecision(run *pgdb.SemgrepRun, wantHash, cachedEngineVer string, onDisk bool) bool {
	if run == nil || !onDisk || wantHash == "" {
		return false
	}
	if run.Status != pgdb.ScanStatusOK || run.RulesHash != wantHash {
		return false
	}
	if run.EngineVer == "" {
		return true
	}
	return cachedEngineVer != "" && cachedEngineVer == run.EngineVer
}

// semgrepLeadsOnDisk reports whether the leads artifact AND a successful INDEX.md
// pointer block are both present under outDir. The block check matters: a srcindex
// rebuild used to erase the block while leads.txt stayed behind, and a failure/skipped
// placeholder block must not be treated as reusable either.
func semgrepLeadsOnDisk(outDir string) bool {
	fi, serr := os.Stat(filepath.Join(outDir, semgrep.DirName, semgrep.LeadsFile))
	if serr != nil || fi.IsDir() {
		return false
	}
	return semgrep.HasIndexSuccessBlock(filepath.Join(outDir, semgrep.IndexFile))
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
	cfg, degraded := s.semgrepSettingsResolved()
	id := strings.TrimSpace(t.ID)
	srcRel := strings.TrimSpace(t.SourcePath)
	if degraded {
		// DB 读取失败时不能确定管理员的真实配置，也不能把旧成功 INDEX 块改写成
		// 「本次未扫描/未配置」：那会让 Agent 误以为线索失效。只记日志跳过。
		log.Printf("[semgrep] task %s 读取静态扫描配置失败（数据库不可用），跳过本次自动扫描且不改写 INDEX.md", id)
		return
	}
	if cfg.Disabled || cfg.Bin == "" {
		// 功能被关闭/未配置：不启动扫描。但若历史上已经产出过线索（DB 有 ok 记录或
		// INDEX.md 已有块），必须把 INDEX 标成「本次未扫描」，避免 Agent 把旧线索当成本次
		// 结果；从未启用过的任务不写任何噪音。
		if id != "" && srcRel != "" && strings.TrimSpace(s.m.dir) != "" {
			outDir := filepath.Join(filepath.Dir(filepath.Join(s.m.dir, filepath.FromSlash(srcRel))), SourceRefDirName)
			detail := "静态扫描未配置，本次未扫描（旧线索可能已过期）"
			if cfg.Disabled {
				detail = "静态扫描已关闭，本次未扫描（旧线索可能已过期）"
			}
			s.patchIndexSkipped(id, srcRel, outDir, detail)
		}
		return
	}
	if id == "" {
		return
	}
	if s.taskDeletingOrArchiving(id) {
		return
	}
	if _, busy := semgrepInflight.LoadOrStore(id, struct{}{}); busy {
		return
	}
	// 只捕获 id 字符串，不捕获 *Task：Task 的生命周期字段会被其它 goroutine 改写，
	// 在读侧共享指针迟早会被 -race 抓到。
	if err := s.launchSemgrepScan(id, srcRel, cfg); err != nil {
		log.Printf("[semgrep] task %s 启动静态扫描失败（不阻断任务）: %v", id, err)
		semgrepInflight.Delete(id)
	}
}

func (s *Server) recordSemgrepRun(taskID int64, taskIDStr, status, detail string, res *semgrep.Result, carryPrev bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	leads, total, files, errs := 0, 0, 0, 0
	ver, hash := "", ""
	if res != nil {
		leads, total, files, errs = len(res.Leads), res.Total, res.Files, res.Errors
		// Result.Files = -1 means paths.scanned was absent (the engine did not report
		// it). Preserve -1 in the DB/DTO: the UI can then distinguish "未提供" from a
		// real count of 0, matching INDEX.md's 「未提供」 wording.
		ver, hash = res.Version, res.RulesHash
	} else if carryPrev {
		if prev, perr := s.m.pg.GetSemgrepRun(taskID); perr == nil && prev != nil {
			// 失败/未安装/跳过/关闭时没有新结果，但上一次的 leads.txt 还在磁盘上、界面也
			// 还在展示它。把旧计数照抄回去，DB 才仍然描述「用户看到的这份清单」——否则
			// 一次失败或跳过的重扫就会让 DB 说 0 条、文件里却有几百条。
			leads, total, files, errs = prev.Leads, prev.Total, prev.Files, prev.Errors
			ver, hash = prev.EngineVer, prev.RulesHash
		}
	}
	if ferr := s.m.pg.FinishSemgrepRun(taskID, status, leads, total, files, errs, ver, hash, detail); ferr != nil {
		log.Printf("[semgrep] task %s 写入扫描状态失败: %v", taskIDStr, ferr)
	}
}

// newSemgrepSettingsFile creates a per-scan SEMGREP_SETTINGS_FILE. Sharing one path
// across concurrent scans made semgrep's mkstemp+rename settings rewrite collide on
// Windows (PermissionError); the caller removes it when the scan finishes.
func newSemgrepSettingsFile(cacheDir string) (string, func(), error) {
	f, err := os.CreateTemp(cacheDir, "settings-*.yml")
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(path)
		return "", nil, cerr
	}
	cleanup := func() { _ = os.Remove(path) }
	return path, cleanup, nil
}

// semgrepFailureDetail maps a scan error to a fixed user-facing phrase. Raw errors
// (stderr, absolute paths, OS errors) are logged server-side and never returned to a
// task viewer or visitor.
func semgrepFailureDetail(err error) string {
	if err == nil {
		return ""
	}
	var exitErr *semgrep.ExitCodeError
	switch {
	case errors.As(err, &exitErr):
		return fmt.Sprintf("扫描器退出码 %d", exitErr.Code)
	case errors.Is(err, semgrep.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
		return "扫描超时"
	case errors.Is(err, semgrep.ErrCanceled), errors.Is(err, context.Canceled):
		return "扫描已取消"
	case errors.Is(err, semgrep.ErrNotAvailable):
		return "扫描器不可用"
	case errors.Is(err, semgrep.ErrParseOutput), errors.Is(err, semgrep.ErrOutputRead):
		return "解析扫描输出失败"
	case errors.Is(err, semgrep.ErrEmptyOutput):
		return "扫描器未产生输出"
	case errors.Is(err, semgrep.ErrOutputTooLarge):
		return "扫描输出过大"
	default:
		return "扫描失败"
	}
}

// patchIndexSkipped rewrites an old successful INDEX.md block when this run did not
// scan (unavailable/skipped). Only writes when a previous block or an ok run exists,
// so a deployment that never scanned doesn't accumulate noise on every task.
func (s *Server) patchIndexSkipped(taskIDStr, srcRel, outDir, detail string) {
	if s == nil || outDir == "" {
		return
	}
	prevOK := false
	if s.m != nil && s.m.pg != nil {
		if id, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64); err == nil && id > 0 {
			if prev, perr := s.m.pg.GetSemgrepRun(id); perr == nil && prev != nil && prev.Status == pgdb.ScanStatusOK {
				prevOK = true
			}
		}
	}
	indexPath := filepath.Join(outDir, semgrep.IndexFile)
	if !semgrep.HasIndexBlock(indexPath) && !prevOK {
		return
	}
	if s.taskDeletingOrArchiving(taskIDStr) {
		log.Printf("[semgrep] task %s 任务正在删除/归档，跳过更新 INDEX.md", taskIDStr)
		return
	}
	if fi, err := os.Stat(outDir); err != nil || !fi.IsDir() {
		return
	}
	lock := sourceIndexLock(taskIDStr)
	lock.Lock()
	defer lock.Unlock()
	if perr := semgrep.PatchIndexMDSkipped(outDir, detail); perr != nil {
		if !errors.Is(perr, semgrep.ErrNoIndex) {
			log.Printf("[semgrep] task %s 更新 INDEX.md 失败（不影响任务）: %v", taskIDStr, perr)
		}
		return
	}
	log.Printf("[semgrep] task %s INDEX.md 已标注本次未扫描/不可用，Agent 不会把旧线索当成本次结果", taskIDStr)
}

// notifyLeadsIfRunning wakes the planner when a scan produced leads for a task that
// is actually running. A task that was never started, is queued/paused/terminal or is
// being deleted must not be woken; NotifyLeads appends a Kind=="leads" trigger event.
func (s *Server) notifyLeadsIfRunning(taskIDStr string, res *semgrep.Result) {
	if s == nil || s.m == nil || s.engine == nil || res == nil {
		return
	}
	t, ok := s.m.Task(taskIDStr)
	if !ok || t == nil {
		return
	}
	if s.engine.IsDeleting(taskIDStr) {
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return
	}
	if s.engine.IsPaused(taskIDStr) {
		return
	}
	// Admitted and running: engine loops have started, or an LLM call is active
	// (bootstrap goal decomposition runs before engine.Run). A task that was only
	// created (or is still in launchTask's pre-admission phase) has neither.
	if !s.engine.Started(taskIDStr) && s.engine.ActiveLLMCalls(taskIDStr) == 0 {
		return
	}
	summary := fmt.Sprintf("共 %d 条线索（ERROR %d / WARNING %d / INFO %d）",
		res.Total, res.BySeverity[semgrep.SeverityError], res.BySeverity[semgrep.SeverityWarning], res.BySeverity[semgrep.SeverityInfo])
	t.NotifyLeads(summary)
}

// semgrepIndexPatchTimeout bounds the best-effort INDEX.md pointer write that runs
// after leads.txt has already landed. It uses an independent context so a canceled
// scan context cannot prevent the agent-facing pointer from being refreshed.
const semgrepIndexPatchTimeout = 2 * time.Second

// patchIndexMDWithTimeout patches INDEX.md under the per-task index lock using an
// independent short-timeout context. The lock is acquired inside the goroutine so a
// timeout never releases it while semgrep.PatchIndexMD is still writing.
func (s *Server) patchIndexMDWithTimeout(taskIDStr, outDir string, res *semgrep.Result) error {
	ctx, cancel := context.WithTimeout(context.Background(), semgrepIndexPatchTimeout)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		lock := sourceIndexLock(taskIDStr)
		lock.Lock()
		defer lock.Unlock()
		if s.taskDeletingOrArchiving(taskIDStr) {
			done <- errors.New("任务正在删除/归档")
			return
		}
		done <- semgrep.PatchIndexMD(outDir, res)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) runSemgrepScanCtx(scanCtx context.Context, taskIDStr, srcRel string, cfg config.Semgrep) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	if s == nil || s.m == nil {
		return
	}
	record := func(status, detail string, res *semgrep.Result) {
		s.recordSemgrepRun(taskID, taskIDStr, status, detail, res, true)
	}
	if scanCtx == nil {
		scanCtx = context.Background()
	}
	if cfg.Disabled || strings.TrimSpace(cfg.Bin) == "" {
		log.Printf("[semgrep] task %s 跳过扫描：静态扫描未启用（未配置可执行文件或已关闭）", taskIDStr)
		detail := "静态扫描未启用（未配置可执行文件或已关闭），本次未扫描（旧线索可能已过期）"
		if srcRel != "" && strings.TrimSpace(s.m.dir) != "" {
			outDir := filepath.Join(filepath.Dir(filepath.Join(s.m.dir, filepath.FromSlash(srcRel))), SourceRefDirName)
			s.patchIndexSkipped(taskIDStr, srcRel, outDir, detail)
		}
		record(pgdb.ScanStatusSkipped, detail, nil)
		return
	}
	// 任务已进入删除/归档屏障，或服务正在停止：不再启动进程，只落一条终态说明。
	if scanCtx.Err() != nil || s.taskDeletingOrArchiving(taskIDStr) {
		log.Printf("[semgrep] task %s 扫描已取消：任务正在删除/归档或服务正在停止", taskIDStr)
		record(pgdb.ScanStatusFailed, "扫描已取消（任务删除/归档或服务停止）", nil)
		return
	}
	if srcRel == "" {
		record(pgdb.ScanStatusSkipped, "任务没有源码目录，无静态线索可扫（本次未扫描，旧线索可能已过期）", nil)
		return
	}
	srcRoot := filepath.Join(s.m.dir, filepath.FromSlash(srcRel))
	outDir := filepath.Join(filepath.Dir(srcRoot), SourceRefDirName)
	if fi, serr := os.Stat(srcRoot); serr != nil || !fi.IsDir() {
		detail := "源码目录不存在或不可读（本次未扫描，旧线索可能已过期）"
		s.patchIndexSkipped(taskIDStr, srcRel, outDir, "源码目录不存在或不可读")
		record(pgdb.ScanStatusSkipped, detail, nil)
		return
	}
	// 区间模式（change_range）没有完整源码树，只有变更组；正则索引在这种情况下也跳过，
	// 这里保持一致，否则会对着半棵树给出一份"看起来完整"的线索清单。
	if h := readSourceHistory(filepath.Dir(srcRoot)); h != nil && h.Mode == sourcehistory.RangeMode {
		detail := "区间模式没有完整源码树，跳过静态扫描（本次未扫描，旧线索可能已过期）"
		s.patchIndexSkipped(taskIDStr, srcRel, outDir, "区间模式没有完整源码树，跳过静态扫描")
		record(pgdb.ScanStatusSkipped, detail, nil)
		return
	}

	// patchIndexFailure 只在"真的尝试扫了但失败"时调用：unavailable / skipped 是配置与
	// 输入状态，不是失败，给它们写失败块只会让没装 semgrep 的部署每个任务都多一行噪音。
	patchIndexFailure := func(detail string) {
		// 任务被删除/归档后绝不能再写盘：patchBlock 虽不建目录，但并发下仍可能把
		// 已消失目录里的 INDEX.md 写回来。
		if !s.semgrepTaskWritable(taskIDStr, srcRel) {
			log.Printf("[semgrep] task %s 任务目录已不存在或正在删除/归档，跳过更新 INDEX.md", taskIDStr)
			return
		}
		// 与 srcindex 重建共用同一把 per-task 锁，避免两侧互相覆盖 INDEX.md。
		lock := sourceIndexLock(taskIDStr)
		lock.Lock()
		defer lock.Unlock()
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
	// 配置了但路径失效仍是 unavailable（配置状态，写"本次未扫描"块而不是失败块）。
	if rerr := semgrep.Available(cfg.Bin); rerr != nil {
		log.Printf("[semgrep] task %s 跳过扫描：%v", taskIDStr, rerr)
		const detail = "扫描器不可用（本次未扫描，旧线索可能已过期）"
		s.patchIndexSkipped(taskIDStr, srcRel, outDir, "扫描器不可用（本次未扫描，旧线索可能已过期）")
		record(pgdb.ScanStatusUnavailable, detail, nil)
		return
	}

	cacheDir := s.semgrepCacheDir()
	rulesDir, rulesHash, perr := s.semgrepRulesFor(cfg)
	if perr != nil {
		// 自定义规则目录配置了却不可用（路径没了、目录里没有规则文件）属于失败，
		// 不是「未启用」；也绝不静默回退内置规则，否则扫出来的不是用户要的规则集。
		log.Printf("[semgrep] task %s 准备规则失败: %v", taskIDStr, perr)
		record(pgdb.ScanStatusFailed, "规则准备失败（本次未更新线索，旧线索可能已过期）", nil)
		patchIndexFailure("规则准备失败")
		return
	}
	// 规则集刚刚解析成功：更新 rules hash 缓存，避免同一份规则在 TTL 内被旧缓存
	// 判成 rules_stale（成功重扫后 UI 仍提示规则已变更）。
	s.storeSemgrepRulesHashCache(cfg, rulesHash)
	// 再写一次 running：launch 那次是「已受理」，这一次是「真的开始扫」——把
	// started_at 重置到实际起点，否则排队等待的时间会被算进扫描耗时。
	if s.m.pg != nil {
		if berr := s.m.pg.BeginSemgrepRun(taskID, "semgrep"); berr != nil {
			log.Printf("[semgrep] task %s 标记运行中失败: %v", taskIDStr, berr)
		}
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		log.Printf("[semgrep] task %s 创建缓存目录失败: %v", taskIDStr, err)
		record(pgdb.ScanStatusFailed, "缓存目录不可写（本次未更新线索，旧线索可能已过期）", nil)
		patchIndexFailure("缓存目录不可写")
		return
	}
	settingsPath, cleanupSettings, sfErr := newSemgrepSettingsFile(cacheDir)
	if sfErr != nil {
		log.Printf("[semgrep] task %s 创建临时 settings 文件失败: %v", taskIDStr, sfErr)
		record(pgdb.ScanStatusFailed, "缓存目录不可写（本次未更新线索，旧线索可能已过期）", nil)
		patchIndexFailure("缓存目录不可写")
		return
	}
	defer cleanupSettings()

	timeoutSec := cfg.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 600
	}
	timeout := time.Duration(timeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(scanCtx, timeout)
	defer cancel()

	res, runErr := semgrepRun(ctx, srcRoot, semgrep.Options{
		// 已解析的显式配置可执行文件（内置运行时与隐式 PATH 回退均已移除）。
		Bin:       cfg.Bin,
		Rules:     rulesDir,
		RulesHash: rulesHash,
		Timeout:   timeout,
		MaxLeads:  cfg.MaxLeads,
		Jobs:      cfg.Jobs,
		// 每次扫描独立的私有 settings 文件：semgrep 每次启动都用 mkstemp+rename 重写
		// 设置文件，共享路径在 Windows 并发扫描时会撞 PermissionError；扫完即删。
		SettingsFile: settingsPath,
	})
	if runErr != nil {
		if scanCtx.Err() != nil {
			if errors.Is(scanCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, semgrep.ErrTimeout) {
				log.Printf("[semgrep] task %s 扫描超时（不阻断任务）: %v", taskIDStr, runErr)
				record(pgdb.ScanStatusFailed, "扫描超时（本次未更新线索，旧线索可能已过期）", nil)
				patchIndexFailure("扫描超时")
				return
			}
			log.Printf("[semgrep] task %s 扫描已取消（不阻断任务）: %v", taskIDStr, scanCtx.Err())
			record(pgdb.ScanStatusFailed, "扫描已取消（任务删除/归档或服务停止）", nil)
			return
		}
		if errors.Is(runErr, semgrep.ErrNotAvailable) {
			// 可执行文件在探测后被移除/替换：属于配置状态，不是扫描失败。
			log.Printf("[semgrep] task %s 扫描器不可用（不阻断任务）: %v", taskIDStr, runErr)
			const detail = "扫描器不可用（本次未扫描，旧线索可能已过期）"
			s.patchIndexSkipped(taskIDStr, srcRel, outDir, detail)
			record(pgdb.ScanStatusUnavailable, detail, nil)
			return
		}
		log.Printf("[semgrep] task %s 扫描失败（不阻断任务）: %v", taskIDStr, runErr)
		detail := semgrepFailureDetail(runErr)
		record(pgdb.ScanStatusFailed, detail+"（本次未更新线索，旧线索可能已过期）", nil)
		patchIndexFailure(detail)
		return
	}

	// 扫描期间任务可能已被删除/归档：写盘前再确认一次，绝不能在已消失的目录下
	// 重建 sourceref/（Unix 上会留下"幽灵目录"）。
	if scanCtx.Err() != nil || !s.semgrepTaskWritable(taskIDStr, srcRel) {
		log.Printf("[semgrep] task %s 扫描结果未写入：任务正在删除/归档或已不存在", taskIDStr)
		record(pgdb.ScanStatusFailed, "任务正在删除/归档或已不存在，扫描结果未写入", nil)
		return
	}

	if _, werr := semgrepWriteLeadsIfExists(outDir, res); werr != nil {
		if errors.Is(werr, semgrep.ErrTargetGone) {
			log.Printf("[semgrep] task %s 写 leads.txt 跳过：任务目录已不存在", taskIDStr)
			record(pgdb.ScanStatusFailed, "任务目录已不存在，扫描结果未写入", nil)
			return
		}
		log.Printf("[semgrep] task %s 写 leads.txt 失败: %v", taskIDStr, werr)
		// res 传 nil：writeFileAtomic 失败时磁盘上仍是上一次的文件，DB 必须描述用户
		// 与 Agent 实际看到的那一份，所以照抄上一次的计数（record 会在 res==nil 时
		// 回读旧记录）。此前这里是传 res，于是 DB 说"本次 37 条"、文件里还是旧的 12 条。
		record(pgdb.ScanStatusFailed, "写入线索失败（本次未更新线索，旧线索可能已过期）", nil)
		patchIndexFailure("写入线索失败")
		return
	}
	// leads.txt 已写盘：此后即使 ctx 被取消或任务进入删除/归档，也按本次新结果记录
	// ok（用 res 落库），绝不能用旧计数回填覆盖；失败块也只在未写盘时改写。
	//
	// INDEX.md 指路必须在同一份 leads.txt 之后落盘。即使 scanCtx 已被取消（服务停止、
	// 手动取消等），只要任务没有被删除/归档，也要用独立的短超时上下文尽量补写，否则
	// Agent 读不到这次新线索；只有任务确实不可写时才跳过。
	if s.semgrepTaskWritable(taskIDStr, srcRel) {
		perr = s.patchIndexMDWithTimeout(taskIDStr, outDir, res)
		if perr != nil {
			if errors.Is(perr, semgrep.ErrNoIndex) {
				// srcindex 没建成索引（它失败时只记日志、不阻断任务）。线索文件在，但
				// Agent 读不到指路——这是「扫描白跑了」的唯一路径，必须留痕。
				log.Printf("[semgrep] task %s 线索已写入，但 %v（srcindex 未生成索引，Agent 不会主动读它）", taskIDStr, perr)
			} else {
				log.Printf("[semgrep] task %s 更新 INDEX.md 失败（不影响线索文件）: %v", taskIDStr, perr)
			}
		}
	} else {
		log.Printf("[semgrep] task %s leads.txt 已写入，但任务正在删除/归档或已不存在，跳过更新 INDEX.md", taskIDStr)
	}

	// detail 承载"这次结果可能不完整"的唯一说明位：仓库自带 .semgrepignore / .gitignore
	// 会把扫描面收窄，而 results=0 在界面上和"代码很干净"长得一模一样。
	// 截断（total > leads）不进 detail：它已经由计数、INDEX.md 的 ⚠️ 行和日志三处表达，
	// 再抄一遍只会让这一列变成两件事的混合体。
	detail := strings.Join(res.Warnings, "；")
	if res.Errors > 0 {
		if detail != "" {
			detail += "；"
		}
		detail += fmt.Sprintf("解析错误 %d", res.Errors)
	}
	record(pgdb.ScanStatusOK, detail, res)
	log.Printf("[semgrep] task %s 扫描完成 → sourceref/index/%s：命中 %d（保留 %d）/ 文件 %d / 报错 %d / 版本 %s / 规则 %s（%d ms）",
		taskIDStr, semgrep.LeadsFile, res.Total, len(res.Leads), res.Files, res.Errors,
		res.Version, res.RulesHash, res.ElapsedMS)
	s.notifyLeadsIfRunning(taskIDStr, res)
}

// ---------------------------------- API ----------------------------------

// taskLeadDTO is one lead plus its canonical key (rule@path:line) so the UI can join
// it with the disposition ledger without reimplementing path normalization.
type taskLeadDTO struct {
	semgrep.Lead
	Key string `json:"key"`
}

// leadDispositionDTO is one disposition ledger row keyed by the canonical lead key.
type leadDispositionDTO struct {
	Key       string `json:"key"`
	Status    string `json:"status"`
	FindingID int64  `json:"finding_id,omitempty"`
}

// leadDispositionStatsDTO joins the leads list with the disposition ledger.
type leadDispositionStatsDTO struct {
	Disposed      int `json:"disposed"`
	UnseenError   int `json:"unseen_error"`
	UnseenWarning int `json:"unseen_warning"`
	UnseenInfo    int `json:"unseen_info"`
}

// taskLeadsDTO is what the 扫描线索 tab renders. It merges the persisted run record with
// the leads read back from disk, so the list can never disagree with what the agent saw.
type taskLeadsDTO struct {
	Run       *pgdb.SemgrepRun `json:"run,omitempty"`
	Leads     []taskLeadDTO    `json:"leads"`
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
	// LeadsError is set when the leads list could not be read even though the UI would
	// otherwise render an empty list as "没有命中任何规则". Never carries host paths or
	// raw OS errors; values are fixed user-facing phrases.
	LeadsError string `json:"leads_error,omitempty"`
	// RulesStale is set when the stored successful run was produced with a different
	// rule-set hash than the rules currently in effect (e.g. custom rules edited).
	RulesStale bool `json:"rules_stale,omitempty"`
	// ConfigError is set when the scanning configuration exists but is invalid (e.g.
	// rules_dir no longer validates). Unlike a DB failure this is a 200 response: the
	// tab still renders the last run/leads from disk and shows an actionable hint.
	ConfigError string `json:"config_error,omitempty"`
	// Dispositions is the task's lead disposition ledger (canonical keys). Always an
	// array so the UI can map over it unconditionally.
	Dispositions []leadDispositionDTO `json:"dispositions"`
	// Stats joins the leads list with Dispositions; severity comes from each lead.
	Stats leadDispositionStatsDTO `json:"stats"`
	// DispositionsError is set when the disposition ledger could not be read. Fixed
	// user-facing phrase only; never a raw DB error or host path.
	DispositionsError string `json:"dispositions_error,omitempty"`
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
func (s *Server) semgrepProbeCached() (config.Semgrep, bool, error) {
	cfg, err := s.semgrepSettingsE()
	if err != nil {
		// Return cfg too: on a rules_dir validation error it still carries the resolved
		// bin/rules state the handler needs to build a 200 response.
		return cfg, false, err
	}
	if cfg.Disabled || cfg.Bin == "" {
		return cfg, false, nil
	}
	semgrepProbe.mu.Lock()
	defer semgrepProbe.mu.Unlock()
	if !semgrepProbe.at.IsZero() && semgrepProbe.bin == cfg.Bin && time.Since(semgrepProbe.at) < semgrepProbeTTL {
		return cfg, semgrepProbe.available, nil
	}
	available := semgrep.Available(cfg.Bin) == nil
	semgrepProbe.bin, semgrepProbe.available = cfg.Bin, available
	semgrepProbe.at = time.Now()
	return cfg, available, nil
}

// semgrepRulesHashTTL bounds how stale the cached "current rules hash" can be. The
// 扫描线索 tab polls GET /leads every 3s; hashing a custom rules directory on every poll
// would re-read every rule file continuously, so a short cache is used. Built-in rules
// need no disk read at all.
const semgrepRulesHashTTL = 15 * time.Second

var semgrepRulesHashCache struct {
	mu   sync.Mutex
	at   time.Time
	key  string
	hash string
}

// semgrepRulesDirStamp captures cheap filesystem metadata for a custom rules dir so a
// cache entry is invalidated as soon as the directory or any rule file changes. It is
// stat-only: the cached value is the content hash, this is only the cache key.
func semgrepRulesDirStamp(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return "missing"
	}
	var entries []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d == nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			rel = p
		}
		entries = append(entries, fmt.Sprintf("%s|%d|%d", filepath.ToSlash(rel), info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	sort.Strings(entries)
	var b strings.Builder
	fmt.Fprintf(&b, "%d|%d|%t", fi.ModTime().UnixNano(), fi.Size(), fi.IsDir())
	for _, e := range entries {
		b.WriteByte('\x00')
		b.WriteString(e)
	}
	return b.String()
}

func (s *Server) semgrepRulesHashCacheKey(cfg config.Semgrep) string {
	dir := strings.TrimSpace(cfg.RulesDir)
	return dir + "\x00" + s.semgrepDataDir() + "\x00" + semgrepRulesDirStamp(dir)
}

func (s *Server) storeSemgrepRulesHashCacheKey(key, hash string) {
	if key == "" || hash == "" {
		return
	}
	semgrepRulesHashCache.mu.Lock()
	semgrepRulesHashCache.key, semgrepRulesHashCache.hash, semgrepRulesHashCache.at = key, hash, time.Now()
	semgrepRulesHashCache.mu.Unlock()
}

// storeSemgrepRulesHashCache updates the cache after a successful rules resolution /
// scan, so the just-written run is not reported as rules_stale during the TTL window.
func (s *Server) storeSemgrepRulesHashCache(cfg config.Semgrep, hash string) {
	if hash == "" {
		return
	}
	s.storeSemgrepRulesHashCacheKey(s.semgrepRulesHashCacheKey(cfg), hash)
}

// semgrepRulesHashCached is semgrepRulesHash with a short TTL cache keyed by the
// effective rules dir + data dir + directory metadata stamp. Including the stamp makes
// a rules edit/add/remove invalidate the entry immediately instead of reporting a stale
// hash for up to TTL. Errors are not cached so a fixed config is noticed immediately.
func (s *Server) semgrepRulesHashCached(cfg config.Semgrep) (string, error) {
	key := s.semgrepRulesHashCacheKey(cfg)
	semgrepRulesHashCache.mu.Lock()
	if semgrepRulesHashCache.key == key && !semgrepRulesHashCache.at.IsZero() &&
		time.Since(semgrepRulesHashCache.at) < semgrepRulesHashTTL && semgrepRulesHashCache.hash != "" {
		h := semgrepRulesHashCache.hash
		semgrepRulesHashCache.mu.Unlock()
		return h, nil
	}
	semgrepRulesHashCache.mu.Unlock()
	h, err := s.semgrepRulesHash(cfg)
	if err != nil || h == "" {
		return h, err
	}
	// Only cache when the directory metadata did not change while hashing; otherwise
	// the hash may describe an older file set under the newer key.
	if s.semgrepRulesHashCacheKey(cfg) == key {
		s.storeSemgrepRulesHashCacheKey(key, h)
	}
	return h, nil
}

// semgrepRunStale reports whether a 'running' record is certainly dead.
//
// Startup now rewrites such rows (db.RecoverSemgrepRuns), so this covers what that cannot:
// the queue wait. started_at is written before the global gate is acquired, so a record
// can legitimately sit in 'running' for a long time while earlier scans finish. The
// slack is therefore generous — a false positive only re-enables a button whose POST
// still returns 409 while the scan is genuinely in flight.
//
// active is semgrepScanActive(taskID): while this process still holds a live scan
// goroutine (running or queued on the gate), the record is NOT stale, no matter how old
// started_at is. Otherwise a long queue wait would flip the UI to stale and invite a
// rescan POST that can only 409.
func semgrepRunStale(run *pgdb.SemgrepRun, timeoutSeconds int, active bool) bool {
	if active || run == nil || run.StartedAt == nil {
		return false
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 600
	}
	return time.Since(*run.StartedAt) > time.Duration(2*timeoutSeconds+300)*time.Second
}

// semgrepLeadKey builds the canonical disposition key for a lead: rule@path:line,
// matching db.NormalizeLeadKey and the agent-side parseLeadLine.
func semgrepLeadKey(l semgrep.Lead) string {
	rule := strings.TrimSpace(l.RuleID)
	rel := strings.TrimSpace(strings.ReplaceAll(l.RelPath, "\\", "/"))
	key := ""
	switch {
	case rule != "" && rel != "" && l.Line > 0:
		key = fmt.Sprintf("%s@%s:%d", rule, rel, l.Line)
	case rel != "" && l.Line > 0:
		key = fmt.Sprintf("%s:%d", rel, l.Line)
	case rule != "" && rel != "":
		key = rule + "@" + rel
	default:
		key = rule
	}
	return pgdb.NormalizeLeadKey(key)
}

// computeTaskLeadStats joins the leads list with the disposition ledger, matching the
// agent-side computeLeadStats rules: a lead counts as disposed only when its canonical
// key has a disposition row; the rest are counted by their own severity.
func computeTaskLeadStats(leads []taskLeadDTO, dispositions []leadDispositionDTO) leadDispositionStatsDTO {
	disposed := make(map[string]bool, len(dispositions))
	for _, d := range dispositions {
		key := pgdb.NormalizeLeadKey(d.Key)
		if key != "" && strings.TrimSpace(d.Status) != "" {
			disposed[key] = true
		}
	}
	var st leadDispositionStatsDTO
	for _, l := range leads {
		if l.Key != "" && disposed[l.Key] {
			st.Disposed++
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(l.Severity)) {
		case semgrep.SeverityError:
			st.UnseenError++
		case semgrep.SeverityWarning:
			st.UnseenWarning++
		case semgrep.SeverityInfo:
			st.UnseenInfo++
		}
	}
	return st
}

// semgrepTaskLeadsRulesHash is a seam for tests; production uses the cached hash.
var semgrepTaskLeadsRulesHash = func(s *Server, cfg config.Semgrep) (string, error) {
	return s.semgrepRulesHashCached(cfg)
}

// taskLeadsRulesState decides rules_stale for a successful run. RulesStale is only
// meaningful when scanning is configured and not disabled; a rules-hash computation
// failure (e.g. the rules directory disappeared between resolution and hashing) is a
// configuration error rather than a silent "not stale".
func (s *Server) taskLeadsRulesState(cfg config.Semgrep, run *pgdb.SemgrepRun, configured, configInvalid bool) (rulesStale, hashConfigError bool) {
	if configInvalid || !configured || cfg.Disabled || run == nil ||
		run.Status != pgdb.ScanStatusOK || run.RulesHash == "" {
		return false, false
	}
	cur, herr := semgrepTaskLeadsRulesHash(s, cfg)
	if herr != nil {
		return false, true
	}
	return cur != "" && cur != run.RulesHash, false
}

// taskLeads returns the last scan's status plus the leads it produced.
func (s *Server) taskLeads(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	cfg, available, cerr := s.semgrepProbeCached()
	dto := taskLeadsDTO{
		Engine:       "semgrep",
		Leads:        []taskLeadDTO{},
		Dispositions: []leadDispositionDTO{},
	}
	configured := !cfg.Disabled && cfg.Bin != ""
	configInvalid := false
	if cerr != nil {
		if !isSemgrepConfigValidationError(cerr) {
			log.Printf("[semgrep] task %s 读取静态扫描配置失败: %v", t.ID, cerr)
			writeErr(w, http.StatusServiceUnavailable, "读取静态扫描配置失败，请稍后重试")
			return
		}
		// Invalid rules_dir is a configuration state, not a transient failure: return 200
		// with config_error so the tab can still show the last run/leads and an
		// actionable hint, instead of telling the admin to "retry later".
		log.Printf("[semgrep] task %s 静态扫描规则目录配置无效: %v", t.ID, cerr)
		configInvalid = true
		dto.Disabled = cfg.Disabled
		// Configured mirrors !disabled && bin != "" in every state, including config_error.
		dto.Configured = configured
		dto.Available = false
		dto.ConfigError = semgrepConfigInvalidMsg
	} else {
		dto.Disabled = cfg.Disabled
		dto.Configured = configured
		dto.Available = configured && available
	}
	var run *pgdb.SemgrepRun
	taskID, err := strconv.ParseInt(strings.TrimSpace(t.ID), 10, 64)
	hasTaskID := err == nil && taskID > 0
	if hasTaskID && s.m.pg != nil {
		r, rerr := s.m.pg.GetSemgrepRun(taskID)
		if rerr != nil {
			// 只记日志会让界面把「读库失败」显示成「尚未扫描」，而这个 Tab 的全部价值
			// 就是区分这两种情况。固定文案随响应带出去（不泄漏原始 DB 错误），线索照常从磁盘读。
			log.Printf("[semgrep] task %s 读取扫描状态失败: %v", t.ID, rerr)
			dto.RunError = "读取扫描状态失败"
		} else if r != nil {
			run = r
			dto.Run = run
			dto.Truncated = run.Total > run.Leads
			dto.Stale = run.Status == pgdb.ScanStatusRunning &&
				semgrepRunStale(run, cfg.TimeoutSeconds, s.semgrepScanActive(t.ID))
			stale, hashConfigErr := s.taskLeadsRulesState(cfg, run, configured, configInvalid)
			if hashConfigErr {
				log.Printf("[semgrep] task %s 计算当前规则集 hash 失败，按配置错误处理", t.ID)
				configInvalid = true
				dto.ConfigError = semgrepConfigInvalidMsg
				dto.Available = false
				dto.Configured = configured
			} else if stale {
				dto.RulesStale = true
			}
		}
	}
	leads, leadsPath, leadsErr := s.readTaskLeads(t, run)
	if leads != nil {
		leadDTOs := make([]taskLeadDTO, 0, len(leads))
		for _, l := range leads {
			leadDTOs = append(leadDTOs, taskLeadDTO{Lead: l, Key: semgrepLeadKey(l)})
		}
		dto.Leads = leadDTOs
	}
	dto.LeadsPath = leadsPath
	dto.LeadsError = leadsErr
	if hasTaskID && s.m.pg != nil {
		items, derr := s.m.pg.ListLeadDispositions(taskID)
		if derr != nil {
			log.Printf("[semgrep] task %s 读取线索处置状态失败: %v", t.ID, derr)
			dto.DispositionsError = "读取线索处置状态失败"
		} else {
			dto.Dispositions = make([]leadDispositionDTO, 0, len(items))
			for _, it := range items {
				key := pgdb.NormalizeLeadKey(it.LeadKey)
				if key == "" {
					continue
				}
				dto.Dispositions = append(dto.Dispositions, leadDispositionDTO{
					Key:       key,
					Status:    it.Status,
					FindingID: it.FindingID,
				})
			}
		}
	}
	dto.Stats = computeTaskLeadStats(dto.Leads, dto.Dispositions)
	writeJSON(w, 200, dto)
}

// readTaskLeads loads the leads list from disk and classifies failures into fixed,
// user-facing messages. A missing leads.txt is only an error when the run record claims
// a successful scan with hits — otherwise "never scanned" / "clean scan" are legitimate
// empty states and must not set LeadsError.
func (s *Server) readTaskLeads(t *Task, run *pgdb.SemgrepRun) (leads []semgrep.Lead, leadsPath, leadsErr string) {
	srcRoot, sok := s.taskSourceAbs(t)
	if !sok {
		return nil, "", ""
	}
	outDir := filepath.Join(filepath.Dir(srcRoot), SourceRefDirName)
	leads, lerr := semgrep.ReadLeads(outDir)
	if lerr != nil {
		log.Printf("[semgrep] task %s 读取线索文件失败: %v", t.ID, lerr)
		return nil, "", "读取线索文件失败"
	}
	leadsFilePath := filepath.Join(outDir, semgrep.DirName, semgrep.LeadsFile)
	if _, serr := os.Stat(leadsFilePath); serr == nil {
		leadsPath = SourceRefDirName + "/" + semgrep.DirName + "/" + semgrep.LeadsFile
	} else if os.IsNotExist(serr) && run != nil && run.Total > 0 {
		// Any recorded run that claimed hits (ok, or failed/unavailable carrying the
		// previous counts) must not render as "没有命中任何规则" when the file is gone.
		leadsErr = "线索文件缺失"
	}
	return leads, leadsPath, leadsErr
}

// rescanTaskLeads re-runs the scan in the background. 202 + the current state, so the UI
// can poll instead of holding a request open for minutes.
func (s *Server) rescanTaskLeads(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	id := strings.TrimSpace(t.ID)
	if s.taskDeletingOrArchiving(id) {
		writeErr(w, http.StatusConflict, "任务正在删除或归档，不能重新扫描")
		return
	}
	// 先判 disabled / 未配置，再校验规则目录：否则一个无效的 rules_dir 会把「功能已关闭」
	// 或「未启用」掩盖成规则目录错误，用户按提示去修规则目录后仍然不能扫描。
	cfg, cerr := s.semgrepSettingsRawE()
	if cerr != nil {
		log.Printf("[semgrep] task %s 读取静态扫描配置失败: %v", id, cerr)
		writeErr(w, http.StatusServiceUnavailable, "读取静态扫描配置失败，请稍后重试")
		return
	}
	if cfg.Disabled {
		writeErr(w, 409, "静态扫描已在配置中关闭（semgrep.disabled / ARTEX_SEMGREP=off）")
		return
	}
	if cfg.Bin == "" {
		writeErr(w, 409, "静态扫描未启用：请先安装 Semgrep，并在系统设置或 config.json 的 semgrep.bin（或环境变量 ARTEX_SEMGREP_BIN）中配置可执行文件")
		return
	}
	cfg, cerr = s.resolveSemgrepConfig(cfg)
	if cerr != nil {
		if isSemgrepConfigValidationError(cerr) {
			log.Printf("[semgrep] task %s 重新扫描被拒绝：静态扫描规则目录配置无效: %v", id, cerr)
			writeErr(w, http.StatusConflict,
				"静态扫描规则目录配置无效：请在系统设置中检查或清空自定义规则目录")
			return
		}
		log.Printf("[semgrep] task %s 读取静态扫描配置失败: %v", id, cerr)
		writeErr(w, http.StatusServiceUnavailable, "读取静态扫描配置失败，请稍后重试")
		return
	}
	if _, busy := semgrepInflight.LoadOrStore(id, struct{}{}); busy {
		writeErr(w, 409, "该任务已有扫描在进行中")
		return
	}
	if remaining := semgrepRescanRemaining(id); remaining > 0 {
		semgrepInflight.Delete(id)
		secs := int(remaining/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, http.StatusTooManyRequests,
			fmt.Sprintf("重新扫描过于频繁，请稍后再试（约 %d 秒）", secs))
		return
	}
	srcRel := strings.TrimSpace(t.SourcePath)
	if err := s.launchSemgrepScan(id, srcRel, cfg); err != nil {
		log.Printf("[semgrep] task %s 启动重新扫描失败: %v", id, err)
		semgrepInflight.Delete(id)
		writeErr(w, http.StatusInternalServerError, "启动静态扫描失败，请稍后重试")
		return
	}
	semgrepMarkRescan(id)
	writeJSON(w, 202, map[string]any{"status": pgdb.ScanStatusRunning})
}
