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

// semgrepLeadsReusable reports whether the last completed scan still describes this
// task's source with the rules compiled into this binary.
//
// The default web flow scans twice otherwise: attachUploadToTask scans as soon as the
// source lands (so the tab has content before the user clicks 开启), and launchTask scans
// again when it does. On a small repository both complete in seconds and the second run
// re-parses the whole tree for an identical answer.
//
// The condition is deliberately conservative — status ok, rules hash equal to the
// embedded packs, and leads.txt still present — because a wrong "yes" means the agent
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
	want := semgrep.RulesHash()
	if want == "" {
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
	cfg := config.SemgrepSettings()
	if cfg.Disabled {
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

	// 可用性探测，不取路径。Run 内部自己走 ResolveRunner，必须拿到**配置里的** bin：
	// 内置运行时是「解释器 + -P -c 引导脚本 + ARTEX_SEMGREP_SITE」，而把一条已解析的
	// 可执行路径当作 Bin 传回去，ResolveRunner 会把它当普通 semgrep 二进制，启动参数
	// 全部丢失 → `python.exe scan ...` → 退出码 2。见 semgrep.Available 的注释。
	if rerr := semgrep.Available(cfg.Bin); rerr != nil {
		// 这是配置状态，不是错误：宿主机没装 semgrep 时平台行为与接入前完全一致。
		log.Printf("[semgrep] task %s 跳过扫描：%v", taskIDStr, rerr)
		record(pgdb.ScanStatusUnavailable, rerr.Error(), nil)
		return
	}

	cacheDir := s.semgrepCacheDir()
	rulesDir, rulesHash, perr := semgrep.PrepareRules(cacheDir)
	if perr != nil {
		log.Printf("[semgrep] task %s 释放规则包失败: %v", taskIDStr, perr)
		record(pgdb.ScanStatusFailed, "规则包解压失败: "+perr.Error(), nil)
		patchIndexFailure("规则包解压失败: " + perr.Error())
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
		// 原样透传配置值（空 = 内置运行时 → PATH）。不要在这里放已解析的路径。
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
	// Available reports whether a semgrep binary is resolvable right now. The UI uses
	// it to turn "scan failed" into an actionable hint (install it) instead of a mute
	// red badge.
	Available bool `json:"available"`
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

// semgrepProbeTTL bounds how stale the cached availability/settings pair can be.
//
// The 扫描线索 tab polls GET /leads every 3s while a scan runs. Computing that answer
// from scratch means config.Load() (an os.ReadFile of the config file) plus
// semgrep.Available() (os.Executable, a few Stats and a LookPath) per request, per open
// tab. Ten seconds is short enough that flipping semgrep.disabled off still takes effect
// before a user can complain, and the rescan endpoint reads the settings fresh, so the
// only thing this delays is a status badge.
const semgrepProbeTTL = 10 * time.Second

var semgrepProbe struct {
	mu        sync.Mutex
	at        time.Time
	cfg       config.Semgrep
	available bool
}

// semgrepProbeCached returns the settings plus whether an engine is resolvable, reusing
// a recent answer. The executable path itself is intentionally not returned: the DTO has
// no use for it, and echoing an absolute host path to the browser is a gratuitous leak.
func semgrepProbeCached() (config.Semgrep, bool) {
	semgrepProbe.mu.Lock()
	defer semgrepProbe.mu.Unlock()
	if !semgrepProbe.at.IsZero() && time.Since(semgrepProbe.at) < semgrepProbeTTL {
		return semgrepProbe.cfg, semgrepProbe.available
	}
	cfg := config.SemgrepSettings()
	rerr := semgrep.Available(cfg.Bin)
	semgrepProbe.cfg, semgrepProbe.available = cfg, rerr == nil
	semgrepProbe.at = time.Now()
	return semgrepProbe.cfg, semgrepProbe.available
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
	cfg, available := semgrepProbeCached()
	dto := taskLeadsDTO{Engine: "semgrep", Leads: []semgrep.Lead{}, Disabled: cfg.Disabled, Available: available}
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
	cfg := config.SemgrepSettings()
	if cfg.Disabled {
		writeErr(w, 409, "静态扫描已在配置中关闭（semgrep.disabled / ARTEX_SEMGREP=off）")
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
