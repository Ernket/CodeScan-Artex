"use client";

import * as React from "react";

import { AlertTriangleIcon, ChevronRightIcon, RefreshCwIcon, ScanSearchIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { ScanLead, ScanLeadDisposition, ScanStatus, TaskLeads } from "@/lib/types";
import { cn } from "@/lib/utils";

import { writeTitle } from "./read-only";

const SEVERITIES: { key: string; label: string }[] = [
  { key: "", label: "全部" },
  { key: "ERROR", label: "错误" },
  { key: "WARNING", label: "警告" },
  { key: "INFO", label: "提示" },
];

type DispositionFilter = "all" | "confirmed" | "refuted" | "unseen";

/** 规范 key：`rule@path:line`；旧后端未返回 key 时按同一格式派生。 */
function leadCanonicalKey(lead: ScanLead): string {
  return lead.key || `${lead.rule}@${lead.path}:${lead.line}`;
}

/** 连续读取失败几次后停止轮询并转入错误态（退避 1s/2s/3s，共 4 次尝试）。 */
const MAX_POLL_RETRIES = 3;

/** 空闲时的低频轮询间隔：外部/自动启动的扫描也能被看到，同时避免频繁打接口。 */
const IDLE_POLL_MS = 12000;

/** 列表默认一次渲染的条数；线索可能多达 400 条，分批渲染避免一次挂载全部行。 */
const PAGE_SIZE = 100;

/**
 * 线索顺序直接使用后端返回顺序：后端按 severity → confidence(HIGH>MEDIUM>LOW>未知)
 * → path(字节序) → line → rule 排序。前端筛选只保留原序，不重新排序，避免两端口径不一致。
 */

/** 格式化扫描时间；空值/非法值返回空串，避免显示 Invalid Date 或裸 UTC 字符串。 */
function fmtRunTime(ts?: string): string {
  if (!ts) return "";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", { hour12: false });
}

/** 拼接 run 的开始/完成时间；两者都缺失时返回空串。 */
function runTimeSummary(run?: TaskLeads["run"]): string {
  if (!run) return "";
  const started = fmtRunTime(run.started_at);
  const finished = fmtRunTime(run.finished_at);
  if (started && finished) return `开始 ${started} · 完成 ${finished}`;
  if (started) return `开始 ${started}`;
  if (finished) return `完成 ${finished}`;
  return "";
}

/**
 * 状态条：把「没扫」「扫不了」「扫了没线索」三种情况分开。
 *
 * 这三者必须长得不一样。混在一起，用户就会把「宿主机没装 semgrep」当成
 * 「这块代码很干净」——这正是扫描类功能最容易给出的错误安全感。
 */
function StatusLine({
  run,
  available,
  configured,
  stale,
  disabled,
  readError,
  fetchError,
  loading,
  hasData,
  hasLeads,
  leadsPath,
}: {
  run?: TaskLeads["run"];
  available: boolean;
  configured: boolean;
  stale: boolean;
  disabled: boolean;
  /** 后端读扫描状态失败：此时 run 为空，必须与「尚未扫描」分开渲染 */
  readError?: string;
  /** 前端读取接口失败（可能已有旧快照，也可能 data 为空） */
  fetchError?: string | null;
  /** 首次读取进行中：data 为空时必须显示「正在读取」而不是「尚未扫描」 */
  loading?: boolean;
  /** 是否已拿到过至少一次接口响应（区分「尚未扫描」与「读取中/读取失败」） */
  hasData?: boolean;
  /** 磁盘上是否已存在线索（run 缺失时用于区分「尚未扫描」与「无扫描记录但磁盘有线索」） */
  hasLeads?: boolean;
  leadsPath?: string;
}) {
  const status: ScanStatus | "idle" = run?.status ?? "idle";

  if (!hasData && loading) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Spinner />
        <span>正在读取扫描状态…</span>
      </div>
    );
  }
  if (!hasData && (fetchError ?? readError)) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Badge variant="outline">读取失败</Badge>
        <span className="min-w-0 break-all">
          没能读到扫描状态（{fetchError ?? readError}），不代表任务没扫过，也不代表没有线索。
        </span>
      </div>
    );
  }
  // 读扫描状态失败（DB 层）优先于「已关闭 / 未启用」展示：故障不能伪装成配置态。
  if (readError && !run) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Badge variant="outline">读取失败</Badge>
        <span className="min-w-0 break-all">
          没能读到扫描状态（{readError}）
          {hasLeads
            ? "；以下为磁盘上已有的线索，来源与时效未知，可能已与当前源码不一致。"
            : "，不代表任务没扫过，也不代表没有线索。"}
        </span>
      </div>
    );
  }
  // 已有成功 run 结果时，不能因为当前 disabled/未配置就遮蔽计数：在结果分支里补充说明。
  if (status !== "ok" && disabled) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Badge variant="outline">已关闭</Badge>
        <span>
          配置里关闭了静态扫描（semgrep.disabled / ARTEX_SEMGREP=off），任务不会再自动扫描，重扫也会被拒绝。
        </span>
      </div>
    );
  }
  if (status !== "ok" && !configured) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Badge variant="outline">未启用</Badge>
        <span className="min-w-0 break-all">
          尚未配置{" "}
          <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">semgrep</code>{" "}
          可执行文件，静态扫描未启用。Semgrep 不随包分发，请先自行安装，再到「系统设置 → 静态扫描线索 ·
          Semgrep」或 config.json 的{" "}
          <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">semgrep.bin</code>
          （或环境变量{" "}
          <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">ARTEX_SEMGREP_BIN</code>
          ）填写可执行文件；配置后新的上传 / 任务启动才会自动扫描。
        </span>
      </div>
    );
  }
  if (status === "idle") {
    // 「读不到状态」和「还没扫」必须分开：前者是故障，后者是正常初始态，混用会让
    // 用户以为"等一会儿就会自动扫"，实际上永远等不到。
    // run 缺失但磁盘已有 leads：旧版本/迁移数据可能没有扫描记录，不能显示成「尚未扫描」。
    if (!run && hasLeads) {
      return (
        <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <Badge variant="outline">无扫描记录</Badge>
          <span className="min-w-0 break-all">
            数据库中没有扫描记录，但磁盘上存在线索清单{leadsPath ? `（${leadsPath}）` : ""}
            ；以下线索来源与时效未知，可能已过期。
          </span>
        </div>
      );
    }
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Badge variant="outline">尚未扫描</Badge>
        <span>任务有源码后会自动扫一次，也可以点右上角「重新扫描」。</span>
      </div>
    );
  }
  if (status === "unavailable") {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <StatusBadge domain="scan" value={status} dot />
        <span className="min-w-0 break-all">
          {run?.detail || "静态扫描当前不可用"}
          {" "}不影响 Agent 审计，只是少了这一层线索。请到「系统设置 → 静态扫描线索 · Semgrep」或
          config.json 检查可执行文件与规则配置。
        </span>
      </div>
    );
  }
  if (status === "failed" || status === "skipped") {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <StatusBadge domain="scan" value={status} dot />
        <span className="min-w-0 break-all">
          {run?.detail || (status === "skipped" ? "该任务没有可扫描的源码树" : "扫描失败")}
        </span>
      </div>
    );
  }
  if (status === "running") {
    // 单独一支：否则会走下面的计数分支，显示成「命中 0 条」——扫描中报 0 是错的。
    if (stale) {
      // 后端只能从 started_at 判断，所以措辞是「可能」：真正还在跑的扫描，重扫会拿到 409。
      return (
        <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <StatusBadge domain="scan" value={status} dot />
          <span>
            上次扫描可能已中断（平台重启会丢弃扫描进程，或者已经远超单次扫描预算）。可以点右上角「重新扫描」重跑。
          </span>
        </div>
      );
    }
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <StatusBadge domain="scan" value={status} dot />
        <span>正在扫描源码（大仓库可能几分钟），完成后本页自动刷新，期间可以先看别的 Tab。</span>
      </div>
    );
  }

  const total = run?.total ?? 0;
  const kept = run?.leads ?? 0;
  return (
    <div className="grid gap-1">
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <StatusBadge domain="scan" value={status} dot />
        <span>
          命中 <span className="text-foreground font-medium">{total}</span> 条
          {kept < total && <span className="text-amber-600 dark:text-amber-400">（文件只保留前 {kept} 条）</span>}
        </span>
        {!available && configured && !disabled && (
          <Badge variant="outline">当前配置的 semgrep 不可用，重扫会失败</Badge>
        )}
        {disabled && <Badge variant="outline">静态扫描已在配置中关闭，以下为历史结果，重扫会被拒绝</Badge>}
        {!configured && !disabled && <Badge variant="outline">尚未配置 semgrep 可执行文件，以下为历史结果，不会自动扫描</Badge>}
      </div>
      <span className="text-muted-foreground text-xs">
        {typeof run?.files === "number" && run.files >= 0 ? `解析 ${run.files} 个文件` : "文件数未提供"}
        {" · "}扫描器报错 {run?.errors ?? 0}
        {run?.engine_version ? ` · semgrep ${run.engine_version}` : ""}
        {run?.rules_hash ? ` · 规则 ${run.rules_hash}` : ""}
      </span>
      {/* 覆盖面告警（仓库自带 .semgrepignore / .gitignore）。必须紧贴计数显示：
          「命中 0 条」在没有任何提示时读起来就是「这块代码没问题」。 */}
      {run?.detail && (
        <span className="text-xs text-amber-600 dark:text-amber-400">⚠️ {run.detail}</span>
      )}
    </div>
  );
}

function DispositionBadge({ disposition }: { disposition?: ScanLeadDisposition }) {
  if (!disposition) {
    return (
      <Badge variant="outline" className="text-muted-foreground shrink-0 text-[11px]">
        未处置
      </Badge>
    );
  }
  if (disposition.status === "confirmed") {
    return (
      <Badge
        variant="outline"
        className="shrink-0 border-emerald-500/40 text-[11px] text-emerald-600 dark:text-emerald-400"
        title={disposition.finding_id ? `已登记为漏洞 #${disposition.finding_id}` : undefined}
      >
        已确认
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className="text-muted-foreground shrink-0 text-[11px]">
      已否定
    </Badge>
  );
}

function LeadRow({
  lead,
  disposition,
  open,
  onToggle,
}: {
  lead: ScanLead;
  disposition?: ScanLeadDisposition;
  open: boolean;
  onToggle: () => void;
}) {
  const hasDetail = Boolean(lead.hint) || Boolean(lead.message);
  return (
    <div className="border-b last:border-b-0">
      <button
        type="button"
        onClick={() => hasDetail && onToggle()}
        aria-expanded={hasDetail ? open : undefined}
        className={cn("flex w-full items-center gap-3 px-4 py-2.5 text-left text-sm", hasDetail && "hover:bg-accent/40")}
      >
        <ChevronRightIcon
          className={cn(
            "text-muted-foreground size-4 shrink-0 transition-transform",
            !hasDetail && "opacity-0",
            open && "rotate-90",
          )}
        />
        <StatusBadge domain="lead" value={lead.severity} dot />
        <code className="text-muted-foreground hidden shrink-0 font-mono text-xs sm:inline">{lead.rule}</code>
        <div className="flex min-w-0 flex-1 flex-col gap-0.5">
          <span className="truncate">{lead.message ? lead.message : lead.rule}</span>
          <span className="text-muted-foreground truncate font-mono text-xs">
            {lead.path}:{lead.line}
          </span>
        </div>
        <DispositionBadge disposition={disposition} />
        {lead.sink && (
          <Badge variant="outline" className="hidden shrink-0 md:inline-flex">
            {lead.sink}
          </Badge>
        )}
        {lead.confidence && (
          <span className="text-muted-foreground hidden shrink-0 text-xs lg:inline">置信 {lead.confidence}</span>
        )}
      </button>
      {open && (
        <div className="bg-muted/30 px-4 pb-3 pl-11">
          <div className="mb-2 flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-muted-foreground font-medium">规则</span>
            <code className="bg-background rounded px-1.5 py-0.5 font-mono break-all select-all">{lead.rule}</code>
          </div>
          {lead.message && (
            <div className="mb-2">
              <div className="text-muted-foreground mb-1 text-xs font-medium">扫描器命中说明</div>
              <p className="text-sm break-words whitespace-pre-wrap">{lead.message}</p>
            </div>
          )}
          {lead.hint && (
            <div>
              <div className="text-muted-foreground mb-1 text-xs font-medium">怎么否掉它（扫描器看不到的部分）</div>
              <p className="text-sm break-words whitespace-pre-wrap">{lead.hint}</p>
            </div>
          )}
          {!lead.hint && (
            <p className="text-muted-foreground text-xs">该规则未提供判定提示，按规则名与源码上下文自行判断。</p>
          )}
          <p className="text-muted-foreground mt-2 text-xs">
            这是线索不是漏洞：必须 Read 到{" "}
            <code className="font-mono">
              {lead.path}:{lead.line}
            </code>{" "}
            确认参数是否真的可控。
          </p>
        </div>
      )}
    </div>
  );
}

/**
 * 静态扫描线索（Semgrep）。
 *
 * 这一页存在的意义只有一条：把 Agent 看到的那份 leads.txt 可视化，让「扫出 37 条、
 * 只审了 3 条」变得可见。所以它不提供「隐藏低危」这类开关——筛选只影响当前视图；
 * 计数按已加载的线索清单统计，若清单被截断（run.total > leads.length），筛选行会单独
 * 标注命中总数。
 */
type LeadsLoadResult =
  | { status: "ok"; data: TaskLeads }
  | { status: "error" }
  | { status: "superseded" };

export function LeadsTab({ taskId, canWrite = true }: { taskId: string; canWrite?: boolean }) {
  const [data, setData] = React.useState<TaskLeads | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [scanning, setScanning] = React.useState(false);
  const [severity, setSeverity] = React.useState("");
  const [dispositionFilter, setDispositionFilter] = React.useState<DispositionFilter>("all");
  const [query, setQuery] = React.useState("");
  const [visibleCount, setVisibleCount] = React.useState(PAGE_SIZE);
  // 展开态提升到父组件：切换严重度/搜索条件时行会卸载，局部 state 会丢。
  const [openKeys, setOpenKeys] = React.useState<Set<string>>(() => new Set());
  // 读取失败必须自成一态。此前它和「尚未扫描」共用一条渲染路径，于是一次 500 会
  // 显示成「任务有源码后会自动扫一次」——把故障伪装成功能还没跑。
  const [error, setError] = React.useState<string | null>(null);
  // 轮询连续失败后放弃自动重试；此时允许手动重试或重新扫描。
  const [pollFailed, setPollFailed] = React.useState(false);

  // 防止切任务后旧请求的响应写回新任务。
  const taskIdRef = React.useRef(taskId);
  // 递增请求序号：每次 load 取新号，过期响应直接丢弃，避免旧 tick 覆盖新数据或清掉新 timer。
  const seqRef = React.useRef(0);

  const load = React.useCallback(async (): Promise<LeadsLoadResult> => {
    const seq = ++seqRef.current;
    try {
      const next = await api.taskLeads(taskId);
      if (taskIdRef.current !== taskId || seq !== seqRef.current) return { status: "superseded" };
      setData(next);
      setError(null);
      setPollFailed(false);
      return { status: "ok", data: next };
    } catch (e) {
      if (taskIdRef.current !== taskId || seq !== seqRef.current) return { status: "superseded" };
      // 保留上一次快照：轮询期间的瞬时失败不该把页面清空。
      setError((e as Error).message || "读取扫描结果失败");
      return { status: "error" };
    } finally {
      if (taskIdRef.current === taskId && seq === seqRef.current) setLoading(false);
    }
  }, [taskId]);

  // 任务切换时防御性重置（即使父组件忘记传 key 也不会串任务数据）。
  React.useEffect(() => {
    if (taskIdRef.current === taskId) return;
    taskIdRef.current = taskId;
    seqRef.current += 1; // 使切任务前发出的请求全部失效
    setData(null);
    setError(null);
    setPollFailed(false);
    setSeverity("");
    setDispositionFilter("all");
    setQuery("");
    setVisibleCount(PAGE_SIZE);
    setOpenKeys(new Set());
    setScanning(false);
    setLoading(true);
  }, [taskId]);

  // 轮询循环的入口。rescan 之后必须能把它重新踢起来，而 setState 拉一次数据
  // 不会顺带安排下一次轮询——所以循环的启动函数要暴露给 onRescan。
  const pollRef = React.useRef<{
    retry: () => void;
    /** next=null 表示 POST 已受理但首次状态读取失败/未知：先轮询重试，不要停在这里。 */
    resume: (next: TaskLeads | null) => void;
  } | null>(null);

  React.useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // 连续失败计数：轮询期间一次抖动就终止循环，会让页面永久停在「扫描中」，只有
    // 切走再切回才会恢复。这里按 1s/2s/3s 退避重试，连续 4 次仍失败才停下并报错。
    let failures = 0;

    function clearTimer() {
      if (timer) {
        clearTimeout(timer);
        timer = undefined;
      }
    }

    function schedule(delayMs: number) {
      clearTimer();
      if (!active) return;
      timer = setTimeout(tick, delayMs);
    }

    function scheduleFromState(next: TaskLeads) {
      // 扫描进行中：高频轮询；stale 表示后端已不可能还有进程在跑（重启留下的记录），
      // 此时不能继续高频空转。
      if (next.run?.status === "running" && !next.stale) {
        schedule(3000);
        return;
      }
      // 空闲但已启用：低频轮询，保证外部/自动启动的扫描也能被看到。
      // 已关闭、未配置或配置无效时不再轮询，避免无意义的接口请求。
      if (!next.disabled && Boolean(next.configured) && !next.config_error) {
        schedule(IDLE_POLL_MS);
        return;
      }
      clearTimer();
    }

    async function tick() {
      const res = await load();
      if (!active) return;
      // 被更新的请求取代：由新请求负责后续调度，旧 tick 不能清掉新 timer。
      if (res.status === "superseded") return;
      if (res.status === "error") {
        failures += 1;
        if (failures <= MAX_POLL_RETRIES) {
          schedule(1000 * failures);
        } else {
          // 放弃自动轮询：让界面给出重试/重扫入口，而不是永久卡在旧快照上。
          clearTimer();
          setPollFailed(true);
        }
        return;
      }
      failures = 0;
      scheduleFromState(res.data);
    }
    pollRef.current = {
      retry: () => {
        failures = 0;
        clearTimer();
        void tick();
      },
      resume: (next) => {
        failures = 0;
        if (!active) return;
        if (next === null) {
          // POST 已受理但首次 load 失败/状态未知：按退避重试继续拉状态。
          schedule(1000);
          return;
        }
        scheduleFromState(next);
      },
    };
    // 页面重新可见时立即刷新一次（后台 tab 的定时器可能被浏览器节流）。
    const onVisibilityChange = () => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        pollRef.current?.retry();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    void tick();
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      pollRef.current = null;
      clearTimer();
    };
  }, [load]);

  const retry = React.useCallback(() => {
    setPollFailed(false);
    if (!data) setLoading(true);
    pollRef.current?.retry();
  }, [data]);

  const onRescan = React.useCallback(async () => {
    if (!canWrite) return;
    setScanning(true);
    try {
      await api.rescanTaskLeads(taskId);
      toast.success("已开始重新扫描，完成后本页会自动刷新");
      // 只有 POST 成功后才清 pollFailed。POST 返回后后端已把状态置为 running：
      // 无论首次 load 成败都要进入轮询/退避重试，不能停在「已触发但无人跟进」。
      setPollFailed(false);
      const res = await load();
      if (res.status === "superseded") {
        pollRef.current?.resume(null);
      } else {
        pollRef.current?.resume(res.status === "ok" ? res.data : null);
      }
    } catch (e) {
      toast.error("重扫失败：" + (e as Error).message);
      // 409（已有扫描在跑/未配置/已关闭）、429（冷却）或网络错误后重新读取真实状态：
      // 确实 running 就恢复轮询；读不到则保留可重试入口（pollFailed），避免出现
      // 「按钮永久禁用但没有任何轮询」的假扫描态。
      const res = await load();
      if (res.status === "ok") {
        setPollFailed(false);
        pollRef.current?.resume(res.data);
      } else {
        setPollFailed(true);
      }
    } finally {
      setScanning(false);
    }
  }, [canWrite, taskId, load]);

  const leads = data?.leads ?? [];
  const counts = React.useMemo(() => {
    const c: Record<string, number> = { ERROR: 0, WARNING: 0, INFO: 0 };
    for (const l of leads) c[l.severity] = (c[l.severity] ?? 0) + 1;
    return c;
  }, [leads]);

  // 处置台账按规范 key（rule@path:line）索引；旧后端缺省时回退到前端派生 key。
  const dispositionMap = React.useMemo(() => {
    const map = new Map<string, ScanLeadDisposition>();
    for (const d of data?.dispositions ?? []) map.set(d.key, d);
    return map;
  }, [data?.dispositions]);
  const stats = data?.stats;

  // 后端返回顺序即最终顺序；筛选/搜索只保留原序，不重新排序。
  const keyedLeads = React.useMemo(
    () =>
      leads.map((lead, idx) => ({
        lead,
        key: `${lead.rule}|${lead.path}|${lead.line}|${idx}`,
        canonical: leadCanonicalKey(lead),
      })),
    [leads],
  );
  const normalizedQuery = query.trim().toLowerCase();
  const shown = React.useMemo(() => {
    let list = keyedLeads;
    if (severity) list = list.filter((item) => item.lead.severity === severity);
    if (dispositionFilter !== "all") {
      list = list.filter(({ canonical }) => {
        const status = dispositionMap.get(canonical)?.status;
        if (dispositionFilter === "unseen") return !status;
        return status === dispositionFilter;
      });
    }
    if (normalizedQuery) {
      list = list.filter(({ lead }) =>
        `${lead.rule} ${lead.path} ${lead.message ?? ""}`.toLowerCase().includes(normalizedQuery),
      );
    }
    return list;
  }, [keyedLeads, severity, dispositionFilter, dispositionMap, normalizedQuery]);
  const visibleShown = shown.slice(0, visibleCount);
  const runTotal = data?.run?.total ?? 0;
  const countsTruncated = Boolean(data?.run) && runTotal > leads.length;

  React.useEffect(() => {
    setVisibleCount(PAGE_SIZE);
  }, [severity, dispositionFilter, query, taskId]);

  const toggleLead = React.useCallback((key: string) => {
    setOpenKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const running = data?.run?.status === "running";
  const stale = Boolean(data?.stale);
  const disabled = Boolean(data?.disabled);
  const configured = Boolean(data?.configured);
  // 真正在跑的扫描才禁用按钮。stale 表示后端已不可能还有进程在跑，必须把重扫入口
  // 还给用户——否则进程崩溃/重启一次，这个任务就永远停在「扫描中」。
  // 轮询已放弃时也把入口还给用户：失败态下允许重新读取或重扫（后端真在跑会返回 409）。
  const scanInFlight = running && !stale && !pollFailed;
  const hasRun = Boolean(data?.run);
  // 失败/未安装/跳过/扫描中/配置变化/无扫描记录，列表里的线索都来自磁盘旧结果，必须标出来源。
  const showsOldLeads =
    leads.length > 0 && (!hasRun || (data?.run?.status ?? "idle") !== "ok" || disabled || !configured);
  const oldLeadsNotice = !showsOldLeads
    ? ""
    : !hasRun
      ? data?.run_error
        ? "读取扫描记录失败；以下为磁盘上的线索，来源与时效未知，可能已与当前源码不一致。"
        : "数据库中没有扫描记录；以下是磁盘上已有的线索清单，来源与时效未知，可能已与当前源码不一致。"
      : disabled
        ? "静态扫描已在配置中关闭；以下是之前扫描留下的线索，可能已与当前源码不一致。"
        : !configured
          ? "尚未配置 semgrep 可执行文件，静态扫描未启用；以下是之前扫描留下的线索，可能已与当前源码不一致。"
          : data?.run?.status === "running" && stale
            ? "上次扫描可能已中断；以下是之前扫描留下的线索，可能已与当前源码不一致，可点右上角「重新扫描」重跑。"
            : data?.run?.status === "running"
              ? "以下是上一次扫描的线索，本次扫描完成后会整体替换。"
              : "以下是上一次成功扫描留下的线索；本次没有产生新结果，可能已与当前源码不一致。";
  // 线索读取失败：后端显式给出 leads_error，或扫描记录显示命中 >0 但清单为空（文件缺失）。
  // 与后端一致，不限 run.status=="ok"（失败重扫后 leads.txt 缺失同样要报出来）。
  // 这两种情况绝不能渲染成「扫描已完成，没有命中任何规则」。
  const leadsReadFailed =
    Boolean(data?.leads_error) || (Boolean(data?.run) && (data?.run?.total ?? 0) > 0 && leads.length === 0);
  const runTimes = runTimeSummary(data?.run);

  return (
    <div className="flex flex-col gap-4">
      <Card className="gap-2">
        <CardHeader className="gap-1">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <div className="bg-primary/10 flex size-8 shrink-0 items-center justify-center rounded-lg">
                <ScanSearchIcon className="text-primary size-4" />
              </div>
              <div className="flex flex-col">
                <CardTitle className="text-sm">静态扫描线索</CardTitle>
                <CardDescription className="text-xs">
                  数据流静态扫描（Semgrep）给出的候选点：危险位置 + 疑似可控来源。线索不是漏洞，需逐条回源码确认；验证成立后由 Agent 在 report_finding 时填写 source_lead（rule@path:line），漏洞详情与任务发现中会展示来源线索用于回溯。
                </CardDescription>
              </div>
            </div>
            <Button
              size="sm"
              variant="outline"
              onClick={() => void onRescan()}
              disabled={!canWrite || scanning || scanInFlight || disabled || !configured}
              title={
                disabled
                  ? "静态扫描已在配置中关闭"
                  : !configured
                    ? "请先在系统设置或 config.json 中配置 semgrep 可执行文件"
                    : writeTitle(canWrite, "重新扫描源码")
              }
            >
              {scanning || scanInFlight ? <Spinner data-icon="inline-start" /> : <RefreshCwIcon data-icon="inline-start" />}
              {scanInFlight ? "扫描中" : "重新扫描"}
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          <StatusLine
            run={data?.run}
            available={data?.available ?? false}
            configured={data ? configured : true}
            stale={stale}
            disabled={disabled}
            readError={data?.run_error}
            fetchError={error}
            loading={loading}
            hasData={Boolean(data)}
            hasLeads={leads.length > 0}
            leadsPath={data?.leads_path}
          />
          {runTimes && <p className="text-muted-foreground mt-1 text-xs">扫描时间：{runTimes}</p>}
          {/* 静态扫描配置无效：独立错误提示，不遮蔽磁盘上已有的线索。 */}
          {data?.config_error && (
            <div className="border-destructive/40 bg-destructive/5 text-destructive mt-2 flex items-start gap-2 rounded-md border px-3 py-2 text-xs">
              <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
              <span className="min-w-0 break-all">
                静态扫描配置无效：{data.config_error}
                {" "}请到「系统设置 → 静态扫描线索 · Semgrep」或 config.json 修正规则目录 / 可执行文件后重新扫描。
                {leads.length > 0 ? "下方为磁盘上已有的线索。" : ""}
              </span>
            </div>
          )}
          {/* 规则集已变更：当前线索来自旧规则，提示可能过期。 */}
          {data?.rules_stale && (
            <div className="mt-2 flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
              <span>规则集已变更，以下线索可能过期，建议重新扫描。</span>
            </div>
          )}
          {/* 处置台账读取失败：处置徽标可能不完整，不能静默当作「未处置」。 */}
          {data?.dispositions_error && (
            <div className="mt-2 flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
              <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
              <span className="min-w-0 break-all">
                读取线索处置状态失败：{data.dispositions_error}；以下线索的处置标记可能不完整。
              </span>
            </div>
          )}
          {stats && (
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
              <Badge variant="outline">已处置 {stats.disposed}</Badge>
              <Badge variant="outline">未处置 ERROR {stats.unseen_error}</Badge>
              <Badge variant="outline">未处置 WARNING {stats.unseen_warning}</Badge>
              <Badge variant="outline">未处置 INFO {stats.unseen_info}</Badge>
            </div>
          )}
          {/* 有旧快照时，读取失败只降级为一条提示：页面不清空，但也不能假装数据是新的。 */}
          {error && data && (
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-amber-600 dark:text-amber-400">
              <span className="min-w-0 break-all">
                ⚠️ 读取扫描状态失败（{error}），下方是上一次成功读取的结果。
                {pollFailed ? "自动重试已停止，可点右侧重试或重新扫描。" : ""}
              </span>
              <Button size="sm" variant="outline" className="h-6 px-2 text-xs" onClick={retry}>
                <RefreshCwIcon data-icon="inline-start" />
                重试
              </Button>
            </div>
          )}
        </CardContent>
      </Card>

      {loading && !data ? (
        <Card size="sm">
          <CardContent className="text-muted-foreground flex items-center gap-2 py-6 text-sm">
            <Spinner /> 正在读取扫描结果…
          </CardContent>
        </Card>
      ) : !data && error ? (
        <Card className="border-dashed" size="sm">
          <CardContent className="flex items-start gap-3 py-5">
            <div className="bg-destructive/10 flex size-8 shrink-0 items-center justify-center rounded-full">
              <AlertTriangleIcon className="text-destructive size-4" />
            </div>
            <div className="grid min-w-0 gap-1">
              <p className="text-sm font-medium">读取扫描结果失败</p>
              <p className="text-muted-foreground text-xs break-all">
                {error}。这不代表任务没有扫描，也不代表没有线索——只是这一页没能拿到结果。
              </p>
              <div>
                <Button size="sm" variant="outline" onClick={retry}>
                  <RefreshCwIcon data-icon="inline-start" />
                  重试
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      ) : leads.length === 0 ? (
        <Card className="border-dashed" size="sm">
          <CardContent className="flex items-start gap-3 py-5">
            <div
              className={cn(
                "flex size-8 shrink-0 items-center justify-center rounded-full",
                leadsReadFailed ? "bg-destructive/10" : "bg-primary/10",
              )}
            >
              {leadsReadFailed ? (
                <AlertTriangleIcon className="text-destructive size-4" />
              ) : (
                <ScanSearchIcon className="text-primary size-4" />
              )}
            </div>
            <div className="grid min-w-0 gap-1">
              {leadsReadFailed ? (
                <>
                  <p className="text-sm font-medium">读取线索失败 / 线索文件缺失</p>
                  <p className="text-muted-foreground text-xs break-all">
                    {data?.leads_error ??
                      `扫描记录显示命中 ${data?.run?.total ?? 0} 条，但线索文件（${data?.leads_path ?? "leads.txt"}）缺失或无法读取。`}
                  </p>
                  {data?.run?.detail && (
                    <p className="text-xs text-amber-600 dark:text-amber-400">⚠️ {data.run.detail}</p>
                  )}
                  <p className="text-muted-foreground text-xs">
                    {(data?.run?.total ?? 0) > 0
                      ? `这不等于「没有命中」：扫描记录显示命中 ${data?.run?.total ?? 0} 条，只是这一页没能读到线索清单。`
                      : "这不代表没有线索：只是这一页没能读到线索清单。"}
                  </p>
                  <div>
                    <Button size="sm" variant="outline" onClick={retry}>
                      <RefreshCwIcon data-icon="inline-start" />
                      重新读取
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <p className="text-sm font-medium">
                    {data?.run?.status === "ok"
                      ? data.run.detail
                        ? "扫描已完成，但扫描面可能不完整"
                        : "扫描已完成，没有命中任何规则"
                      : "没有可展示的线索"}
                  </p>
                  {data?.run?.detail && (
                    <p className="text-xs text-amber-600 dark:text-amber-400">⚠️ {data.run.detail}</p>
                  )}
                  <p className="text-muted-foreground text-xs">
                    「没有线索」不等于「没有漏洞」：规则只覆盖注入、反序列化、凭证这类有固定形态的问题，越权与业务逻辑只能靠
                    Agent 读代码判断。
                    {data?.leads_path ? `原始清单在 ${data.leads_path}（Agent 也读这一份）。` : ""}
                  </p>
                </>
              )}
            </div>
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden py-0">
          <CardContent className="px-0">
            {showsOldLeads && (
              <div className="text-muted-foreground border-b border-dashed px-4 py-2 text-xs">{oldLeadsNotice}</div>
            )}
            <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2">
              <div className="flex flex-wrap items-center gap-1">
                {SEVERITIES.map((s) => (
                  <Button
                    key={s.key || "all"}
                    size="sm"
                    variant={severity === s.key ? "secondary" : "ghost"}
                    className="h-7 px-2 text-xs"
                    title={s.key ? "按已加载线索统计" : undefined}
                    onClick={() => setSeverity(s.key)}
                  >
                    {s.label}
                    {s.key ? ` ${counts[s.key] ?? 0}` : ` ${leads.length}`}
                  </Button>
                ))}
              </div>
              <Input
                aria-label="搜索规则或路径"
                placeholder="搜索规则 / 路径"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="h-7 w-44 text-xs"
              />
              <Select
                value={dispositionFilter}
                onValueChange={(v) => setDispositionFilter(v as DispositionFilter)}
              >
                <SelectTrigger size="sm" className="h-7 w-28 text-xs" aria-label="按处置状态筛选">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部处置</SelectItem>
                  <SelectItem value="confirmed">已确认</SelectItem>
                  <SelectItem value="refuted">已否定</SelectItem>
                  <SelectItem value="unseen">未处置</SelectItem>
                </SelectContent>
              </Select>
              <span className="text-muted-foreground ml-auto text-xs">
                {countsTruncated
                  ? `已加载 ${leads.length} 条 / 命中总数 ${runTotal} 条（清单已截断，仅保留前 ${leads.length} 条）`
                  : `已加载 ${leads.length} 条`}
                {" · "}线索不是漏洞，逐条确认前不要计入发现
              </span>
            </div>
            {visibleShown.map(({ lead, key, canonical }) => (
              <LeadRow
                key={key}
                lead={lead}
                disposition={dispositionMap.get(canonical)}
                open={openKeys.has(key)}
                onToggle={() => toggleLead(key)}
              />
            ))}
            {shown.length === 0 && (
              <p className="text-muted-foreground px-4 py-8 text-center text-sm">
                {normalizedQuery
                  ? "没有匹配搜索条件的线索。"
                  : dispositionFilter !== "all"
                    ? "该处置状态下没有线索。"
                    : "该严重度下没有线索。"}
              </p>
            )}
            {shown.length > visibleShown.length && (
              <div className="border-t px-4 py-3 text-center">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setVisibleCount((n) => n + PAGE_SIZE)}
                >
                  显示更多（剩余 {shown.length - visibleShown.length} 条）
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
