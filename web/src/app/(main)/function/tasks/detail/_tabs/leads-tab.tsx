"use client";

import * as React from "react";

import { AlertTriangleIcon, ChevronRightIcon, RefreshCwIcon, ScanSearchIcon } from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { ScanLead, ScanStatus, TaskLeads } from "@/lib/types";
import { cn } from "@/lib/utils";

import { writeTitle } from "./read-only";

const SEVERITIES: { key: string; label: string }[] = [
  { key: "", label: "全部" },
  { key: "ERROR", label: "错误" },
  { key: "WARNING", label: "警告" },
  { key: "INFO", label: "提示" },
];

/** 连续读取失败几次后停止轮询并转入错误态（退避 1s/2s/3s，共 4 次尝试）。 */
const MAX_POLL_RETRIES = 3;

/** 严重度先后：与后端写 leads.txt 的排序一致，翻页/筛选后顺序不会跳。 */
const SEVERITY_ORDER: Record<string, number> = { ERROR: 0, WARNING: 1, INFO: 2 };

function sevRank(s: string): number {
  return SEVERITY_ORDER[s] ?? 99;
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
}: {
  run?: TaskLeads["run"];
  available: boolean;
  configured: boolean;
  stale: boolean;
  disabled: boolean;
  /** 后端读扫描状态失败：此时 run 为空，必须与「尚未扫描」分开渲染 */
  readError?: string;
}) {
  const status: ScanStatus | "idle" = run?.status ?? "idle";

  if (disabled) {
    return (
      <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
        <Badge variant="outline">已关闭</Badge>
        <span>
          配置里关闭了静态扫描（semgrep.disabled / ARTEX_SEMGREP=off），任务不会再自动扫描，重扫也会被拒绝。
        </span>
      </div>
    );
  }
  if (!configured) {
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
    if (readError) {
      return (
        <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <Badge variant="outline">读取失败</Badge>
          <span className="min-w-0 break-all">
            没能读到扫描状态（{readError}），不代表任务没扫过，也不代表没有线索。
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
          配置的 <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">semgrep</code>{" "}
          可执行文件不可用{run?.detail ? `（${run.detail}）` : ""}
          ，静态线索不可用（不影响 Agent 审计，只是少了这一层线索）。请确认已安装 Semgrep，并指向正确的可执行文件。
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
        {!available && <Badge variant="outline">当前配置的 semgrep 不可用，重扫会失败</Badge>}
      </div>
      <span className="text-muted-foreground text-xs">
        解析 {run?.files ?? 0} 个文件 · 扫描器报错 {run?.errors ?? 0}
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

function LeadRow({ lead }: { lead: ScanLead }) {
  const [open, setOpen] = React.useState(false);
  const hasDetail = Boolean(lead.hint || lead.message);
  return (
    <div className="border-b last:border-b-0">
      <button
        type="button"
        onClick={() => hasDetail && setOpen((o) => !o)}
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
          <span className="truncate">{lead.message || lead.rule}</span>
          <span className="text-muted-foreground truncate font-mono text-xs">
            {lead.path}:{lead.line}
          </span>
        </div>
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
          <div className="text-muted-foreground mb-1 text-xs font-medium">怎么否掉它（扫描器看不到的部分）</div>
          <p className="text-sm whitespace-pre-wrap">
            {lead.hint || "该规则未提供判定提示，按规则名与源码上下文自行判断。"}
          </p>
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
 * 只审了 3 条」变得可见。所以它不提供「隐藏低危」这类开关——筛选只影响当前视图，
 * 计数永远是总数。
 */
export function LeadsTab({ taskId, canWrite = true }: { taskId: string; canWrite?: boolean }) {
  const [data, setData] = React.useState<TaskLeads | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [scanning, setScanning] = React.useState(false);
  const [severity, setSeverity] = React.useState("");
  // 读取失败必须自成一态。此前它和「尚未扫描」共用一条渲染路径，于是一次 500 会
  // 显示成「任务有源码后会自动扫一次」——把故障伪装成功能还没跑。
  const [error, setError] = React.useState<string | null>(null);

  const load = React.useCallback(async () => {
    try {
      const next = await api.taskLeads(taskId);
      setData(next);
      setError(null);
      return next;
    } catch (e) {
      // 保留上一次快照：轮询期间的瞬时失败不该把页面清空。
      setError((e as Error).message || "读取扫描结果失败");
      return null;
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  // 轮询循环的入口。rescan 之后必须能把它重新踢起来，而 setState 拉一次数据
  // 不会顺带安排下一次轮询——所以循环的启动函数要暴露给 onRescan。
  const pollRef = React.useRef<(() => void) | null>(null);

  React.useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    // 连续失败计数：轮询期间一次抖动就终止循环，会让页面永久停在「扫描中」，只有
    // 切走再切回才会恢复。这里按 1s/2s/3s 退避重试，连续 4 次仍失败才停下并报错。
    let failures = 0;

    const tick = async () => {
      const next = await load();
      if (!active) return;
      if (next === null) {
        failures += 1;
        if (failures <= MAX_POLL_RETRIES) {
          timer = setTimeout(tick, 1000 * failures);
        }
        return;
      }
      failures = 0;
      // 只在扫描进行中轮询：扫完就停，避免后台 tab 永久打接口。stale 表示后端已经
      // 不可能还有进程在跑（重启留下的记录），这时继续轮询只是空转。
      if (next.run?.status === "running" && !next.stale) {
        timer = setTimeout(tick, 3000);
      }
    };
    pollRef.current = () => {
      failures = 0;
      void tick();
    };
    void tick();
    return () => {
      active = false;
      pollRef.current = null;
      if (timer) clearTimeout(timer);
    };
  }, [load]);

  const onRescan = React.useCallback(async () => {
    if (!canWrite) return;
    setScanning(true);
    try {
      await api.rescanTaskLeads(taskId);
      toast.success("已开始重新扫描，完成后本页会自动刷新");
      // 稍等一拍再拉：后端已把状态置为 running，轮询会从这次响应接上。
      setTimeout(() => pollRef.current?.(), 800);
    } catch (e) {
      toast.error("重扫失败：" + (e as Error).message);
    } finally {
      setScanning(false);
    }
  }, [canWrite, taskId]);

  const leads = data?.leads ?? [];
  const counts = React.useMemo(() => {
    const c: Record<string, number> = { ERROR: 0, WARNING: 0, INFO: 0 };
    for (const l of leads) c[l.severity] = (c[l.severity] ?? 0) + 1;
    return c;
  }, [leads]);

  const shown = React.useMemo(() => {
    const list = severity ? leads.filter((l) => l.severity === severity) : leads;
    return [...list].sort(
      (a, b) => sevRank(a.severity) - sevRank(b.severity) || a.path.localeCompare(b.path) || a.line - b.line,
    );
  }, [leads, severity]);

  const running = data?.run?.status === "running";
  const stale = Boolean(data?.stale);
  const disabled = Boolean(data?.disabled);
  const configured = Boolean(data?.configured);
  // 真正在跑的扫描才禁用按钮。stale 表示后端已不可能还有进程在跑，必须把重扫入口
  // 还给用户——否则进程崩溃/重启一次，这个任务就永远停在「扫描中」。
  const scanInFlight = running && !stale;
  // 失败/未安装/跳过/扫描中，列表里的线索都来自上一次扫描，必须标出来源。
  const showsOldLeads =
    leads.length > 0 && Boolean(data?.run) && ((data?.run?.status ?? "idle") !== "ok" || disabled || !configured);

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
                  数据流静态扫描（Semgrep）给出的候选点：危险位置 + 疑似可控来源。线索不是漏洞，需逐条回源码确认。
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
          />
          {/* 有旧快照时，读取失败只降级为一条提示：页面不清空，但也不能假装数据是新的。 */}
          {error && data && (
            <p className="mt-2 text-xs text-amber-600 dark:text-amber-400">
              ⚠️ 读取扫描状态失败（{error}），下方是上一次成功读取的结果。
            </p>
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
                <Button size="sm" variant="outline" onClick={() => void pollRef.current?.()}>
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
            <div className="bg-primary/10 flex size-8 shrink-0 items-center justify-center rounded-full">
              <ScanSearchIcon className="text-primary size-4" />
            </div>
            <div className="grid min-w-0 gap-1">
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
            </div>
          </CardContent>
        </Card>
      ) : (
        <Card className="overflow-hidden py-0">
          <CardContent className="px-0">
            {showsOldLeads && (
              <div className="text-muted-foreground border-b border-dashed px-4 py-2 text-xs">
                {data?.run?.status === "running"
                  ? "以下是上一次扫描的线索，本次扫描完成后会整体替换。"
                  : "以下是上一次成功扫描留下的线索；本次没有产生新结果，可能已与当前源码不一致。"}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-1 border-b px-4 py-2">
              {SEVERITIES.map((s) => (
                <Button
                  key={s.key || "all"}
                  size="sm"
                  variant={severity === s.key ? "secondary" : "ghost"}
                  className="h-7 px-2 text-xs"
                  onClick={() => setSeverity(s.key)}
                >
                  {s.label}
                  {s.key ? ` ${counts[s.key] ?? 0}` : ` ${leads.length}`}
                </Button>
              ))}
              <span className="text-muted-foreground ml-auto text-xs">线索不是漏洞，逐条确认前不要计入发现</span>
            </div>
            {shown.map((lead) => (
              <LeadRow key={`${lead.rule}:${lead.path}:${lead.line}`} lead={lead} />
            ))}
            {shown.length === 0 && (
              <p className="text-muted-foreground px-4 py-8 text-center text-sm">该严重度下没有线索。</p>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
