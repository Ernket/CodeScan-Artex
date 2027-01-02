"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon } from "lucide-react";
import { toast } from "sonner";

import { PacketCoverageBadge } from "@/components/finding-packet-coverage-badge";
import { PermissionBadge } from "@/components/permission-badge";
import { StatusBadge } from "@/components/status-badge";
import { FindingVersionImpact } from "@/components/source-history";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { api } from "@/lib/api";
import { useStoredSortPreference } from "@/lib/sort-preference";
import { fixedVersionSuffix, statusMeta } from "@/lib/status";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { writeTitle } from "./read-only";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return "未分类";
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function Row({
  f,
  contextTaskId,
  onStatus,
  canWrite = true,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
  /** 部门访客只读：不能改漏洞状态，状态列退化为只读徽标。 */
  canWrite?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <div className="border-b last:border-b-0">
      <div className="flex w-full items-center gap-3 px-4 py-3 text-sm hover:bg-accent/40">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          className="flex min-w-0 flex-1 items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 items-center gap-2">
              <span className="truncate font-medium">{findingLabel(f)}</span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  来源 #{f.source_task_id} · 只读
                </Badge>
              )}
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
            <div className="flex flex-wrap items-center gap-1.5">
              {/* 所需权限与全局「发现」同源：取自漏洞锚定的接口资产，未判定时显示「—」，
                  不默认成「公开」。title 里带上接口，悬停可确认是哪个接口。 */}
              <span
                className="inline-flex shrink-0 items-center gap-1"
                title={f.interface ? `接口：${f.interface}` : "该漏洞未锚定接口资产"}
              >
                <span className="text-[11px] text-muted-foreground">所需权限</span>
                <PermissionBadge permission={f.permission} emptyText="—" />
              </span>
              <PacketCoverageBadge coverage={f.packet_coverage} />
            </div>
          </div>
        </button>
        {f.assets && f.assets.length > 0 && (
          <div className="hidden shrink-0 flex-wrap justify-end gap-1 sm:flex">
            {f.assets.slice(0, 2).map((a) => (
              <code
                key={a.id}
                className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                title={`${a.type} · ${a.label}`}
              >
                {a.label}
              </code>
            ))}
            {f.assets.length > 2 && <span className="text-xs text-muted-foreground">+{f.assets.length - 2}</span>}
          </div>
        )}
        {f.finding_id && !f.inherited && canWrite ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger
              size="sm"
              className="h-auto min-h-7 w-32 shrink-0 border-none px-1 py-1 shadow-none focus-visible:ring-0"
              title={writeTitle(canWrite, "修改漏洞状态")}
            >
              <span className="flex min-w-0 flex-col items-start gap-0.5">
                <StatusBadge domain="finding" value={f.status} dot />
                {fixedVersionSuffix(f) ? (
                  <span
                    className="max-w-full truncate text-[10px] leading-none font-medium text-emerald-700 dark:text-emerald-400"
                    title={`已修复于${fixedVersionSuffix(f)}`}
                  >
                    {fixedVersionSuffix(f)}
                  </span>
                ) : null}
              </span>
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {statusMeta("finding", st).label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          <span className="flex min-w-0 flex-col items-start gap-0.5">
            <StatusBadge domain="finding" value={f.status} dot />
            {fixedVersionSuffix(f) ? (
              <span
                className="max-w-full truncate text-[10px] leading-none font-medium text-emerald-700 dark:text-emerald-400"
                title={`已修复于${fixedVersionSuffix(f)}`}
              >
                {fixedVersionSuffix(f)}
              </span>
            ) : null}
          </span>
        )}
        <span className="hidden shrink-0 text-xs text-muted-foreground md:block">
          {new Date(f.ts).toLocaleString("zh-CN")}
        </span>
        {f.finding_id && (
          <Link
            href={
              f.inherited
                ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                : `/function/findings/detail?id=${f.finding_id}`
            }
            className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 text-xs"
            title="查看漏洞详情"
          >
            详情
            <ArrowUpRightIcon className="size-3" />
          </Link>
        )}
      </div>
      {open && (
        <div className="bg-muted/30 px-4 pb-4 pl-11">
          <div className="mb-1 text-xs font-medium text-muted-foreground">证据 / 代码位置</div>
          <pre className="overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
            {f.evidence}
          </pre>
          {(f.source_lead || f.source_rule_id) && (
            <div className="mt-3 flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-muted-foreground font-medium">来源线索</span>
              <code className="rounded bg-background px-1.5 py-0.5 font-mono break-all">
                {f.source_lead || f.source_rule_id}
              </code>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId, canWrite = true, range = false, notStarted = false }: { taskId: string; canWrite?: boolean; range?: boolean; notStarted?: boolean }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  React.useEffect(() => {
    let active = true;
    const load = () => {
      api
        .findings(taskId)
        .then((fs) => {
          if (active) setFindings(fs);
        })
        .catch(() => {
          // Keep the last successful snapshot during transient refresh failures.
        });
    };
    load();
    const t = setInterval(load, 3000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [taskId]);

  const onStatus = React.useCallback(
    async (f: Finding, next: FindingStatus) => {
      if (!canWrite) return;
      if (f.inherited || !f.finding_id || next === f.status) return;
      const prev = f.status;
      setFindings((cur) =>
        cur.map((x) =>
          x.id === f.id
            ? {
                ...x,
                status: next,
                fixed_version_label: next === "fixed" ? x.fixed_version_label : "",
                fixed_version_id: next === "fixed" ? x.fixed_version_id : undefined,
              }
            : x,
        ),
      );
      try {
        await api.setFindingStatus(f.finding_id, next);
        toast.success(`已标记为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [canWrite],
  );

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  if (range) {
    const scoped = items.filter((finding) => !finding.inherited && finding.history_impact?.mode === "change_range");
    const openCount = scoped.filter((finding) => finding.history_impact?.period_status === "open").length;
    const fixedCount = scoped.filter((finding) => finding.history_impact?.period_status === "fixed").length;
    return (
      <section className="grid gap-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">区间发现</h2>
          <div className="flex flex-wrap items-center gap-1.5">
            {openCount > 0 && <Badge variant="destructive">期末仍存在 {openCount}</Badge>}
            {fixedCount > 0 && <Badge variant="secondary">期末已修复 {fixedCount}</Badge>}
            <Badge variant="outline">{scoped.length} 项</Badge>
          </div>
        </div>
        {scoped.length === 0 && (
          <Card size="sm">
            <CardContent className="text-muted-foreground py-5 text-sm">
              {notStarted ? "区间材料已就绪，开启任务后在这里查看引入、影响与期末状态。" : "暂无已确认的区间发现。没有报告不代表完整覆盖。"}
            </CardContent>
          </Card>
        )}
        {scoped.map((finding) => (
          <Card size="sm" key={finding.id}>
            <CardContent className="grid min-w-0 gap-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <StatusBadge domain="severity" value={finding.severity} />
                  <h3 className="text-sm font-medium">{findingLabel(finding)}</h3>
                  <StatusBadge domain="finding" value={finding.status} suffix={fixedVersionSuffix(finding)} />
                </div>
                {finding.finding_id && (
                  <Link
                    className="text-muted-foreground hover:text-foreground inline-flex shrink-0 items-center gap-1 text-xs hover:underline"
                    href={`/function/findings/detail?id=${encodeURIComponent(finding.finding_id)}`}
                  >
                    查看证据 <ArrowUpRightIcon className="size-3" />
                  </Link>
                )}
              </div>
              <p className="text-muted-foreground text-sm whitespace-pre-wrap">{finding.summary}</p>
              {finding.history_impact && <FindingVersionImpact impact={finding.history_impact} embedded />}
              {finding.evidence && (
                <details className="min-w-0 border-t pt-2">
                  <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-xs font-medium">
                    证据 / 代码位置
                  </summary>
                  <pre className="bg-muted/40 mt-2 overflow-auto rounded-md px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                    {finding.evidence}
                  </pre>
                </details>
              )}
            </CardContent>
          </Card>
        ))}
      </section>
    );
  }

  return (
    <Card className="overflow-hidden py-0">
      <CardContent className="px-0">
        <div className="flex items-center border-b px-4 py-2 text-xs text-muted-foreground">
          <span className="min-w-0 flex-1">漏洞</span>
          <button
            type="button"
            className="inline-flex items-center gap-1 outline-none focus-visible:underline"
            aria-label={`发现时间当前${sortPreference.direction === "asc" ? "正序" : "倒序"}，点击切换排序方向`}
            onClick={() =>
              setSortPreference((current) => ({
                field: "time",
                direction: current.direction === "asc" ? "desc" : "asc",
              }))
            }
          >
            <span>发现时间</span>
            {sortPreference.direction === "asc" ? (
              <ArrowUpIcon className="size-3.5" />
            ) : (
              <ArrowDownIcon className="size-3.5" />
            )}
          </button>
        </div>
        {items.map((f) => (
          <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} canWrite={canWrite} />
        ))}
        {items.length === 0 && (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">本任务及直接关联任务暂无确认发现。</p>
        )}
      </CardContent>
    </Card>
  );
}
