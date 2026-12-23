"use client";

import * as React from "react";

import Link from "next/link";

import { RotateCcwIcon } from "lucide-react";

import { FindingRetestDialog } from "@/components/finding-retest-dialog";
import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { isVersionRetest, retestDisplayLabel, retestDisplayTone } from "@/lib/retest";
import { statusMeta } from "@/lib/status";
import type { FindingRetest } from "@/lib/types";
import { cn } from "@/lib/utils";

const verdictToneClass = {
  success: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  warning: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400",
} as const;

function active(r: FindingRetest) {
  return r.status === "pending" || r.status === "running";
}

// 复核改了等级的说明：原等级取自复核开始时的漏洞快照，复核等级是 Agent 判定后写回的。
// 降级在这里是正常结果（黑盒攻击链串不起来），不该用警告色渲染成"出错了"。
function severityShift(r: FindingRetest) {
  const from = r.original_severity ? statusMeta("severity", r.original_severity).label : "";
  const to = r.reviewed_severity ? statusMeta("severity", r.reviewed_severity).label : "";
  if (!to) return "";
  if (!from || from === to) return `复核后等级：${to}`;
  return `等级：${from} → ${to}`;
}

export function FindingRetestPanel({
  findingId,
  taskId,
  findingName,
  readOnly = false,
  onCompleted,
}: {
  findingId: string;
  taskId?: string;
  findingName?: string;
  readOnly?: boolean;
  onCompleted?: () => void;
}) {
  const [items, setItems] = React.useState<FindingRetest[] | null>(null);
  const [error, setError] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const requestSeq = React.useRef(0);
  const previousItems = React.useRef<FindingRetest[]>([]);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const rows = await api.findingRetests(findingId);
      if (seq !== requestSeq.current) return;
      const completed = previousItems.current.some(
        (item) => active(item) && rows.some((row) => row.id === item.id && !active(row)),
      );
      previousItems.current = rows;
      setItems(rows);
      setError("");
      if (completed) onCompleted?.();
    } catch (e) {
      if (seq === requestSeq.current) setError((e as Error).message);
    }
  }, [findingId, onCompleted]);

  React.useEffect(() => {
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [load]);

  React.useEffect(() => {
    if (error || !items?.some(active)) return;
    const timer = setTimeout(() => void load(), 3000);
    return () => clearTimeout(timer);
  }, [error, items, load]);

  const running = items?.find(active);

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1.5">
          <CardTitle>漏洞复核</CardTitle>
          <CardDescription>
            自动复核在漏洞落库后由平台自行发起：加载 PUA 方法对原报告做蓝军自攻击，按黑盒攻击链是否闭合判定真实性与危害等级，可改等级、确认漏洞或标记误报。人工复核只给结论，不改等级；发起时还可选择任务下已上传的源码版本，核对漏洞在该版本中是否已修复、仍存在或部分修复。
          </CardDescription>
        </div>
        {running?.conversation_id != null ? (
          <Button asChild variant="outline" size="sm">
            <Link href={`/chat?c=${running.conversation_id}`} title="查看正在进行的复核会话">
              <Spinner data-icon="inline-start" aria-hidden="true" />
              复核中
            </Link>
          </Button>
        ) : null}
        {!running && !readOnly ? (
          <Button size="sm" onClick={() => setOpen(true)} disabled={items === null || !!error}>
            <RotateCcwIcon data-icon="inline-start" />
            发起复核
          </Button>
        ) : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>
              加载复核记录失败：{error}
              <Button variant="outline" size="sm" onClick={() => void load()}>
                重试
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && items === null ? <Skeleton className="h-16 w-full" /> : null}
        {!error && items?.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>暂无复核记录</EmptyTitle>
              <EmptyDescription>可发起复核确认漏洞是否真实成立；若任务已上传新版本源码，也可选择目标版本核验修复情况。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : null}
        {!error && items
          ? items.map((item) => (
              <div key={item.id} className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    variant={(() => {
                      if (item.status !== "completed" || !item.verdict) return "secondary";
                      const tone = retestDisplayTone(item);
                      if (tone === "danger") return "destructive";
                      if (tone === "neutral") return "secondary";
                      return "outline";
                    })()}
                    className={cn(
                      item.status === "completed" && item.verdict &&
                        verdictToneClass[retestDisplayTone(item) as keyof typeof verdictToneClass],
                    )}
                  >
                    {retestDisplayLabel(item)}
                  </Badge>
                  {/* 自动复核是平台在漏洞落库后自己起的会话，有权改等级和处置状态；
                      人工复核只给结论。两类记录的权重完全不同，必须一眼分开。 */}
                  <Badge variant="outline">{item.automatic ? "自动复核" : "人工复核"}</Badge>
                  {isVersionRetest(item) ? (
                    <Badge variant="outline" title={item.target_version_digest ? `源码摘要 ${item.target_version_digest}` : undefined}>
                      目标版本 {item.target_version_label}
                      {item.target_version_purged ? " · 源码已清理" : ""}
                    </Badge>
                  ) : null}
                  {item.status === "completed" && !item.error && severityShift(item) ? (
                    <span className="text-muted-foreground text-xs">{severityShift(item)}</span>
                  ) : null}
                  <span className="text-muted-foreground text-xs">
                    #{item.id} · {new Date(item.created_at).toLocaleString("zh-CN")}
                  </span>
                  {item.conversation_id != null ? (
                    <Button asChild variant="ghost" size="sm" className="ml-auto">
                      <Link href={`/chat?c=${item.conversation_id}`}>查看会话</Link>
                    </Button>
                  ) : (
                    <span className="text-muted-foreground text-xs">会话已删除</span>
                  )}
                </div>
                {item.status === "completed" && item.summary ? (
                  <p className="whitespace-pre-wrap break-words text-sm">{item.summary}</p>
                ) : null}
                {item.error ? (
                  <p className="whitespace-pre-wrap break-words text-destructive text-sm">{item.error}</p>
                ) : null}
                {item.notes ? (
                  <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs">
                    补充说明：{item.notes}
                  </p>
                ) : null}
                {item.status === "completed" && item.evidence ? (
                  <details className="min-w-0">
                    <summary className="cursor-pointer text-sm">复核依据</summary>
                    <div className="mt-3 overflow-x-auto">
                      <Markdown text={item.evidence} />
                    </div>
                  </details>
                ) : null}
              </div>
            ))
          : null}
      </CardContent>
      {open ? (
        <FindingRetestDialog
          findingId={findingId}
          taskId={taskId}
          findingName={findingName}
          onClose={() => setOpen(false)}
          onStarted={(retest) => {
            requestSeq.current++;
            const rows = [retest, ...previousItems.current.filter((item) => item.id !== retest.id)];
            previousItems.current = rows;
            setItems(rows);
            setError("");
            void load();
          }}
        />
      ) : null}
    </Card>
  );
}
