"use client";

import * as React from "react";

import Link from "next/link";

import { ExternalLinkIcon, Loader2Icon } from "lucide-react";

import { Transcript } from "@/components/transcript";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ScrollArea } from "@/components/ui/scroll-area";
import { api } from "@/lib/api";
import { retestDisplayLabel, retestDisplayTone, retestStatusLabel } from "@/lib/retest";
import type { Activity, TaskFindingRetest } from "@/lib/types";
import { cn } from "@/lib/utils";

export { retestStatusLabel, retestVerdictLabel } from "@/lib/retest";

function statusVariant(status: TaskFindingRetest["status"]): "secondary" | "outline" | "destructive" {
  if (status === "running" || status === "pending") return "secondary";
  if (status === "failed") return "destructive";
  return "outline";
}

function retestDisplayVariant(review: TaskFindingRetest): "secondary" | "outline" | "destructive" {
  const tone = retestDisplayTone(review);
  if (tone === "danger") return "destructive";
  if (tone === "neutral") return "secondary";
  return "outline";
}

function fmtTime(value?: string | null): string {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString("zh-CN");
}

// 任务「会话」页的漏洞复核对话框：只读展示复核会话的活动流，
// 让用户不必跳到对话页也能看到复核过程与结论。
export function FindingReviewDialog({
  review,
  onClose,
}: {
  review: TaskFindingRetest | null;
  onClose: () => void;
}) {
  const conversationId = review?.conversation_id ?? 0;
  const [items, setItems] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const cursor = React.useRef(0);

  React.useEffect(() => {
    if (!conversationId) return;
    let live = true;
    cursor.current = 0;
    setItems([]);
    setError("");
    setLoading(true);
    setRunning(false);
    api
      .conversationHistory(conversationId, 0, 200)
      .then((r) => {
        if (!live) return;
        setItems(r.items);
        cursor.current = Math.max(cursor.current, r.cursor);
        setRunning(r.running || review?.status === "running" || review?.status === "pending");
      })
      .catch((e) => {
        if (live) setError((e as Error).message);
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, [conversationId, review?.status]);

  // 复核还在跑时按增量续拉，结束后自动停。
  React.useEffect(() => {
    if (!conversationId || !running) return;
    let live = true;
    const timer = setInterval(async () => {
      try {
        const r = await api.conversationMessages(conversationId, cursor.current);
        if (!live) return;
        if (r.items.length) {
          setItems((current) => {
            const seen = new Set(current.map((item) => item.seq));
            return [...current, ...r.items.filter((item) => !seen.has(item.seq))];
          });
        }        cursor.current = Math.max(cursor.current, r.cursor);
        if (!r.running) setRunning(false);
      } catch {
        // 瞬时失败保留已有记录，下次轮询继续。
      }
    }, 1500);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [conversationId, running]);

  const fetchDetail = React.useCallback(
    (seq: number) => api.conversationMsgDetail(conversationId, seq),
    [conversationId],
  );

  return (
    <Dialog open={!!review} onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent className="flex h-[min(46rem,85svh)] flex-col gap-0 overflow-hidden p-0 sm:max-w-3xl">
        <DialogHeader className="border-b px-4 py-3">
          <DialogTitle className="flex flex-wrap items-center gap-2 pr-8 text-sm">
            <span className="min-w-0 break-words">漏洞复核 · {review?.finding_name || "未分类"}</span>
            {review ? <Badge variant={statusVariant(review.status)}>{retestStatusLabel(review.status)}</Badge> : null}
            {review?.status === "completed" && review.verdict ? (
              <Badge
                variant={retestDisplayVariant(review)}
                className={cn(
                  retestDisplayTone(review) === "success" &&
                    "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
                  retestDisplayTone(review) === "warning" &&
                    "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400",
                )}
              >
                {retestDisplayLabel(review)}
              </Badge>
            ) : null}
          </DialogTitle>
          <DialogDescription className="text-xs">
            {review?.summary || "复核会话由平台发起，这里只读展示完整的复核过程。"}
          </DialogDescription>
          {review?.notes ? (
            <p className="text-muted-foreground text-xs break-words">
              <span className="text-foreground font-medium">复核说明：</span>
              {review.notes}
            </p>
          ) : null}
          {review?.error ? (
            <p className="text-destructive text-xs break-words">
              <span className="font-medium">复核记录：</span>
              {review.error}
            </p>
          ) : null}
        </DialogHeader>
        <ScrollArea className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
          <div className="min-w-0 max-w-full px-4 py-3">
            {loading ? (
              <div className="text-muted-foreground flex items-center gap-2 py-8 text-xs">
                <Loader2Icon className="size-3.5 animate-spin" />
                加载复核会话…
              </div>
            ) : error ? (
              <p className="py-8 text-xs text-red-500">加载复核会话失败：{error}</p>
            ) : items.length === 0 ? (
              <p className="text-muted-foreground py-8 text-xs">这条复核还没有可展示的会话记录。</p>
            ) : (
              <Transcript activity={items} live={running} chat fetchDetail={fetchDetail} />
            )}
          </div>
        </ScrollArea>
        <DialogFooter className="flex-row items-center justify-between gap-2 border-t px-4 py-2 sm:justify-between">
          <span className="text-muted-foreground text-xs">
            {fmtTime(review?.finished_at || review?.started_at || review?.created_at)} · 只读复核会话
          </span>
          <div className="flex items-center gap-2">
            {review?.conversation_id ? (
              <Button asChild variant="ghost" size="sm">
                <Link href={`/chat?c=${review.conversation_id}`} target="_blank">
                  在对话页打开 <ExternalLinkIcon className="size-3.5" />
                </Link>
              </Button>
            ) : null}
            {review ? (
              <Button asChild variant="outline" size="sm">
                <Link href={`/function/findings/detail?id=${review.finding_id}`}>查看漏洞</Link>
              </Button>
            ) : null}
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
