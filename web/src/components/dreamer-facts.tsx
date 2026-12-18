"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { http } from "@/lib/api";
import type { DreamerPage } from "@/lib/dreamer";
import { setVisibleInterval } from "@/lib/polling";

const dateLocale = "zh-CN";

// 展示任务回看历史时保存的候选与来源快照；这里只读，写入只由后端后台整理完成。
export function DreamerFacts({ taskId, live }: { taskId: string; live: boolean }) {
  // 在调用处按任务 key 重挂载：旧任务的迟到响应不能渲染到新任务标题下。
  const [before, setBefore] = React.useState("");
  const [page, setPage] = React.useState<DreamerPage | null>(null);
  const [error, setError] = React.useState(false);
  const [reload, setReload] = React.useState(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: reload 是显式重试信号。
  React.useEffect(() => {
    const controller = new AbortController();
    let busy = false;
    const load = async () => {
      if (busy) return;
      busy = true;
      try {
        const result = await http<DreamerPage>(
          `/tasks/${encodeURIComponent(taskId)}/dreamer/candidates?before=${encodeURIComponent(before)}`,
          { signal: controller.signal },
        );
        if (!controller.signal.aborted) {
          setPage(result);
          setError(false);
        }
      } catch {
        if (!controller.signal.aborted) setError(true);
      } finally {
        busy = false;
      }
    };
    void load();
    const stop = live && !before ? setVisibleInterval(load, 20000) : null;
    return () => {
      controller.abort();
      stop?.();
    };
  }, [taskId, before, live, reload]);

  return (
    <section className="space-y-3 border-b px-4 py-3" data-testid="dreamer-facts" aria-label="Dreamer 候选信息">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-medium text-sm">Dreamer 候选信息</h3>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => {
            if (before) {
              setPage(null);
              setError(false);
            }
            setBefore("");
            setReload((n) => n + 1);
          }}
        >
          重新加载
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        启用后，Dreamer
        会自动将新的候选信息作为未经验证的事实或待处理的意图添加到本任务。关闭后，已有的候选信息和任务记录会保留。
      </p>
      {error && (
        <p role="alert" className="text-sm text-destructive">
          无法加载 Dreamer 候选信息，请重新加载。
        </p>
      )}
      {!page && !error && <p className="text-xs">加载中…</p>}
      {page?.items.length === 0 && <p className="text-xs text-muted-foreground">暂无 Dreamer 候选信息。</p>}
      {page?.items.map((batch) => (
        <div key={batch.id} className="space-y-2">
          <p className="text-xs text-muted-foreground">
            Dreamer #{batch.id} · {new Date(batch.created_at).toLocaleString(dateLocale)}
          </p>
          {batch.proposals.map((proposal, index) => (
            <details key={`${batch.id}-${index}`} className="rounded-md border p-3">
              <summary className="cursor-pointer break-words text-sm">
                <span className="mr-2 rounded bg-muted px-1.5 text-xs">
                  {proposal.kind === "relation"
                    ? "推断关联"
                    : proposal.kind === "candidate_fact"
                      ? "补充发现"
                      : "信息缺口"}
                </span>
                {proposal.text}
              </summary>
              {proposal.record_id && <p className="mt-2 text-xs text-muted-foreground">节点 #{proposal.record_id}</p>}
              {proposal.kind === "relation" && (
                <p className="mt-2 break-words text-xs">
                  #{proposal.from_fact_id} → #{proposal.to_fact_id} · {proposal.relation}
                </p>
              )}
              <h4 className="mt-3 text-xs font-medium">来源快照</h4>
              {proposal.evidence.map((evidence, i) => {
                const source = batch.sources.find((s) => s.kind === evidence.kind && s.id === evidence.id);
                return (
                  <div
                    key={`${evidence.kind}-${evidence.id}-${i}`}
                    className="mt-2 min-w-0 space-y-1 border-l-2 pl-3 text-xs"
                  >
                    <p>
                      {evidence.kind === "fact" ? "事实" : "活动"} #{evidence.id} · {source?.origin}
                    </p>
                    {source?.recorded_at && (
                      <p className="text-muted-foreground">{new Date(source.recorded_at).toLocaleString(dateLocale)}</p>
                    )}
                    <blockquote className="whitespace-pre-wrap break-words">{evidence.quote}</blockquote>
                    <details>
                      <summary className="cursor-pointer text-muted-foreground">原始摘录</summary>
                      <p className="mt-1 whitespace-pre-wrap break-words">{source?.text ?? "来源不可用"}</p>
                    </details>
                  </div>
                );
              })}
            </details>
          ))}
        </div>
      ))}
      {page?.next_before && (
        <Button
          size="sm"
          variant="outline"
          onClick={() => {
            setBefore(page.next_before);
            setPage(null);
            setError(false);
          }}
        >
          更早的候选信息
        </Button>
      )}
    </section>
  );
}
