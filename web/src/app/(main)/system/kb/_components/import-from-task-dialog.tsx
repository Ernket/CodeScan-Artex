"use client";

import * as React from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

type Cand = {
  id: number;
  title: string;
  vuln_class: string;
  severity: string;
  status: string;
  summary: string;
  suggested_category: string;
  has_report: boolean;
  report_excerpt?: string;
};

type Props = {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  categories: string[];
  catLabel: (code?: string) => string;
  onImported: () => void;
};

export function ImportFromTaskDialog({ open, onOpenChange, categories, catLabel, onImported }: Props) {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [items, setItems] = React.useState<Cand[]>([]);
  const [picked, setPicked] = React.useState<Record<number, boolean>>({});
  const [cats, setCats] = React.useState<Record<number, string>>({});
  const [loading, setLoading] = React.useState(false);
  const [importing, setImporting] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setItems([]);
    setPicked({});
    setCats({});
    api
      .tasks()
      .then((r) => setTasks(r.tasks ?? []))
      .catch(() => setTasks([]));
  }, [open]);

  async function load() {
    if (!taskId) return toast.error("先选一个任务");
    setLoading(true);
    try {
      const r = await api.kbTaskCandidates(taskId);
      setItems(r.items);
      const p: Record<number, boolean> = {};
      const c: Record<number, string> = {};
      for (const it of r.items) {
        p[it.id] = true;
        c[it.id] = it.suggested_category;
      }
      setPicked(p);
      setCats(c);
      if (r.items.length === 0) toast.message("这个任务没有可入库的发现");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  async function doImport() {
    const sel = items.filter((i) => picked[i.id]);
    if (sel.length === 0) return toast.error("没有选中候选项");
    const task = tasks.find((t) => t.id === taskId);
    setImporting(true);
    let ok = 0;
    let fail = 0;
    for (const it of sel) {
      try {
        await api.kbCreateEntry({
          title: it.title,
          category: cats[it.id] || it.suggested_category,
          kind: "poc",
          severity: it.severity,
          description: [it.summary, it.report_excerpt].filter(Boolean).join("\n\n"),
          tags: it.vuln_class,
          source: "manual",
          engagement_name: task?.name || taskId,
          verified: false,
          polarity: "context",
        });
        ok++;
      } catch {
        fail++;
      }
    }
    setImporting(false);
    toast.success(`已入库 ${ok} 条${fail > 0 ? `，失败 ${fail} 条` : ""}`);
    onImported();
    onOpenChange(false);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>从任务导入（人工确认）</DialogTitle>
        </DialogHeader>

        <div className="flex items-center gap-2">
          <NativeSelect size="sm" className="w-72" value={taskId} onChange={(e) => setTaskId(e.target.value)}>
            <NativeSelectOption value="">选择任务</NativeSelectOption>
            {tasks.map((t) => (
              <NativeSelectOption key={t.id} value={t.id}>
                #{t.id} {t.name || t.description?.slice(0, 30) || ""}
              </NativeSelectOption>
            ))}
          </NativeSelect>
          <Button size="sm" onClick={load} disabled={loading}>
            {loading ? "加载中…" : "加载候选"}
          </Button>
        </div>

        <ScrollArea className="max-h-[55vh] pr-1">
          <div className="space-y-2">
            {items.length === 0 && (
              <p className="text-muted-foreground py-6 text-center text-sm">选择任务后点「加载候选」</p>
            )}
            {items.map((it) => (
              <div key={it.id} className="flex items-start gap-3 rounded-md border p-2.5">
                <Checkbox
                  className="mt-1"
                  checked={!!picked[it.id]}
                  onCheckedChange={(v) => setPicked((p) => ({ ...p, [it.id]: v === true }))}
                />
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="truncate text-sm font-medium">{it.title}</div>
                  <div className="text-muted-foreground truncate text-[11px]">
                    {it.vuln_class || "—"} · {it.severity || "未标"} · {it.status}
                    {it.has_report ? " · 有详细报告" : ""}
                  </div>
                  {it.summary && <div className="text-muted-foreground line-clamp-2 text-xs">{it.summary}</div>}
                </div>
                <NativeSelect
                  size="sm"
                  className="w-40 shrink-0"
                  value={cats[it.id] ?? it.suggested_category}
                  onChange={(e) => setCats((c) => ({ ...c, [it.id]: e.target.value }))}
                >
                  {categories
                    .filter((c) => c !== "other")
                    .map((c) => (
                      <NativeSelectOption key={c} value={c}>
                        {catLabel(c)}
                      </NativeSelectOption>
                    ))}
                </NativeSelect>
              </div>
            ))}
          </div>
        </ScrollArea>

        <DialogFooter>
          <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          <Button size="sm" onClick={doImport} disabled={importing || items.length === 0}>
            {importing ? "导入中…" : `导入选中（${items.filter((i) => picked[i.id]).length}）`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
