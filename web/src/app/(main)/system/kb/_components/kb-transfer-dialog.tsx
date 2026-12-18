"use client";

import * as React from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { KbImportResult } from "@/lib/types";

// 知识库外部交换对话框。
//
// 导出走浏览器原生下载：后端回 Content-Disposition: attachment，
// 这里只要拼出 URL 再 window.open 就行，不用把几十 MB 塞进 JS 内存。
//
// 导入分两步：先 dry_run 预演（默认就是 dry），把"新增 N / 覆盖 M / 跳过 K"
// 摆给用户看，确认后再打一次真导入 —— 避免手滑把别人的库覆盖进来。

type Props = {
  open: boolean;
  onOpenChange: (v: boolean) => void;
};

type Mode = "export" | "import";

export function KbTransferDialog({ open, onOpenChange }: Props) {
  const [mode, setMode] = React.useState<Mode>("export");

  // 导出选项
  const [withContent, setWithContent] = React.useState(true);
  const [verifiedOnly, setVerifiedOnly] = React.useState(false);
  const [tagFilter, setTagFilter] = React.useState("");

  // 导入状态
  const [file, setFile] = React.useState<File | null>(null);
  const [payload, setPayload] = React.useState<unknown>(null);
  const [overwrite, setOverwrite] = React.useState(false);
  const [preview, setPreview] = React.useState<KbImportResult | null>(null);
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (open) {
      setMode("export");
      setWithContent(true);
      setVerifiedOnly(false);
      setTagFilter("");
      setFile(null);
      setPayload(null);
      setOverwrite(false);
      setPreview(null);
      setBusy(false);
    }
  }, [open]);

  function doExport() {
    const url = api.kbExportURL({
      content: withContent,
      tags: tagFilter.trim() || undefined,
      verifiedOnly,
    });
    window.open(url, "_blank");
    toast.success("已开始导出下载");
    onOpenChange(false);
  }

  async function pickFile(f: File | null) {
    setFile(f);
    setPreview(null);
    setPayload(null);
    if (!f) return;
    if (f.size > 64 * 1024 * 1024) {
      toast.error("文件超过 64 MB，多半不是知识库导出文件");
      return;
    }
    try {
      const text = await f.text();
      const parsed = JSON.parse(text);
      setPayload(parsed);
      // 选完文件自动预演一次，用户立刻看到会动多少条
      const r = await api.kbImport(parsed, { dryRun: true, overwrite });
      setPreview(r);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "文件解析失败");
      setFile(null);
      setPayload(null);
    }
  }

  async function runImport(dry: boolean) {
    if (!payload) return;
    setBusy(true);
    try {
      const r = await api.kbImport(payload, { dryRun: dry, overwrite });
      setPreview(r);
      if (dry) {
        toast.info(`预演：新增 ${r.created} 条，覆盖 ${r.updated} 条，跳过 ${r.skipped} 条`);
      } else {
        toast.success(`导入完成：新增 ${r.created} 条，覆盖 ${r.updated} 条，失败 ${r.failed} 条`);
        if (r.failed > 0) {
          console.warn("导入失败条目", r.errors);
        }
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "导入失败");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>知识库导入导出</DialogTitle>
        </DialogHeader>

        <div className="flex gap-1 rounded-md border p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setMode("export")}
            className={`flex-1 rounded px-3 py-1.5 font-medium transition ${
              mode === "export" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted"
            }`}
          >
            导出
          </button>
          <button
            type="button"
            onClick={() => setMode("import")}
            className={`flex-1 rounded px-3 py-1.5 font-medium transition ${
              mode === "import" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-muted"
            }`}
          >
            导入
          </button>
        </div>

        {mode === "export" ? (
          <div className="space-y-3 py-1">
            <p className="text-xs leading-relaxed text-muted-foreground">
              导出为可移植 JSON，可以给对方直接导入。不含本机 id、绝对路径、客户项目信息和使用统计。
            </p>

            <label className="flex items-start gap-2 cursor-pointer">
              <Checkbox checked={withContent} onCheckedChange={(v) => setWithContent(v === true)} className="mt-0.5" />
              <span className="text-xs">
                <span className="font-medium">包含正文</span>
                <span className="block text-muted-foreground">
                  不勾只导元数据清单（几百 KB）；勾上会带上 POC 文件内容（可能几十 MB）
                </span>
              </span>
            </label>

            <label className="flex items-start gap-2 cursor-pointer">
              <Checkbox checked={verifiedOnly} onCheckedChange={(v) => setVerifiedOnly(v === true)} className="mt-0.5" />
              <span className="text-xs">
                <span className="font-medium">只导已验证条目</span>
                <span className="block text-muted-foreground">别人拿到就能直接用的那一批</span>
              </span>
            </label>

            <div className="space-y-1">
              <label className="text-xs font-medium">按标签过滤（可选）</label>
              <Input
                value={tagFilter}
                onChange={(e) => setTagFilter(e.target.value)}
                placeholder="留空导出全部；多个标签用逗号分隔，命中任一即可"
                className="h-8 text-xs"
              />
            </div>
          </div>
        ) : (
          <div className="space-y-3 py-1">
            <p className="text-xs leading-relaxed text-muted-foreground">
              选一个对方给你的 <code className="rounded bg-muted px-1">artex-kb-*.json</code>。先预演看清楚会动多少条，确认后再真正导入。
            </p>

            <div className="flex items-center gap-2">
              <Button size="sm" variant="outline" className="h-8 text-xs" onClick={() => fileRef.current?.click()}>
                选择文件
              </Button>
              <span className="truncate text-xs text-muted-foreground">
                {file ? `${file.name}（${(file.size / 1024).toFixed(0)} KB）` : "未选择"}
              </span>
              <input
                ref={fileRef}
                type="file"
                accept=".json,application/json"
                className="hidden"
                onChange={(e) => void pickFile(e.target.files?.[0] ?? null)}
              />
            </div>

            <label className="flex items-start gap-2 cursor-pointer">
              <Checkbox checked={overwrite} onCheckedChange={(v) => setOverwrite(v === true)} className="mt-0.5" />
              <span className="text-xs">
                <span className="font-medium">覆盖同 code 的已有条目</span>
                <span className="block text-muted-foreground">
                  不勾只补新的，库里已有的原样保留（复用计数也不会丢）
                </span>
              </span>
            </label>

            {preview && (
              <div className="rounded-md border bg-muted/40 p-2.5 text-xs">
                <div className="font-medium">
                  {preview.dry_run ? "预演结果" : "导入结果"}
                  {preview.schema && (
                    <span className="ml-2 font-normal text-muted-foreground">
                      {preview.schema} v{preview.version}
                    </span>
                  )}
                </div>
                <div className="mt-1.5 grid grid-cols-4 gap-2 text-center">
                  <div>
                    <div className="text-base font-semibold text-emerald-500">{preview.created}</div>
                    <div className="text-[10px] text-muted-foreground">新增</div>
                  </div>
                  <div>
                    <div className="text-base font-semibold text-amber-500">{preview.updated}</div>
                    <div className="text-[10px] text-muted-foreground">覆盖</div>
                  </div>
                  <div>
                    <div className="text-base font-semibold text-muted-foreground">{preview.skipped}</div>
                    <div className="text-[10px] text-muted-foreground">跳过</div>
                  </div>
                  <div>
                    <div className="text-base font-semibold text-rose-500">{preview.failed}</div>
                    <div className="text-[10px] text-muted-foreground">失败</div>
                  </div>
                </div>
                {preview.errors && preview.errors.length > 0 && (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-[11px] text-rose-500">
                      {preview.errors.length} 条失败原因
                    </summary>
                    <ul className="mt-1 max-h-24 space-y-0.5 overflow-auto text-[11px] text-muted-foreground">
                      {preview.errors.slice(0, 30).map((e, i) => (
                        <li key={i} className="truncate">· {e}</li>
                      ))}
                    </ul>
                  </details>
                )}
              </div>
            )}
          </div>
        )}

        <DialogFooter>
          <Button variant="ghost" size="sm" onClick={() => onOpenChange(false)}>
            取消
          </Button>
          {mode === "export" ? (
            <Button size="sm" onClick={doExport}>
              下载导出文件
            </Button>
          ) : (
            <>
              <Button size="sm" variant="outline" disabled={!payload || busy} onClick={() => void runImport(true)}>
                预演
              </Button>
              <Button size="sm" disabled={!payload || busy} onClick={() => void runImport(false)}>
                {busy ? "导入中…" : "确认导入"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
