"use client";

import * as React from "react";

import { FileArchiveIcon, GitBranchIcon, ShieldCheckIcon, Trash2Icon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import type { TaskVersion, TaskVersionList } from "@/lib/types";

import { writeTitle } from "./read-only";

function humanSize(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(1)} ${units[i]}`;
}

function formatTime(value: string): string {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString("zh-CN");
}

function TaskVersionUploadDialog({
  taskId,
  onClose,
  onUploaded,
}: {
  taskId: string;
  onClose: () => void;
  onUploaded: (version: TaskVersion) => void;
}) {
  const labelId = React.useId();
  const fileId = React.useId();
  const [label, setLabel] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [progress, setProgress] = React.useState(0);
  const [uploading, setUploading] = React.useState(false);
  const [error, setError] = React.useState("");
  const fileRef = React.useRef<HTMLInputElement>(null);
  const submitLock = React.useRef(false);

  function pickFile(next: File | null) {
    if (!next) return;
    if (!next.name.toLowerCase().endsWith(".zip")) {
      setError("只支持 .zip 源码压缩包");
      if (fileRef.current) fileRef.current.value = "";
      return;
    }
    setError("");
    setFile(next);
  }

  async function submit() {
    if (submitLock.current) return;
    const name = label.trim();
    if (!name) {
      setError("请填写版本名，例如 v1.2-fix");
      return;
    }
    if (Array.from(name).length > 64) {
      setError("版本名不能超过 64 个字符");
      return;
    }
    if (!file) {
      setError("请选择新版源码的 .zip 压缩包");
      return;
    }
    submitLock.current = true;
    setUploading(true);
    setProgress(0);
    setError("");
    try {
      const result = await api.uploadTaskVersion(taskId, name, file, setProgress);
      onUploaded(result.version);
      onClose();
      toast.success(
        `版本「${result.version.label}」已创建：${result.version.file_count} 个文件 · ${humanSize(result.version.size_bytes)}`,
      );
    } catch (e) {
      setError((e as Error).message || "上传版本失败");
    } finally {
      submitLock.current = false;
      setUploading(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <UploadIcon className="size-4 text-primary" />
            上传源码版本
          </DialogTitle>
          <DialogDescription>
            为当前任务增加一个独立的候选源码版本。原始版本作为只读基线保留，新版本只解压并登记，不会覆盖基线，也不会自动触发全量扫描或重开审计。
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={uploading}>
            <FieldLabel htmlFor={labelId}>版本名</FieldLabel>
            <Input
              id={labelId}
              value={label}
              maxLength={64}
              autoComplete="off"
              placeholder="例如 v1.2-fix"
              disabled={uploading}
              onChange={(event) => {
                setLabel(event.target.value);
                setError("");
              }}
            />
            <FieldDescription>
              用于在「复核」选择版本以及漏洞的已修复标注中展示；同一任务内不能重名，最长 64 个字符。
            </FieldDescription>
          </Field>
          <Field data-disabled={uploading}>
            <FieldLabel htmlFor={fileId}>新版源码压缩包</FieldLabel>
            <input
              ref={fileRef}
              id={fileId}
              type="file"
              accept=".zip,application/zip"
              className="hidden"
              disabled={uploading}
              onChange={(event) => pickFile(event.target.files?.[0] ?? null)}
            />
            <div className="flex min-w-0 items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={uploading}
                onClick={() => fileRef.current?.click()}
              >
                <FileArchiveIcon data-icon="inline-start" />
                {file ? "更换压缩包" : "选择 .zip 文件"}
              </Button>
              <span className="text-muted-foreground min-w-0 flex-1 truncate text-xs" title={file?.name}>
                {file ? `${file.name} · ${humanSize(file.size)}` : "尚未选择文件"}
              </span>
            </div>
            <FieldDescription>
              上传完整的新版源码包。建议去除 .git、构建产物和依赖缓存，只保留需要核验的源码与配置。
            </FieldDescription>
          </Field>
          {uploading ? (
            <div className="flex flex-col gap-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-muted-foreground inline-flex items-center gap-1.5">
                  <Spinner className="size-3.5" />
                  {progress >= 100 ? "上传完成，正在解压并计算摘要…" : "正在上传源码包…"}
                </span>
                <span className="text-muted-foreground tabular-nums">{progress}%</span>
              </div>
              <Progress value={progress} />
            </div>
          ) : null}
          {error ? (
            <Alert variant="destructive">
              <AlertDescription className="break-words">{error}</AlertDescription>
            </Alert>
          ) : null}
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={uploading} onClick={onClose}>
            取消
          </Button>
          <Button disabled={uploading || !label.trim() || !file} onClick={() => void submit()}>
            {uploading ? <Spinner data-icon="inline-start" /> : <UploadIcon data-icon="inline-start" />}
            {uploading ? `上传中 ${progress}%` : "上传并登记版本"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function VersionsTab({ taskId, canWrite }: { taskId: string; canWrite: boolean }) {
  const [data, setData] = React.useState<TaskVersionList | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [uploadOpen, setUploadOpen] = React.useState(false);
  const [deletingId, setDeletingId] = React.useState("");
  const requestSeq = React.useRef(0);

  const load = React.useCallback(
    async (silent = false) => {
      const seq = ++requestSeq.current;
      if (!silent) setLoading(true);
      try {
        const result = await api.taskVersions(taskId);
        if (seq !== requestSeq.current) return;
        setData(result);
        setError("");
      } catch (e) {
        if (seq === requestSeq.current) setError((e as Error).message || "加载源码版本失败");
      } finally {
        if (seq === requestSeq.current) setLoading(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void load();
    const timer = setInterval(() => void load(true), 3000);
    return () => {
      requestSeq.current++;
      clearInterval(timer);
    };
  }, [load]);

  async function remove(version: TaskVersion) {
    if (!canWrite || version.in_use || version.is_baseline || deletingId) return;
    setDeletingId(version.id);
    try {
      const result = await api.deleteTaskVersion(taskId, version.id);
      toast.success(`已删除版本「${result.label}」，释放约 ${humanSize(result.released_bytes)} 磁盘空间`);
      await load(true);
    } catch (e) {
      toast.error(`删除版本失败：${(e as Error).message}`);
    } finally {
      setDeletingId("");
    }
  }

  if (loading && !data) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-56 w-full" />
      </div>
    );
  }

  if (error && !data) {
    return (
      <Card>
        <CardContent className="flex items-center justify-between gap-4 py-6">
          <p className="text-destructive text-sm">加载源码版本失败：{error}</p>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            重试
          </Button>
        </CardContent>
      </Card>
    );
  }

  const baseline = data?.baseline;
  const versions = data?.versions ?? [];
  const candidatesTotal = versions.reduce((sum, item) => sum + (item.source_available ? item.size_bytes : 0), 0);

  return (
    <div className="flex flex-col gap-4">
      <Card className="gap-2">
        <CardHeader className="gap-1">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <div className="bg-primary/10 flex size-8 shrink-0 items-center justify-center rounded-lg">
                <GitBranchIcon className="text-primary size-4" />
              </div>
              <div className="flex flex-col">
                <CardTitle className="text-sm">源码版本</CardTitle>
                <CardDescription className="text-xs">
                  同一任务可保留多个源码版本；上传只登记快照，复核漏洞时可按需选择目标版本。
                </CardDescription>
              </div>
            </div>
            <Tooltip>
              <TooltipTrigger asChild>
                <span>
                  <Button
                    size="sm"
                    disabled={!canWrite}
                    title={writeTitle(canWrite, "上传修复后的新版源码包，创建可复核的候选版本")}
                    onClick={() => setUploadOpen(true)}
                  >
                    <UploadIcon data-icon="inline-start" />
                    上传新版本
                  </Button>
                </span>
              </TooltipTrigger>
              <TooltipContent>{writeTitle(canWrite, "上传新版 zip；不覆盖原基线，不自动全量扫描")}</TooltipContent>
            </Tooltip>
          </div>
        </CardHeader>
        <CardContent className="pt-1">
          <div className="text-muted-foreground flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
            <span>
              受保护基线 <span className="text-foreground font-medium">1</span> 个
            </span>
            <span>
              候选版本 <span className="text-foreground font-medium">{versions.length}</span> 个
            </span>
            <span>
              候选版本占用 <span className="text-foreground font-medium">{humanSize(candidatesTotal)}</span>
            </span>
            <span className="inline-flex min-w-0 items-center gap-1">
              <ShieldCheckIcon className="size-3.5 shrink-0" />
              原始基线不可删除；正在复核的候选版本暂不可删；历史复核结论在版本删除后仍会保留。
            </span>
          </div>
        </CardContent>
      </Card>

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            刷新源码版本失败：{error}
            <Button variant="outline" size="sm" onClick={() => void load()}>
              重试
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <Card className="gap-0 overflow-hidden py-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="min-w-[230px]">版本</TableHead>
              <TableHead className="w-[150px]">状态</TableHead>
              <TableHead className="w-[100px]">文件数</TableHead>
              <TableHead className="w-[100px]">大小</TableHead>
              <TableHead className="w-[210px]">上传信息</TableHead>
              <TableHead className="w-[140px] text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {baseline ? (
              <TableRow className="bg-muted/20">
                <TableCell>
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <span className="flex min-w-0 items-center gap-1.5 font-medium">
                      <GitBranchIcon className="text-muted-foreground size-3.5 shrink-0" />
                      <span className="truncate">{baseline.label}</span>
                    </span>
                    <span className="text-muted-foreground truncate text-[11px]">
                      {baseline.uploaded_filename ? `原始源码包：${baseline.uploaded_filename}` : "任务原始上传源码"}
                    </span>
                  </div>
                </TableCell>
                <TableCell>
                  <Badge variant="outline" className="border-slate-500/30 text-slate-600 dark:text-slate-300">
                    <ShieldCheckIcon />
                    基线 · 只读
                  </Badge>
                </TableCell>
                <TableCell className="text-muted-foreground text-xs tabular-nums">
                  {baseline.file_count > 0 ? `${baseline.file_count} 个` : "—"}
                </TableCell>
                <TableCell className="text-muted-foreground text-xs tabular-nums">
                  {baseline.size_bytes > 0 ? humanSize(baseline.size_bytes) : "—"}
                </TableCell>
                <TableCell className="text-muted-foreground text-xs">
                  <span className="block">{formatTime(baseline.created_at)}</span>
                  <span className="text-[11px]">{baseline.source_available ? "原始源码就绪" : "原始源码缺失"}</span>
                </TableCell>
                <TableCell className="text-right">
                  <span className="text-muted-foreground inline-flex items-center gap-1 text-xs">
                    <ShieldCheckIcon className="size-3.5" />
                    受保护
                  </span>
                </TableCell>
              </TableRow>
            ) : null}
            {versions.map((version) => {
              const busy = deletingId === version.id;
              const blocked = !canWrite || version.in_use || busy;
              const reason = !canWrite
                ? "部门访客为只读，无操作权限"
                : version.in_use
                  ? "该版本正在复核中，需等待复核结束后才能删除"
                  : "删除该版本源码以释放空间，历史复核结论仍保留";
              return (
                <TableRow key={version.id}>
                  <TableCell>
                    <div className="flex min-w-0 flex-col gap-0.5">
                      <span className="truncate font-medium" title={version.label}>
                        {version.label}
                      </span>
                      <span className="text-muted-foreground flex flex-wrap items-center gap-x-2 text-[11px]">
                        {version.digest ? (
                          <code className="font-mono" title={`源码树摘要（SHA-256）：${version.digest}`}>
                            {version.digest.slice(0, 12)}
                          </code>
                        ) : null}
                        {version.uploaded_filename ? (
                          <span className="max-w-[12rem] truncate" title={version.uploaded_filename}>
                            {version.uploaded_filename}
                          </span>
                        ) : null}
                      </span>
                    </div>
                  </TableCell>
                  <TableCell>
                    {version.in_use ? (
                      <Badge variant="outline" className="border-amber-500/40 text-amber-700 dark:text-amber-400">
                        <Spinner className="size-3" />
                        复核中
                      </Badge>
                    ) : version.source_available ? (
                      <Badge variant="outline" className="border-emerald-500/40 text-emerald-700 dark:text-emerald-400">
                        可复核
                      </Badge>
                    ) : (
                      <Badge variant="destructive">源码缺失</Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs tabular-nums">
                    {version.file_count > 0 ? `${version.file_count} 个` : "—"}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs tabular-nums">
                    {humanSize(version.size_bytes)}
                  </TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    <span className="block">{formatTime(version.created_at)}</span>
                    <span className="text-[11px]">{version.uploaded_by_name || "—"}</span>
                  </TableCell>
                  <TableCell className="text-right">
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <span className="inline-flex">
                          <AlertDialog>
                            <AlertDialogTrigger asChild>
                              <Button
                                variant="ghost"
                                size="icon"
                                disabled={blocked}
                                aria-label={`删除版本 ${version.label}`}
                                title={reason}
                                className="size-7 text-muted-foreground hover:text-destructive"
                              >
                                {busy ? <Spinner className="size-4" /> : <Trash2Icon className="size-4" />}
                              </Button>
                            </AlertDialogTrigger>
                            <AlertDialogContent>
                              <AlertDialogHeader>
                                <AlertDialogTitle>确认删除版本「{version.label}」？</AlertDialogTitle>
                                <AlertDialogDescription className="break-words">
                                  将释放约 {humanSize(version.size_bytes)}{" "}
                                  磁盘空间。只删除该版本的源码目录和衍生数据；原始基线、漏洞记录与历史复核结论都会保留，历史记录会标注「源码已清理」。此操作不可恢复，如需再次核验需重新上传该版本。
                                </AlertDialogDescription>
                              </AlertDialogHeader>
                              <AlertDialogFooter>
                                <AlertDialogCancel>取消</AlertDialogCancel>
                                <AlertDialogAction onClick={() => void remove(version)}>删除版本</AlertDialogAction>
                              </AlertDialogFooter>
                            </AlertDialogContent>
                          </AlertDialog>
                        </span>
                      </TooltipTrigger>
                      <TooltipContent>{reason}</TooltipContent>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {versions.length === 0 ? (
          <div className="text-muted-foreground flex flex-col items-center gap-1.5 px-4 py-8 text-center text-xs">
            <span className="text-foreground text-sm font-medium">还没有候选源码版本</span>
            <span>
              发现漏洞并修复后，点击右上角「上传新版本」；随后在漏洞详情或任务「复核」页签选择该版本进行修复核验。
            </span>
          </div>
        ) : null}
      </Card>

      <p className="text-muted-foreground px-1 text-xs">
        用户上传的源码包会解压到独立的版本目录并按文件内容计算 SHA-256
        摘要；每个版本只保存一份源码，不复制基线索引，不自动运行全量审计。
        版本修复核验是只读源码的静态判断，不会运行新版程序或向目标发送请求。
      </p>

      {uploadOpen ? (
        <TaskVersionUploadDialog
          taskId={taskId}
          onClose={() => setUploadOpen(false)}
          onUploaded={() => {
            void load(true);
          }}
        />
      ) : null}
    </div>
  );
}
