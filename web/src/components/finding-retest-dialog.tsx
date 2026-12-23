"use client";

import * as React from "react";

import { GitBranchIcon, RotateCcwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FindingRetest, TaskVersion } from "@/lib/types";

interface FindingRetestDialogProps {
  findingId: string;
  findingName?: string;
  /** 所属任务：用于列出可选的候选源码版本；缺省时仍可做原基线复核。 */
  taskId?: string;
  onClose: () => void;
  onStarted?: (retest: FindingRetest) => void;
}

// 仅在打开时挂载，关闭后清空说明；列表与详情共用提交锁及错误处理，启动后留在当前页。
export function FindingRetestDialog({ findingId, findingName, taskId, onClose, onStarted }: FindingRetestDialogProps) {
  const notesId = React.useId();
  const versionId = React.useId();
  const [notes, setNotes] = React.useState("");
  const [version, setVersion] = React.useState("baseline");
  const [versions, setVersions] = React.useState<TaskVersion[]>([]);
  const [versionsLoading, setVersionsLoading] = React.useState(true);
  const [versionsError, setVersionsError] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);

  React.useEffect(() => {
    if (!taskId) {
      setVersionsLoading(false);
      return;
    }
    let live = true;
    setVersionsLoading(true);
    api
      .taskVersions(taskId)
      .then((r) => {
        if (!live) return;
        // 只展示源码仍可读的候选版本；基线单独由 "baseline" 表示。
        setVersions(r.versions.filter((item) => item.source_available));
        setVersionsError("");
      })
      .catch((e) => {
        if (!live) return;
        setVersions([]);
        setVersionsError((e as Error).message);
      })
      .finally(() => {
        if (live) setVersionsLoading(false);
      });
    return () => {
      live = false;
    };
  }, [taskId]);

  const targetVersion = versions.find((item) => item.id === version);
  const versioned = !!targetVersion;

  async function start() {
    if (submitLock.current) return;
    submitLock.current = true;
    setSubmitting(true);
    try {
      const result = await api.startFindingRetest(findingId, notes.trim(), version);
      onStarted?.(result.retest);
      onClose();
      let started = result.created ? "复核已启动，可点击「复核中」查看会话" : "该漏洞正在复核，可查看已有会话";
      if (result.created && versioned) {
        started = `已启动版本「${targetVersion.label}」的修复核验，可点击「复核中」查看会话`;
      }
      toast.success(started);
    } catch (e) {
      toast.error(`发起复核失败：${(e as Error).message}`);
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>复核漏洞 #{findingId}</DialogTitle>
          <DialogDescription className="break-words">
            {findingName ? <span className="mb-2 block">{findingName}</span> : null}
            {versioned
              ? `版本修复核验：复核 Agent 将对照原基线与目标版本「${targetVersion?.label}」的源码，静态核对原漏洞是否仍然成立。确认已修复且所有入口均已阻断时，漏洞标记为「已修复 · 版本 ${targetVersion?.label}」；仍存在或部分修复会标记为「已确认」；无法判断保留原状态。`
              : "复核 Agent 将读取原证据、推演报文与任务约束，回到原基线源码静态核对漏洞是否真实成立。复核完成且结论为「漏洞真实」时，漏洞状态自动改为「已确认」；结论为「漏洞不成立」时改为「误报」；无法确认则保留原状态。"}
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={versionId}>复核版本（可选）</FieldLabel>
            <Select value={version} onValueChange={setVersion} disabled={submitting || versionsLoading}>
              <SelectTrigger id={versionId} className="h-9 w-full">
                <GitBranchIcon className="size-4 text-muted-foreground" />
                <SelectValue placeholder={versionsLoading ? "正在加载任务版本…" : "原始版本（基线）"} />
              </SelectTrigger>
              <SelectContent position="popper">
                <SelectGroup>
                  <SelectItem value="baseline">原始版本（基线）· 仅复核漏洞是否真实成立</SelectItem>
                  {versions.map((item) => (
                    <SelectItem key={item.id} value={item.id}>
                      {item.label} · 版本修复核验
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {versionsError ? (
              <FieldDescription className="text-destructive">
                加载任务版本失败，仅可复核原始版本：{versionsError}
              </FieldDescription>
            ) : !versionsLoading && versions.length === 0 ? (
              <FieldDescription>
                任务暂无其他可用源码版本。不选版本只复核原漏洞真实性；如需核验修复，请先到任务详情的「版本」页签上传新版源码包。
              </FieldDescription>
            ) : targetVersion ? (
              <FieldDescription>
                目标版本：<span className="font-medium text-foreground">{targetVersion.label}</span>
                {targetVersion.digest ? <> · 摘要 <code className="font-mono">{targetVersion.digest.slice(0, 12)}</code></> : null}
                。版本修复核验只读源码，不运行目标程序、不发送请求。
              </FieldDescription>
            ) : (
              <FieldDescription>不选版本即原基线复核；从上方可选任务里已上传的候选源码版本做修复核验。</FieldDescription>
            )}
          </Field>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={notesId}>补充说明（可选）</FieldLabel>
            <Textarea
              id={notesId}
              value={notes}
              maxLength={4000}
              rows={4}
              disabled={submitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={
                versioned
                  ? "例如：本次上线只改了参数校验层，请重点核对该接口的绕过面；或说明修复涉及的提交范围。"
                  : "例如：本次请重点核对参数是否真的可控；或说明怀疑是误报的理由。"
              }
            />
            <FieldDescription>可补充复核重点、已知限制或需要特别核对的证据。</FieldDescription>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            取消
          </Button>
          <Button disabled={submitting} onClick={() => void start()}>
            {submitting ? <Spinner data-icon="inline-start" /> : <RotateCcwIcon data-icon="inline-start" />}
            {submitting ? "正在创建…" : versioned ? "开始版本核验" : "开始复核"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
