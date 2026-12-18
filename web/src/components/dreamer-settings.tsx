"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Switch } from "@/components/ui/switch";
import { http } from "@/lib/api";
import { ApiError } from "@/lib/api-error";

interface DreamerSettingsValue {
  enabled: boolean;
  revision: string;
  passes_today: number;
  input_tokens: number;
  output_tokens: number;
  last_error?: string;
  last_run_at?: string;
}

type Change = Pick<DreamerSettingsValue, "enabled" | "revision">;

const dateLocale = "zh-CN";
const readOnlyTitle = "部门访客为只读，无操作权限";

async function requestSettings(path: string, signal: AbortSignal, change?: Change) {
  const init = change ? { method: "PUT", body: JSON.stringify(change) } : {};
  const value = await http<DreamerSettingsValue>(path, { cache: "no-store", signal, ...init });
  if (typeof value.enabled !== "boolean" || typeof value.revision !== "string" || !/^[0-9]+$/.test(value.revision)) {
    throw new Error("invalid settings");
  }
  if (change && value.enabled !== change.enabled) throw new Error("unexpected saved setting");
  return value;
}

export function DreamerSettings({ taskId, canWrite = true }: { taskId: string; canWrite?: boolean }) {
  const [stored, setStored] = React.useState<DreamerSettingsValue | null>(null);
  const [enabled, setEnabled] = React.useState(false);
  const [pending, setPending] = React.useState<"load" | "save" | null>("load");
  const [error, setError] = React.useState("");
  const active = React.useRef<AbortController | null>(null);
  const id = encodeURIComponent(taskId);
  const path = `/tasks/${id}/dreamer/settings`;
  const locked = !!pending || !stored;
  const editable = canWrite && !locked;

  const sync = React.useCallback(
    async (change?: Change) => {
      active.current?.abort();
      active.current = new AbortController();
      const { signal } = active.current;
      setPending(change ? "save" : "load");
      setError("");
      if (!change) setStored(null);
      try {
        let conflict = false;
        const value = await requestSettings(path, signal, change).catch((err) => {
          if (!change || signal.aborted) throw err;
          // 响应丢失可能掩盖了提交成功：只重新读取，不重复写入。
          conflict = err instanceof ApiError && err.status === 409;
          setStored(null);
          return requestSettings(path, signal);
        });
        if (signal.aborted) return;
        setStored(value);
        if (!change || conflict) setEnabled(value.enabled);
        if (conflict) {
          setError("Dreamer 设置已在其他地方更改。请确认当前设置后再保存。");
        } else if (change && value.enabled !== change.enabled) {
          setError("无法保存 Dreamer 设置，你的修改已保留。");
        }
      } catch {
        if (!signal.aborted) setError("无法加载 Dreamer 设置，请重新加载。");
      } finally {
        if (!signal.aborted) setPending(null);
      }
    },
    [path],
  );

  React.useEffect(() => {
    void sync();
    return () => active.current?.abort();
  }, [sync]);

  const save = () => {
    if (!stored || !canWrite) return;
    void sync({ enabled, revision: stored.revision });
  };
  return (
    <Card data-testid="dreamer-settings">
      <CardHeader>
        <CardTitle>Dreamer</CardTitle>
        <CardDescription id="dreamer-effects" className="space-y-1">
          <p>
            启用并保存后，Dreamer
            会回顾任务记录，自动添加未经验证的事实或待处理的意图，无需逐条确认。这些记录可能影响任务的后续操作。
          </p>
          <p>关闭并保存后，Dreamer 会停止添加新记录，已有的候选信息、事实和意图会保留。</p>
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <label htmlFor="dreamer-enabled" className="font-medium text-sm">
            为此任务启用 Dreamer
          </label>
          <Switch
            id="dreamer-enabled"
            aria-describedby="dreamer-effects"
            checked={enabled}
            onCheckedChange={(checked) => {
              if (canWrite) setEnabled(checked);
            }}
            disabled={!editable}
            title={canWrite ? "为此任务启用 Dreamer" : readOnlyTitle}
          />
        </div>
        <p className="text-sm text-muted-foreground">
          默认关闭。仅在任务运行时整理，两次尝试至少间隔五分钟，每天最多 48 次。
        </p>
        {!canWrite && <p className="text-xs text-muted-foreground">{readOnlyTitle}</p>}
        {stored && (
          <div className="space-y-1 text-xs text-muted-foreground" data-testid="dreamer-saved-status">
            <p>{stored.enabled ? "已启用" : "已禁用"}</p>
            <p>今日尝试：{stored.passes_today ?? 0} 次</p>
            <p>
              Dreamer 用量：输入 {(stored.input_tokens ?? 0).toLocaleString(dateLocale)} / 输出{" "}
              {(stored.output_tokens ?? 0).toLocaleString(dateLocale)} token
            </p>
            {stored.last_run_at && <p>上次完成整理：{new Date(stored.last_run_at).toLocaleString(dateLocale)}</p>}
            {stored.last_error && (
              <p>
                {stored.last_error === "model_unavailable"
                  ? "请配置可用的 LLM 以运行 Dreamer。"
                  : "上次尝试未完成，将按常规频率和额度重试。"}
              </p>
            )}
          </div>
        )}
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={save}
            disabled={!editable || !stored || enabled === stored.enabled}
            title={canWrite ? "保存 Dreamer 设置" : readOnlyTitle}
          >
            {pending === "save" ? "保存中…" : "保存"}
          </Button>
          <Button variant="outline" onClick={() => void sync()} disabled={!!pending}>
            重新加载
          </Button>
          <a className="text-sm underline" href={`/function/tasks/detail/?id=${id}&tab=broadcast`}>
            查看 Dreamer 候选
          </a>
        </div>
      </CardContent>
    </Card>
  );
}
