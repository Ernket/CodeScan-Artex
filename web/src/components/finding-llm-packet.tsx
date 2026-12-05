"use client";

import * as React from "react";

import { ChevronRightIcon, DownloadIcon, InfoIcon, PencilIcon, Trash2Icon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import type { FindingPacket, FindingPackets } from "@/lib/types";

// LlmRetestPacketView 展示「由模型依据源码推演」的复测报文。
//
// 它必须一眼就能和真实抓包区分开：报文从未真正发送过，取值来自源码推演与假设，
// 只能当复测用例用。所以这里固定展示「AI 推演 / 非证据」标识、校验结论、
// 源码依据与假设，并把人工修订入口放在同一张卡片里。
//
// 一份报文只对应一个接口（packet.asset_id）：修订/清除都按接口下发，
// 不会连带改掉同一个漏洞其它接口的报文。
export function LlmRetestPacketView({
  findingId,
  packet,
  contextTask,
  onChanged,
}: {
  findingId: string;
  packet: FindingPacket;
  contextTask?: string;
  onChanged: (next: FindingPackets) => void;
}) {
  const [editing, setEditing] = React.useState(false);
  const [draft, setDraft] = React.useState(packet.raw_request);
  const [draftResponse, setDraftResponse] = React.useState(packet.raw_response ?? "");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    setDraft(packet.raw_request);
    setDraftResponse(packet.raw_response ?? "");
  }, [packet]);

  const errors = packet.validation.errors ?? [];
  const warnings = packet.validation.warnings ?? [];

  async function save() {
    setBusy(true);
    try {
      const next = await api.saveFindingPacket(
        findingId,
        packet.asset_id,
        { raw_request: draft, raw_response: draftResponse },
        contextTask,
      );
      onChanged(next);
      setEditing(false);
      toast.success("报文已保存并重新校验");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    try {
      await api.deleteFindingPacket(findingId, packet.asset_id, contextTask);
      // 删除只影响这一份；重新拉一次列表，让接口槽位回到「未生成」。
      const next = await api.findingPackets(findingId, contextTask);
      onChanged(next);
      toast.success("已清除该接口的推演报文");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const actions = (
    <>
      <Button
        variant="ghost"
        size="xs"
        onClick={() => api.downloadFindingPacket(findingId, "request", packet.raw_request)}
      >
        <DownloadIcon data-icon="inline-start" />
        下载 .http
      </Button>
      {!editing && (
        <Tooltip>
          <TooltipTrigger asChild>
            <Button
              variant="ghost"
              size="icon-xs"
              className="@sm/packet:w-auto @sm/packet:gap-1 @sm/packet:px-1.5"
              aria-label="人工修订"
              disabled={busy}
              onClick={() => setEditing(true)}
            >
              <PencilIcon />
              <span className="@sm/packet:inline hidden">人工修订</span>
            </Button>
          </TooltipTrigger>
          <TooltipContent side="bottom">人工修订</TooltipContent>
        </Tooltip>
      )}
      <Tooltip>
        <TooltipTrigger asChild>
          <Button
            variant="ghost"
            size="icon-xs"
            className="@sm/packet:w-auto @sm/packet:gap-1 @sm/packet:px-1.5"
            aria-label="清除"
            disabled={busy}
            onClick={() => void remove()}
          >
            <Trash2Icon />
            <span className="@sm/packet:inline hidden">清除</span>
          </Button>
        </TooltipTrigger>
        <TooltipContent side="bottom">清除报文</TooltipContent>
      </Tooltip>
    </>
  );

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-muted-foreground text-xs">
        <span className="flex min-w-0 items-start gap-1.5">
          <InfoIcon className="mt-px size-3.5 shrink-0" />
          <span className="wrap-anywhere min-w-0">
            未实际发送，不作为漏洞证据
            {packet.generator ? ` · 生成者：${packet.generator}` : ""}
            {packet.revision > 1 ? ` · 第 ${packet.revision} 版` : ""}
          </span>
        </span>
        {packet.valid ? <Badge variant="outline">校验通过</Badge> : null}
      </div>

      {errors.length > 0 ? (
        <Alert variant="destructive" className="rounded-md bg-destructive/5">
          <TriangleAlertIcon className="size-3.5" />
          <AlertTitle className="text-xs">校验未通过</AlertTitle>
          <AlertDescription className="text-xs group-has-[>svg]/alert:col-start-2">
            <ul className="list-disc pl-4">
              {errors.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}

      {warnings.length > 0 ? (
        <Alert className="rounded-md bg-muted/35">
          <TriangleAlertIcon className="size-3.5 text-muted-foreground" />
          <AlertTitle className="text-xs">需要人工确认</AlertTitle>
          <AlertDescription className="text-xs group-has-[>svg]/alert:col-start-2">
            <ul className="list-disc pl-4">
              {warnings.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}

      {editing ? (
        <div className="@container/packet flex min-w-0 flex-col gap-2">
          <div className="flex flex-wrap items-center justify-end gap-0.5">{actions}</div>
          <Textarea
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            spellCheck={false}
            className="min-h-56 font-mono text-xs"
            aria-label="请求报文"
          />
          <Textarea
            value={draftResponse}
            onChange={(event) => setDraftResponse(event.target.value)}
            spellCheck={false}
            placeholder="可选：响应报文"
            className="min-h-32 font-mono text-xs"
            aria-label="响应报文"
          />
          <div className="flex items-center justify-end gap-1.5">
            <Button variant="ghost" size="sm" disabled={busy} onClick={() => setEditing(false)}>
              取消
            </Button>
            <Button size="sm" disabled={busy || !draft.trim()} onClick={() => void save()}>
              保存并重新校验
            </Button>
          </div>
        </div>
      ) : (
        <HttpCodeBlock raw={packet.raw_request} toolbar={{ label: "请求报文", actions }} />
      )}

      {packet.raw_response && !editing ? (
        <details className="group/response overflow-hidden rounded-md border open:bg-muted/20">
          <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-2 gap-y-1 px-3 py-2 font-medium text-xs hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset">
            <ChevronRightIcon className="size-3.5 shrink-0 text-muted-foreground group-open/response:rotate-90" />
            预期响应
            <span className="font-normal text-muted-foreground">推演结果</span>
          </summary>
          <div className="px-3 pb-3">
            <HttpCodeBlock raw={packet.raw_response} toolbar={{ label: "响应报文" }} />
          </div>
        </details>
      ) : null}

      {packet.grounded_refs.length > 0 || packet.assumptions.length > 0 ? (
        <div className="flex flex-wrap gap-x-6 gap-y-3 border-t pt-3 text-muted-foreground text-xs">
          {packet.grounded_refs.length > 0 ? (
            <div className="min-w-0 flex-[1_1_15rem]">
              <p className="font-medium text-foreground">源码依据</p>
              <ul className="mt-1 list-disc space-y-1 pl-4">
                {packet.grounded_refs.map((item) => (
                  <li key={item} className="wrap-anywhere font-mono">
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
          {packet.assumptions.length > 0 ? (
            <div className="min-w-0 flex-[1_1_12rem]">
              <p className="font-medium text-foreground">假设</p>
              <ul className="mt-1 list-disc space-y-1 pl-4">
                {packet.assumptions.map((item) => (
                  <li key={item} className="wrap-anywhere">
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
