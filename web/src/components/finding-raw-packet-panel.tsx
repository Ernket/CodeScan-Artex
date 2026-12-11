"use client";

import * as React from "react";

import {
  ArrowDownLeftIcon,
  ArrowUpRightIcon,
  ChevronRightIcon,
  DownloadIcon,
  InfoIcon,
  PackageOpenIcon,
} from "lucide-react";
import { toast } from "sonner";

import { LlmRetestPacketView } from "@/components/finding-llm-packet";
import { FindingPacketComposer } from "@/components/finding-packet-composer";
import { HttpCodeBlock } from "@/components/http-code-block";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type {
  Finding,
  FindingPacket,
  FindingPacketInterface,
  FindingPackets,
  FindingRawPacket,
  FindingTraffic,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const SIDES = ["request", "response"] as const;
type Side = (typeof SIDES)[number];

// 与「关联流量」卡片同一套用途措辞，避免同一个绑定在两处叫法不同。
const ROLE_LABELS: Record<string, string> = {
  baseline: "正常对照",
  proof: "漏洞证明",
  verification: "补充验证",
  supporting: "辅助证据",
};

function roleLabel(role: string) {
  return ROLE_LABELS[role] ?? role;
}

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

// 接口模板：漏洞没有绑定真实流量、也还没有任何推演报文时（纯代码审计结论很常见），
// 用锚定接口拼一份可直接粘贴的最小请求报文，至少把方法、路径、Host 和权限前提交代清楚。
function interfaceTemplate(finding: Finding): string | null {
  const label = (finding.interface ?? "").trim();
  if (!label) return null;
  const space = label.indexOf(" ");
  if (space <= 0) return null;
  const method = label.slice(0, space).toUpperCase();
  const url = label.slice(space + 1).trim();
  let path = url;
  let host = "";
  try {
    const parsed = new URL(url);
    host = parsed.host;
    path = `${parsed.pathname}${parsed.search}` || "/";
  } catch {
    // 非标准 URL：原样当作路径，Host 留空让使用者自己补。
  }
  const lines = [`${method} ${path} HTTP/1.1`];
  if (host) lines.push(`Host: ${host}`);
  lines.push("User-Agent: Mozilla/5.0 (artex-retest)");
  lines.push("Accept: */*");
  if (finding.permission) lines.push(`X-Required-Permission: ${finding.permission}`);
  lines.push("Cookie: <按所需权限准备会话 Cookie>");
  if (method !== "GET" && method !== "HEAD") {
    lines.push("Content-Type: application/json");
    lines.push("");
    lines.push("{}");
  } else {
    lines.push("");
  }
  return lines.join("\n");
}

// FindingRawPacketPanel 展示漏洞绑定的完整原始报文（起始行 + 头部 + 空行 + 正文），
// 用 HttpCodeBlock 渲染，自带「复制报文」按钮，可直接粘贴到 Repeater/curl 复测。
//
// 一个漏洞常常锚定多个接口（同一个漏洞方法被多个入口调用）。报文里写死了 Host、路径与
// 请求参数，**一份报文只可能对应一个接口**，所以这里按接口列槽位：每个接口各占一行，
// 没有报文的接口照样列出来并标注「未生成」。否则一份报文会被读成覆盖了全部涉及资产，
// 复测时就会漏测——这正是改造前的问题。
export function FindingRawPacketPanel({ finding, contextTask }: { finding: Finding; contextTask?: string }) {
  const findingId = finding.finding_id ?? "";
  const [traffic, setTraffic] = React.useState<FindingTraffic | null>(null);
  const [bindingId, setBindingId] = React.useState<string | null>(null);
  const [side, setSide] = React.useState<Side>("request");
  const [packet, setPacket] = React.useState<FindingRawPacket | null>(null);
  const [packets, setPackets] = React.useState<FindingPacket[]>([]);
  const [interfaces, setInterfaces] = React.useState<FindingPacketInterface[]>([]);
  const [packetsLoaded, setPacketsLoaded] = React.useState(false);
  const [openAsset, setOpenAsset] = React.useState<string | null>(null);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [downloading, setDownloading] = React.useState(false);

  const applyPackets = React.useCallback((next: FindingPackets) => {
    setPackets(next.packets);
    setInterfaces(next.interfaces);
  }, []);

  React.useEffect(() => {
    if (!findingId) return;
    let active = true;
    setTraffic(null);
    setError("");
    api
      .findingTraffic(findingId, contextTask)
      .then((value) => {
        if (!active) return;
        setTraffic(value);
        setBindingId(value.bindings[0]?.id ?? null);
      })
      .catch((e: Error) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [findingId, contextTask]);

  // 推演报文与真实流量并行读取：两者互不阻塞，
  // 展示时再按「真实抓包 > 推演报文 > 接口模板」的优先级取舍。
  // 一次读回全部报文与接口槽位，页面才能算出「还差几个接口」。
  React.useEffect(() => {
    if (!findingId) return;
    let active = true;
    setPackets([]);
    setInterfaces([]);
    setPacketsLoaded(false);
    setOpenAsset(null);
    api
      .findingPackets(findingId, contextTask)
      .then((value) => {
        if (!active) return;
        applyPackets(value);
        setOpenAsset(value.interfaces.find((item) => item.has_packet)?.asset_id ?? null);
        setPacketsLoaded(true);
      })
      .catch(() => {
        // 推演报文只是兜底展示：读不到时静默回退到接口模板，不打扰使用者。
        if (active) setPacketsLoaded(true);
      });
    return () => {
      active = false;
    };
  }, [findingId, contextTask, applyPackets]);

  React.useEffect(() => {
    if (!findingId || !bindingId) {
      setPacket(null);
      return;
    }
    let active = true;
    setPacket(null);
    setLoading(true);
    setError("");
    api
      .findingTrafficRaw(findingId, bindingId, side, contextTask)
      .then((value) => {
        if (active) setPacket(value);
      })
      .catch((e: Error) => {
        if (active) {
          setPacket(null);
          setError(e.message);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [findingId, bindingId, side, contextTask]);

  const template = interfaceTemplate(finding);
  const binding = traffic?.bindings.find((b) => b.id === bindingId) ?? traffic?.bindings[0] ?? null;
  let source: string | null = null;
  if (traffic?.bindings.length) source = "真实抓包";
  else if (traffic && packetsLoaded) {
    if (interfaces.length || packets.length) source = "非抓包证据";
    else if (template) source = "接口模板";
  }

  // 没有绑定流量时的兜底：有锚定接口就给出复测模板，否则说明现状；
  // 两条路径都保留「未指定接口」的人工补写入口——历史/区间审计不采集运行时流量，
  // 没有这一步，这类漏洞的原始数据包就彻底变成只读空面板。
  function renderWithoutTraffic() {
    return (
      <div className="grid gap-3">
        {template ? (
          <>
            <Alert>
              <InfoIcon />
              <AlertDescription className="text-xs">
                按锚定接口生成的模板，非抓包证据。{finding.permission ? `所需权限：${finding.permission}。` : ""}
              </AlertDescription>
            </Alert>
            <HttpCodeBlock raw={template} toolbar={{ label: "请求模板" }} />
          </>
        ) : (
          <Empty className="border bg-muted/15">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <PackageOpenIcon />
              </EmptyMedia>
              <EmptyTitle>暂无原始数据包</EmptyTitle>
              <EmptyDescription>该漏洞未绑定流量证据，也未锚定接口。</EmptyDescription>
            </EmptyHeader>
          </Empty>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-dashed px-3 py-2.5">
          <div className="grid min-w-0 gap-0.5">
            <p className="text-xs font-medium">人工补写复测报文</p>
            <p className="text-muted-foreground text-xs">
              静态审计没有抓包流量时，可直接粘贴一份完整请求报文；保存后会按同一套规则重新校验。
            </p>
          </div>
          <FindingPacketComposer
            findingId={findingId}
            assetId="0"
            assetLabel="未指定接口"
            contextTask={contextTask}
            onChanged={applyPackets}
          />
        </div>
      </div>
    );
  }

  // 当前方向的报文：加载中显示骨架，取不到时给出说明。
  function renderPacket() {
    if (loading) return <Skeleton className="h-36 w-full rounded-md" />;
    if (packet) {
      return (
        <HttpCodeBlock
          raw={packet.raw}
          toolbar={{
            label: (
              <div className="flex flex-wrap items-center gap-2">
                <span>{side === "request" ? "请求报文" : "响应报文"}</span>
                <span className="font-mono text-muted-foreground tabular-nums">{fmtBytes(packet.bytes)}</span>
                {packet.truncated ? (
                  <Badge variant="outline" title="下载 .http 可获取完整报文">
                    正文超 1 MB，已截断
                  </Badge>
                ) : null}
                {packet.binary ? <Badge variant="outline">二进制正文</Badge> : null}
              </div>
            ),
            actions: (
              <Button variant="ghost" size="xs" onClick={() => void download()} disabled={downloading}>
                <DownloadIcon data-icon="inline-start" />
                下载 .http
              </Button>
            ),
          }}
        />
      );
    }
    return <p className="text-muted-foreground text-sm">（未取到该方向的报文）</p>;
  }

  async function download() {
    if (!findingId || !bindingId) return;
    setDownloading(true);
    try {
      await api.downloadFindingTrafficRaw(findingId, bindingId, side, contextTask);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setDownloading(false);
    }
  }

  // 有绑定流量时：证据切换 + 请求/响应切换 + 完整报文。
  function renderTraffic() {
    if (!traffic) return null;
    return (
      <>
        {packets.length > 0 ? (
          <p className="text-muted-foreground text-xs">
            另有 {packets.length} 份推演报文（非抓包证据），当前优先展示真实抓包。
          </p>
        ) : null}
        <Tabs
          value={side}
          className="min-w-0 gap-3"
          onValueChange={(value) => {
            if (value === side) return;
            setPacket(null);
            setLoading(true);
            setSide(value as Side);
          }}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            {traffic.bindings.length > 1 && (
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <span className="mr-0.5 text-muted-foreground text-xs">证据</span>
                {traffic.bindings.map((item, index) => (
                  <Button
                    key={item.id}
                    variant={item.id === bindingId ? "secondary" : "outline"}
                    size="xs"
                    aria-pressed={item.id === bindingId}
                    onClick={() => {
                      if (item.id === bindingId) return;
                      setPacket(null);
                      setLoading(true);
                      setBindingId(item.id);
                    }}
                  >
                    <span className="text-muted-foreground tabular-nums">#{index + 1}</span>
                    {roleLabel(item.role)}
                  </Button>
                ))}
              </div>
            )}
            {traffic.bindings.length === 1 && binding && (
              <span className="text-muted-foreground text-xs">{roleLabel(binding.role)}</span>
            )}
            <TabsList aria-label="报文方向">
              <TabsTrigger value="request">
                <ArrowUpRightIcon className="size-3.5" />
                请求
              </TabsTrigger>
              <TabsTrigger value="response">
                <ArrowDownLeftIcon className="size-3.5" />
                响应
              </TabsTrigger>
            </TabsList>
          </div>
          {binding ? (
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
              <Badge variant="secondary" className="font-mono">
                {binding.snapshot.method}
              </Badge>
              <span className="wrap-anywhere min-w-0 flex-1 font-mono text-muted-foreground text-xs">
                {binding.snapshot.url}
              </span>
              <Badge variant="outline" className="font-mono">
                HTTP {binding.snapshot.status}
              </Badge>
            </div>
          ) : null}
          {SIDES.map((value) => (
            <TabsContent key={value} value={value} className="min-w-0">
              {value === side ? renderPacket() : null}
            </TabsContent>
          ))}
        </Tabs>
      </>
    );
  }

  // 一个接口槽位：有报文就展开看/改，没报文就明说「未生成」。
  function renderSlot(it: FindingPacketInterface, p: FindingPacket | null, single: boolean) {
    const open = single || openAsset === it.asset_id;
    const Row = single ? "div" : "button";
    return (
      <div key={it.asset_id} className="min-w-0 overflow-hidden rounded-md border">
        <Row
          {...(single
            ? {}
            : {
                type: "button" as const,
                "aria-expanded": open,
                onClick: () => setOpenAsset(open ? null : it.asset_id),
              })}
          className={cn(
            "flex min-h-10 w-full flex-wrap items-center justify-between gap-x-3 gap-y-1 px-3 py-2 text-left",
            open && "border-b bg-muted/35",
            !single &&
              "cursor-pointer hover:bg-muted/55 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset",
          )}
        >
          <span className="flex min-w-0 flex-[1_1_10rem] items-center gap-1.5">
            {single ? null : (
              <ChevronRightIcon className={cn("size-3.5 shrink-0 text-muted-foreground", open && "rotate-90")} />
            )}
            <span className="wrap-anywhere min-w-0 font-medium font-mono text-xs">{it.label}</span>
          </span>
          <span className="flex flex-wrap items-center gap-1.5">
            {p ? (
              <>
                {p.valid ? null : <Badge variant="destructive">未通过校验</Badge>}
                <Badge variant="secondary">{p.source === "manual" ? "人工修订" : "AI 推演"}</Badge>
              </>
            ) : (
              <Badge variant="outline">未生成</Badge>
            )}
          </span>
        </Row>
        {open && (
          <div className="min-w-0 p-3">
            {p ? (
              <LlmRetestPacketView
                findingId={findingId}
                packet={p}
                contextTask={contextTask}
                onChanged={applyPackets}
              />
            ) : (
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-muted-foreground text-xs">该接口尚无复测报文。</p>
                <FindingPacketComposer
                  findingId={findingId}
                  assetId={it.asset_id}
                  assetLabel={it.label}
                  contextTask={contextTask}
                  onChanged={applyPackets}
                />
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  // 推演报文区：逐接口列槽位 + 覆盖度汇总。没有声明接口的那一份单独摆出来，
  // 它无法对应到任何一个涉及接口，不能混进接口列表里冒充「已覆盖」。
  function renderLlmPackets() {
    const byAsset = new Map(packets.filter((p) => p.asset_id !== "0").map((p) => [p.asset_id, p]));
    const unassigned = packets.find((p) => p.asset_id === "0") ?? null;
    const covered = interfaces.filter((it) => byAsset.has(it.asset_id)).length;
    const missing = interfaces.length - covered;
    const single = interfaces.length === 1;
    // 历史/区间审计没有可锚定的接口资产，报文天然只能按「未指定接口」保存；
    // 这是预期状态，不能沿用普通任务的红色「未指定接口」错误提示。
    const historyAudit = Boolean(finding.history_impact);

    return (
      <>
        {interfaces.length > 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-muted-foreground text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span>
                报文覆盖{" "}
                <strong className="font-medium text-foreground tabular-nums">
                  {covered} / {interfaces.length}
                </strong>
              </span>
              {missing > 0 ? <Badge variant="outline">未生成 {missing}</Badge> : null}
            </div>
            <span>每份报文仅对应一个接口</span>
          </div>
        ) : null}

        {interfaces.map((it) => renderSlot(it, byAsset.get(it.asset_id) ?? null, single))}

        {unassigned ? (
          <div className="flex flex-col gap-2.5 rounded-md border border-dashed px-3 py-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs font-medium">
                {historyAudit ? "历史审计报文" : "未指定接口的报文"}
              </span>
              <Badge variant={historyAudit ? "outline" : "destructive"}>
                {historyAudit ? "未锚定接口" : "未指定接口"}
              </Badge>
            </div>
            <p className="text-muted-foreground text-xs">
              {historyAudit
                ? "历史/区间审计不采集资产锚点，报文按「未指定接口」保存，不计入接口覆盖。"
                : "未关联已登记接口，不计入接口覆盖。"}
            </p>
            <LlmRetestPacketView
              findingId={findingId}
              packet={unassigned}
              contextTask={contextTask}
              onChanged={applyPackets}
            />
          </div>
        ) : null}
      </>
    );
  }

  // 主内容：没有独立记录 id / 还在加载 / 有真实抓包 / 有推演报文或接口槽位 / 退回复测模板。
  function renderBody() {
    if (!findingId) {
      return <p className="text-muted-foreground text-sm">该漏洞没有独立记录 ID，无法读取报文。</p>;
    }
    if (traffic === null || !packetsLoaded) return <Skeleton className="h-40 w-full" />;
    if (traffic.bindings.length > 0) return renderTraffic();
    if (interfaces.length > 0 || packets.length > 0) return renderLlmPackets();
    return renderWithoutTraffic();
  }

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle>原始数据包</CardTitle>
        {source ? <Badge variant="outline">{source}</Badge> : null}
      </CardHeader>
      <CardContent className="flex min-w-0 flex-col gap-3">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {renderBody()}
      </CardContent>
    </Card>
  );
}
