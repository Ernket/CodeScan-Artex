"use client";

import * as React from "react";

import {
  ActivityIcon,
  CheckIcon,
  ClockIcon,
  CopyIcon,
  FileTextIcon,
  FolderOpenIcon,
  InfoIcon,
  KeyRoundIcon,
  LinkIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  Trash2Icon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { MCPAccessOverview, MCPAccessToken, MCPIssuedToken } from "@/lib/types";
import { cn } from "@/lib/utils";

const EXPIRY_OPTIONS = [7, 30, 90, 180, 365];

const TOOL_HINTS: Record<string, { icon: React.ElementType; hint: string }> = {
  list_projects: { icon: FolderOpenIcon, hint: "先定位当前令牌可见的项目 ID" },
  get_project: { icon: ActivityIcon, hint: "漏洞分级、分类与接口标注覆盖率" },
  search_findings: { icon: SearchIcon, hint: "问题类型 + 关键词混合检索，如「越权、未授权」" },
  get_finding: { icon: FileTextIcon, hint: "查看证据、报告与关联接口" },
  list_endpoints: { icon: LinkIcon, hint: "按项目查看接口权限画像" },
  get_endpoint: { icon: ShieldAlertIcon, hint: "查看判断依据线索与关联漏洞" },
};

const TOKEN_STATUS: Record<string, { label: string; className: string }> = {
  active: {
    label: "有效",
    className: "border-emerald-500/20 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
  expired: {
    label: "已过期",
    className: "border-amber-500/20 bg-amber-500/10 text-amber-700 dark:text-amber-400",
  },
  revoked: {
    label: "已撤销",
    className: "border-border bg-muted text-muted-foreground",
  },
};

function fmtTime(value?: string): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function serviceDescription(enabled: boolean, isAdmin: boolean): string {
  if (enabled) {
    return "拥有有效令牌的用户可以通过 Streamable HTTP 调用 6 个只读工具；每次调用都会按账号当前权限校验并记录审计。";
  }
  if (isAdmin) {
    return "开启后，持有有效个人访问令牌的用户才能调用 /mcp；不开启时该入口不对外可用。";
  }
  return "请联系管理员在「MCP 接入」页面开启服务。你仍然可以提前创建和管理自己的访问令牌。";
}

async function writeClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // HTTP intranet deployments may deny the async clipboard API; use the fallback.
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export default function MCPAccessPage() {
  const [data, setData] = React.useState<MCPAccessOverview | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [loadError, setLoadError] = React.useState("");
  const [origin, setOrigin] = React.useState("");
  const [toggling, setToggling] = React.useState(false);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [name, setName] = React.useState("");
  const [days, setDays] = React.useState("90");
  const [restrict, setRestrict] = React.useState(false);
  const [projectIDs, setProjectIDs] = React.useState<Set<number>>(new Set());
  const [creating, setCreating] = React.useState(false);
  const [issued, setIssued] = React.useState<MCPIssuedToken | null>(null);
  const [revokeTarget, setRevokeTarget] = React.useState<MCPAccessToken | null>(null);
  const [revoking, setRevoking] = React.useState(false);
  const [copied, setCopied] = React.useState<"url" | "token" | null>(null);

  React.useEffect(() => {
    setOrigin(window.location.origin);
  }, []);

  const load = React.useCallback(async (silent = false) => {
    if (silent) setRefreshing(true);
    else setLoading(true);
    try {
      const next = await api.mcpAccess();
      setData(next);
      setLoadError("");
    } catch (e) {
      setLoadError((e as Error).message || "加载失败");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const endpoint = `${origin || (typeof window !== "undefined" ? window.location.origin : "")}/mcp`;

  async function copy(text: string, kind: "url" | "token", label: string) {
    const ok = await writeClipboard(text);
    if (ok) {
      setCopied(kind);
      window.setTimeout(() => setCopied((c) => (c === kind ? null : c)), 1600);
      toast.success(`${label}已复制`);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  async function toggleService(enabled: boolean) {
    setToggling(true);
    try {
      const res = await api.setMCPAccessEnabled(enabled);
      setData((prev) => (prev ? { ...prev, enabled: res.enabled } : prev));
      toast.success(res.enabled ? "只读 MCP 服务已开启" : "MCP 服务已关闭");
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setToggling(false);
    }
  }

  function openCreate() {
    setIssued(null);
    setName("");
    setDays(String(data?.default_expiry_days ?? 90));
    setRestrict(false);
    setProjectIDs(new Set());
    setCreateOpen(true);
  }

  function handleCreateOpenChange(open: boolean) {
    if (creating) return;
    setCreateOpen(open);
    if (!open) {
      setIssued(null);
      setName("");
      setProjectIDs(new Set());
      setRestrict(false);
    }
  }

  function toggleProject(id: number, checked: boolean) {
    setProjectIDs((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function createToken() {
    const trimmed = name.trim();
    if (!trimmed) {
      toast.error("请填写令牌名称，以便区分用途");
      return;
    }
    if (restrict && projectIDs.size === 0) {
      toast.error("请至少选择一个允许访问的项目");
      return;
    }
    setCreating(true);
    try {
      const res = await api.createMCPAccessToken({
        name: trimmed,
        expires_in_days: Number(days),
        project_ids: restrict ? Array.from(projectIDs).sort((a, b) => a - b) : [],
      });
      setIssued(res);
      toast.success("访问令牌已创建");
      void load(true);
    } catch (e) {
      toast.error(`创建失败：${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  }

  async function revokeToken() {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await api.revokeMCPAccessToken(revokeTarget.id);
      toast.success(`已撤销「${revokeTarget.name}」`);
      setRevokeTarget(null);
      void load(true);
    } catch (e) {
      toast.error(`撤销失败：${(e as Error).message}`);
    } finally {
      setRevoking(false);
    }
  }

  if (loading && !data) {
    return (
      <div className="flex min-h-[55vh] items-center justify-center">
        <div className="flex items-center gap-2 text-muted-foreground text-sm">
          <Spinner className="size-4" />
          正在加载 MCP 接入信息…
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="mx-auto flex min-h-[55vh] max-w-md flex-col items-center justify-center text-center">
        <div className="mb-3 flex size-11 items-center justify-center rounded-full bg-destructive/10 text-destructive">
          <TriangleAlertIcon className="size-5" />
        </div>
        <div className="font-medium">无法加载 MCP 接入信息</div>
        <p className="mt-1 text-muted-foreground text-sm">{loadError || "请稍后重试"}</p>
        <Button className="mt-4" variant="outline" onClick={() => void load()}>
          <RefreshCwIcon /> 重试
        </Button>
      </div>
    );
  }

  const activeTokens = data.tokens.filter((t) => t.status === "active").length;
  const enabled = data.enabled;
  const projectName = (id: number) => data.projects.find((p) => p.id === id)?.display_name ?? `项目 #${id}`;

  return (
    <div className="mx-auto w-full max-w-[1440px] space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-primary/10 text-primary ring-1 ring-primary/15">
            <LinkIcon className="size-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="font-semibold text-xl tracking-tight">MCP 接入</h1>
              <Badge variant="outline" className="border-primary/20 bg-primary/5 text-primary">
                只读
              </Badge>
            </div>
            <p className="mt-0.5 text-muted-foreground text-sm">
              让 AI 助手在权限范围内查询项目漏洞、问题类型与接口权限画像。
            </p>
          </div>
        </div>
        <Button
          variant="outline"
          size="sm"
          className="self-start sm:self-auto"
          onClick={() => void load(true)}
          disabled={refreshing}
        >
          <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
          刷新
        </Button>
      </div>

      <Card
        className={cn(
          "gap-0 rounded-xl py-0 ring-1",
          enabled ? "bg-emerald-500/[0.045] ring-emerald-500/20" : "bg-amber-500/[0.045] ring-amber-500/25",
        )}
      >
        <CardContent className="flex flex-col gap-4 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div
              className={cn(
                "mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg",
                enabled
                  ? "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
                  : "bg-amber-500/10 text-amber-600 dark:text-amber-400",
              )}
            >
              {enabled ? <ShieldCheckIcon className="size-4.5" /> : <TriangleAlertIcon className="size-4.5" />}
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2 font-medium">
                {enabled ? "只读服务已开启" : "服务尚未开启"}
                <span className="relative flex size-1.5">
                  {enabled && (
                    <span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-500 opacity-60" />
                  )}
                  <span
                    className={cn(
                      "relative inline-flex size-1.5 rounded-full",
                      enabled ? "bg-emerald-500" : "bg-amber-500",
                    )}
                  />
                </span>
              </div>
              <p className="mt-1 text-muted-foreground text-sm">{serviceDescription(enabled, data.is_admin)}</p>
            </div>
          </div>
          {data.is_admin && (
            <div className="flex shrink-0 items-center gap-3 self-end rounded-lg bg-background/60 px-3 py-2 ring-1 ring-foreground/8 sm:self-auto">
              <div className="leading-tight">
                <div className="font-medium text-sm">对外服务</div>
                <div className="text-muted-foreground text-xs">{enabled ? "管理员已启用" : "默认关闭"}</div>
              </div>
              <Switch
                checked={enabled}
                onCheckedChange={(checked) => void toggleService(!!checked)}
                disabled={toggling}
                aria-label="开启或关闭只读 MCP 服务"
              />
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-5">
          <Card>
            <CardHeader className="border-b">
              <div className="flex items-center gap-2">
                <KeyRoundIcon className="size-4 text-muted-foreground" />
                <CardTitle>访问令牌</CardTitle>
                <Badge variant="secondary" className="ml-0.5 font-normal text-[11px]">
                  {activeTokens} 个有效
                </Badge>
              </div>
              <CardDescription>
                令牌代表你的账号身份，只继承你当前可见的项目；权限变化或撤销后立即生效。
              </CardDescription>
              <div className="col-start-2 row-span-3 row-start-1 self-start justify-self-end">
                <Button size="sm" onClick={openCreate} disabled={activeTokens >= data.token_limit}>
                  <PlusIcon className="size-3.5" /> 创建令牌
                </Button>
              </div>
            </CardHeader>
            <CardContent className="pt-4">
              {data.tokens.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-lg border border-dashed px-6 py-10 text-center">
                  <div className="mb-3 flex size-11 items-center justify-center rounded-full bg-muted">
                    <KeyRoundIcon className="size-5 text-muted-foreground" />
                  </div>
                  <div className="font-medium">还没有访问令牌</div>
                  <p className="mt-1 max-w-sm text-muted-foreground text-sm">
                    创建一个个人令牌，然后把它作为 Authorization 请求头填入支持 Streamable HTTP 的 MCP 客户端。
                  </p>
                  <Button className="mt-4" variant="outline" size="sm" onClick={openCreate}>
                    <PlusIcon className="size-3.5" /> 创建第一个令牌
                  </Button>
                </div>
              ) : (
                <div className="divide-y overflow-hidden rounded-lg border">
                  {data.tokens.map((token) => {
                    const meta = TOKEN_STATUS[token.status] ?? TOKEN_STATUS.revoked;
                    return (
                      <div
                        key={token.id}
                        className={cn(
                          "flex flex-col gap-3 p-4 transition-colors sm:flex-row sm:items-start sm:justify-between",
                          token.status !== "active" && "bg-muted/25",
                        )}
                      >
                        <div className="flex min-w-0 items-start gap-3">
                          <div
                            className={cn(
                              "mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg",
                              token.status === "active"
                                ? "bg-primary/10 text-primary"
                                : "bg-muted text-muted-foreground",
                            )}
                          >
                            <KeyRoundIcon className="size-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="truncate font-medium">{token.name}</span>
                              <Badge variant="outline" className={cn("h-[18px] px-1.5 text-[10px]", meta.className)}>
                                {meta.label}
                              </Badge>
                            </div>
                            <code className="mt-1 block font-mono text-muted-foreground text-xs">{token.prefix}</code>
                            <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground text-xs">
                              <span className="inline-flex items-center gap-1">
                                <ClockIcon className="size-3" />
                                {token.status === "revoked"
                                  ? `撤销于 ${fmtTime(token.revoked_at)}`
                                  : `到期 ${fmtTime(token.expires_at)}`}
                              </span>
                              <span>最近使用 {fmtTime(token.last_used_at)}</span>
                            </div>
                            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
                              <span className="text-muted-foreground">项目范围</span>
                              {token.project_ids.length === 0 ? (
                                <span className="rounded-md bg-muted px-1.5 py-0.5 text-foreground/80">
                                  全部可见项目
                                </span>
                              ) : (
                                token.project_ids.slice(0, 3).map((id) => (
                                  <span
                                    key={id}
                                    className="max-w-[220px] truncate rounded-md bg-muted px-1.5 py-0.5 text-foreground/80"
                                    title={projectName(id)}
                                  >
                                    {projectName(id)}
                                  </span>
                                ))
                              )}
                              {token.project_ids.length > 3 && (
                                <span className="text-muted-foreground">等 {token.project_ids.length} 个</span>
                              )}
                            </div>
                          </div>
                        </div>
                        {token.status === "active" && (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="self-end text-muted-foreground hover:text-destructive sm:self-start"
                            onClick={() => setRevokeTarget(token)}
                          >
                            <Trash2Icon className="size-3.5" /> 撤销
                          </Button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="border-b">
              <div className="flex items-center gap-2">
                <ActivityIcon className="size-4 text-muted-foreground" />
                <CardTitle>最近调用</CardTitle>
              </div>
              <CardDescription>
                仅记录谁在何时调用了哪个工具及结果规模，不保存令牌、报告正文或证据内容。
              </CardDescription>
            </CardHeader>
            <CardContent className="pt-4">
              {data.audit.length === 0 ? (
                <div className="flex flex-col items-center justify-center rounded-lg border border-dashed px-6 py-8 text-center">
                  <ActivityIcon className="mb-2 size-5 text-muted-foreground/50" />
                  <div className="font-medium text-sm">暂无调用记录</div>
                  <p className="mt-1 text-muted-foreground text-xs">
                    配置客户端并发送第一次查询后，调用记录会显示在这里。
                  </p>
                </div>
              ) : (
                <div className="overflow-x-auto rounded-lg border">
                  <div className="min-w-[690px]">
                    <div className="grid grid-cols-[minmax(0,1fr)_46px_minmax(104px,auto)_50px_54px_122px] items-center gap-3 border-b bg-muted/35 px-4 py-2.5 font-medium text-muted-foreground text-xs">
                      <span>工具</span>
                      <span>项目</span>
                      <span>结果</span>
                      <span>耗时</span>
                      <span>状态</span>
                      <span className="text-right">时间</span>
                    </div>
                    <div className="divide-y">
                      {data.audit.map((item) => (
                        <div
                          key={item.id}
                          className="grid grid-cols-[minmax(0,1fr)_46px_minmax(104px,auto)_50px_54px_122px] items-center gap-3 px-4 py-2.5 text-xs"
                        >
                          <span className="truncate font-mono text-[11px] text-foreground/90">{item.tool}</span>
                          <span className="text-muted-foreground tabular-nums">
                            {item.project_id ? `#${item.project_id}` : "—"}
                          </span>
                          <span className="text-muted-foreground tabular-nums">
                            {item.success ? `${item.result_count} 条` : item.error_code || "失败"}
                          </span>
                          <span className="text-muted-foreground tabular-nums">{item.duration_ms} ms</span>
                          <span
                            className={cn(
                              "inline-flex items-center gap-1.5",
                              item.success ? "text-emerald-600 dark:text-emerald-400" : "text-destructive",
                            )}
                          >
                            <span
                              className={cn(
                                "size-1.5 rounded-full",
                                item.success ? "bg-emerald-500" : "bg-destructive",
                              )}
                            />
                            {item.success ? "成功" : "失败"}
                          </span>
                          <span className="text-right text-muted-foreground tabular-nums">
                            {fmtTime(item.created_at)}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>

        <div className="space-y-5">
          <Card>
            <CardHeader>
              <CardTitle>连接信息</CardTitle>
              <CardDescription>使用支持 Streamable HTTP 的 MCP 客户端。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div>
                <div className="mb-1.5 font-medium text-muted-foreground text-xs">服务地址</div>
                <div className="flex items-center gap-2 rounded-lg border bg-muted/35 p-1.5 pl-3">
                  <code className="min-w-0 flex-1 truncate font-mono text-xs" title={endpoint}>
                    {endpoint}
                  </code>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => void copy(endpoint, "url", "服务地址")}
                    aria-label="复制服务地址"
                  >
                    {copied === "url" ? (
                      <CheckIcon className="size-3.5 text-emerald-600" />
                    ) : (
                      <CopyIcon className="size-3.5" />
                    )}
                  </Button>
                </div>
              </div>
              <div className="space-y-2.5 text-sm">
                <div className="flex items-center justify-between gap-3">
                  <span className="text-muted-foreground">传输方式</span>
                  <span className="font-medium">Streamable HTTP</span>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <span className="text-muted-foreground">鉴权方式</span>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">Bearer 令牌</code>
                </div>
                <div className="flex items-center justify-between gap-3">
                  <span className="text-muted-foreground">访问范围</span>
                  <span className="font-medium">只读 · 账号可见项目</span>
                </div>
              </div>
              <div className="rounded-lg border bg-muted/25 p-3">
                <div className="mb-1.5 font-medium text-xs">请求头示例</div>
                <code className="block break-all font-mono text-[11px] leading-relaxed text-muted-foreground">
                  Authorization: Bearer artex_mcp_…
                </code>
              </div>
              <div className="flex items-start gap-2 rounded-lg bg-sky-500/[0.06] p-3 text-xs leading-relaxed text-muted-foreground ring-1 ring-sky-500/15">
                <InfoIcon className="mt-0.5 size-3.5 shrink-0 text-sky-600 dark:text-sky-400" />
                <span>令牌明文只在创建时显示一次，请妥善保存。不要放进网址、截图、代码仓库或共享对话。</span>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div className="flex items-center gap-2">
                <SearchIcon className="size-4 text-muted-foreground" />
                <CardTitle>可以查询什么</CardTitle>
              </div>
              <CardDescription>六个只读工具，不能修改漏洞、控制任务或发起扫描。</CardDescription>
            </CardHeader>
            <CardContent className="space-y-1">
              {data.tools.map((tool, idx) => {
                const hint = TOOL_HINTS[tool.name] ?? { icon: LinkIcon, hint: "" };
                const Icon = hint.icon;
                return (
                  <div
                    key={tool.name}
                    className="flex items-start gap-3 rounded-lg px-2 py-2.5 transition-colors hover:bg-muted/40"
                  >
                    <div className="flex size-7 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
                      <Icon className="size-3.5" />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-[13px] font-medium">
                        {tool.title}
                        <span className="font-mono font-normal text-[10px] text-muted-foreground/70">
                          {String(idx + 1).padStart(2, "0")}
                        </span>
                      </div>
                      <div className="mt-0.5 text-muted-foreground text-xs leading-relaxed">{hint.hint}</div>
                    </div>
                  </div>
                );
              })}
              <div className="mt-3 rounded-lg bg-amber-500/[0.06] p-3 text-xs leading-relaxed text-muted-foreground ring-1 ring-amber-500/15">
                <div className="mb-1 flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
                  <ShieldAlertIcon className="size-3.5" /> AI 判断是线索，不是定论
                </div>
                问题类型和接口所需权限可能来自审计模型，属于待核实线索；未标注不等于公开。请结合漏洞证据与源码确认。
              </div>
            </CardContent>
          </Card>
        </div>
      </div>

      <Dialog open={createOpen} onOpenChange={handleCreateOpenChange}>
        <DialogContent className="sm:max-w-lg">
          {issued ? (
            <>
              <DialogHeader>
                <div className="mb-1 flex size-10 items-center justify-center rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                  <CheckIcon className="size-5" />
                </div>
                <DialogTitle>令牌已创建，请立即保存</DialogTitle>
                <DialogDescription>
                  「{issued.item.name}」的访问令牌只会在这一次显示，关闭后平台无法再次找回。
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-3 py-1">
                <div className="rounded-lg border bg-muted/40 p-3">
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <span className="font-medium text-xs">个人访问令牌</span>
                    <Button
                      variant="outline"
                      size="xs"
                      onClick={() => issued.token && void copy(issued.token, "token", "令牌")}
                    >
                      {copied === "token" ? (
                        <CheckIcon className="size-3 text-emerald-600" />
                      ) : (
                        <CopyIcon className="size-3" />
                      )}
                      {copied === "token" ? "已复制" : "复制令牌"}
                    </Button>
                  </div>
                  <code className="block break-all font-mono text-[11px] leading-relaxed select-all">
                    {issued.token}
                  </code>
                </div>
                <div className="flex items-start gap-2 rounded-lg bg-amber-500/[0.07] p-3 text-muted-foreground text-xs leading-relaxed ring-1 ring-amber-500/20">
                  <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                  <span>
                    请把它作为 <code className="font-mono">Authorization: Bearer …</code>{" "}
                    请求头发送。不要通过网址、聊天或工单传播；泄露后请立即撤销。
                  </span>
                </div>
              </div>
              <DialogFooter>
                <Button
                  onClick={() => {
                    handleCreateOpenChange(false);
                  }}
                >
                  我已保存，关闭
                </Button>
              </DialogFooter>
            </>
          ) : (
            <>
              <DialogHeader>
                <DialogTitle>创建访问令牌</DialogTitle>
                <DialogDescription>为某个客户端或设备创建独立令牌，便于按用途撤销与追踪调用。</DialogDescription>
              </DialogHeader>
              <div className="grid gap-4 py-1">
                <div className="grid gap-2">
                  <Label htmlFor="mcp-token-name">令牌名称</Label>
                  <Input
                    id="mcp-token-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="例如：工作电脑 IDE、安全分析助手"
                    maxLength={80}
                    autoFocus
                    disabled={creating}
                  />
                  <p className="text-muted-foreground text-xs">仅用于区分用途，不会发送给被测系统。</p>
                </div>
                <div className="grid gap-2">
                  <Label>有效期</Label>
                  <Select value={days} onValueChange={setDays} disabled={creating}>
                    <SelectTrigger className="w-full">
                      <SelectValue placeholder="选择有效期" />
                    </SelectTrigger>
                    <SelectContent>
                      {EXPIRY_OPTIONS.map((value) => (
                        <SelectItem key={value} value={String(value)}>
                          {value} 天
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-muted-foreground text-xs">
                    到期后自动失效；建议按实际使用周期选择，最长 {data.max_expiry_days} 天。
                  </p>
                </div>
                <div className="grid gap-2">
                  <div className="flex items-center justify-between gap-3 rounded-lg border px-3 py-2.5">
                    <div>
                      <Label htmlFor="mcp-restrict-projects" className="font-medium">
                        仅限指定项目
                      </Label>
                      <p className="mt-0.5 text-muted-foreground text-xs">
                        {data.projects.length === 0
                          ? "当前没有可用于限定范围的活跃项目"
                          : "开启后只能查询勾选的项目；不会扩大你的原有权限。"}
                      </p>
                    </div>
                    <Switch
                      id="mcp-restrict-projects"
                      checked={restrict}
                      onCheckedChange={(checked) => setRestrict(!!checked)}
                      disabled={creating || data.projects.length === 0}
                    />
                  </div>
                  {restrict && (
                    <div className="overflow-hidden rounded-lg border">
                      <div className="flex items-center justify-between border-b bg-muted/35 px-3 py-2 text-xs">
                        <span className="text-muted-foreground">选择允许访问的项目</span>
                        <span
                          className={cn("font-medium", projectIDs.size === 0 && "text-amber-600 dark:text-amber-400")}
                        >
                          已选 {projectIDs.size} 个
                        </span>
                      </div>
                      <div className="max-h-44 space-y-0.5 overflow-y-auto p-1.5">
                        {data.projects.map((project) => {
                          const checked = projectIDs.has(project.id);
                          return (
                            <label
                              key={project.id}
                              htmlFor={`mcp-project-${project.id}`}
                              className={cn(
                                "flex cursor-pointer items-center gap-2.5 rounded-md px-2 py-2 text-sm transition-colors hover:bg-muted/50",
                                project.archived && "cursor-not-allowed opacity-55",
                              )}
                            >
                              <Checkbox
                                id={`mcp-project-${project.id}`}
                                checked={checked}
                                onCheckedChange={(state) => toggleProject(project.id, !!state)}
                                disabled={project.archived || creating}
                              />
                              <span className="min-w-0 flex-1 truncate">{project.display_name}</span>
                              <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                                #{project.id}
                              </span>
                              {project.archived && (
                                <Badge variant="outline" className="text-[10px]">
                                  已归档
                                </Badge>
                              )}
                            </label>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => handleCreateOpenChange(false)} disabled={creating}>
                  取消
                </Button>
                <Button onClick={() => void createToken()} disabled={creating}>
                  {creating ? <Spinner data-icon="inline-start" /> : <KeyRoundIcon className="size-3.5" />}
                  {creating ? "正在创建…" : "创建令牌"}
                </Button>
              </DialogFooter>
            </>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!revokeTarget} onOpenChange={(open) => !open && !revoking && setRevokeTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>撤销访问令牌？</AlertDialogTitle>
            <AlertDialogDescription>
              撤销「{revokeTarget?.name}」后，正在使用它的 MCP 客户端会立即失去访问权限，且无法恢复。其他令牌不受影响。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={revoking}>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={(e) => {
                e.preventDefault();
                void revokeToken();
              }}
              disabled={revoking}
              className="bg-destructive text-white hover:bg-destructive/90"
            >
              {revoking ? <Spinner /> : <Trash2Icon className="size-3.5" />}
              {revoking ? "正在撤销…" : "确认撤销"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
