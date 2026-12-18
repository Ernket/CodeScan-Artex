"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  ArrowDownUpIcon,
  ArrowLeftIcon,
  CheckCircle2Icon,
  CopyIcon,
  DatabaseIcon,
  SearchIcon,
  PlusIcon,
  ShieldAlertIcon,
  SparklesIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import { cn } from "@/lib/utils";
import { api } from "@/lib/api";

import { ImportFromTaskDialog } from "./_components/import-from-task-dialog";
import { KbTransferDialog } from "./_components/kb-transfer-dialog";
import { NewEntryDialog } from "./_components/new-entry-dialog";
import type { KbEntry, KbSearchResult, KbStatus } from "@/lib/types";

// ── 展示词典（枚举真源在 Go，这里只做中文标签）─────────────────────────────
const CATEGORY_LABELS: Record<string, string> = {
  rce: "RCE 命令执行",
  deserialization: "反序列化",
  "file-upload": "文件上传",
  sqli: "SQL 注入",
  unauthorized: "未授权访问",
  "auth-bypass": "认证绕过/越权",
  "weak-password": "弱口令",
  ssrf: "SSRF",
  xxe: "XXE",
  "path-traversal": "路径穿越",
  "info-leak": "信息泄露",
  privesc: "提权/横向",
  tunnel: "隧道/代理",
  methodology: "方法论/判据",
  recon: "侦察测绘",
  "frontend-reverse": "前端逆向",
  "app-audit": "应用审计笔记",
  env: "环境事实",
  waf: "WAF/封禁",
  protocol: "协议实现",
  other: "其它",
};
const KIND_LABELS: Record<string, string> = {
  poc: "POC",
  exp: "EXP",
  script: "脚本",
  template: "模板",
  payload: "载荷",
};
const POLARITY_LABELS: Record<string, string> = {
  positive: "正面",
  context: "判据/背景",
  negative: "负面",
};

function catLabel(code?: string) {
  if (!code) return "";
  return CATEGORY_LABELS[code] ?? code;
}
function kindLabel(code?: string) {
  if (!code) return "";
  return KIND_LABELS[code] ?? code;
}

function fmtDate(ts?: string) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleDateString("zh-CN", { year: "2-digit", month: "2-digit", day: "2-digit" });
}

// 一条结果行：标题 + code + 关键标签，右侧复用次数。
function EntryRow({
  e,
  tone,
  selected,
  onSelect,
}: {
  e: KbEntry;
  tone: "ammo" | "playbook" | "negative";
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "block w-full rounded-md border p-2 text-left transition-colors hover:bg-muted",
        selected && "border-primary/60 bg-accent",
      )}
    >
      <div className="flex items-start gap-2">
        <span
          className={cn(
            "mt-1.5 size-1.5 shrink-0 rounded-full",
            tone === "ammo" ? "bg-emerald-500" : tone === "negative" ? "bg-red-500" : "bg-amber-500",
          )}
        />
        <div className="min-w-0 flex-1">
          <p className="line-clamp-2 text-xs font-medium leading-5">{e.title}</p>
          <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
            <span className="truncate font-mono" title={e.code}>{e.code}</span>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1">
            {e.verified && (
              <Badge variant="secondary" className="h-4 px-1 text-[10px] font-normal">
                <CheckCircle2Icon className="size-3" />已验证
              </Badge>
            )}
            {e.category && (
              <Badge variant="outline" className="h-4 px-1 text-[10px] font-normal">{catLabel(e.category)}</Badge>
            )}
            {e.kind && (
              <Badge variant="outline" className="h-4 px-1 text-[10px] font-normal">{kindLabel(e.kind)}</Badge>
            )}
            {e.component && (
              <span className="max-w-[8rem] truncate font-mono text-[10px] text-muted-foreground" title={e.component}>{e.component}</span>
            )}
            {e.cve && <span className="font-mono text-[10px] text-muted-foreground">{e.cve}</span>}
            {e.hit_count > 0 && (
              <span className="ml-auto shrink-0 tabular-nums text-[10px] text-muted-foreground" title={`被 agent 取用 ${e.hit_count} 次`}>
                复用 {e.hit_count}
              </span>
            )}
          </div>
        </div>
      </div>
    </button>
  );
}

// 分档区块：弹药 / 打法 / 负面情报（与 agent 检索拿到的是同一套分档）。
function TierSection({
  title,
  hint,
  entries,
  tone,
  selectedCode,
  onSelect,
}: {
  title: string;
  hint: string;
  entries: KbEntry[];
  tone: "ammo" | "playbook" | "negative";
  selectedCode: string | null;
  onSelect: (e: KbEntry) => void;
}) {
  if (entries.length === 0) return null;
  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline gap-2">
        <Label className="text-xs">{title}</Label>
        <span className="text-[11px] text-muted-foreground">{entries.length} 条 · {hint}</span>
      </div>
      <div className="space-y-1.5">
        {entries.map((e) => (
          <EntryRow
            key={e.code}
            e={e}
            tone={tone}
            selected={selectedCode === e.code}
            onSelect={() => onSelect(e)}
          />
        ))}
      </div>
    </div>
  );
}

// 元信息一行（标签 + 值）。
function MetaRow({ label, value, mono }: { label: string; value?: string; mono?: boolean }) {
  if (!value) return null;
  return (
    <div className="flex gap-2 text-xs">
      <span className="w-20 shrink-0 text-muted-foreground">{label}</span>
      <span className={cn("min-w-0 break-all", mono && "font-mono")}>{value}</span>
    </div>
  );
}

export default function KnowledgeBasePage() {
  const [status, setStatus] = React.useState<KbStatus | null>(null);
  const [result, setResult] = React.useState<KbSearchResult | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [q, setQ] = React.useState("");
  const [category, setCategory] = React.useState("");
  const [createOpen, setCreateOpen] = React.useState(false);
  const [importOpen, setImportOpen] = React.useState(false);
  const [transferOpen, setTransferOpen] = React.useState(false);
  const [kind, setKind] = React.useState("");
  const [polarity, setPolarity] = React.useState("");
  const [verifiedOnly, setVerifiedOnly] = React.useState(false);
  const [searchContent, setSearchContent] = React.useState(true);
  const [limit, setLimit] = React.useState(100);

  const [selected, setSelected] = React.useState<KbEntry | null>(null);
  const [detail, setDetail] = React.useState<KbEntry | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);

  const runSearch = React.useCallback(
    (over?: Partial<{ q: string; category: string; kind: string; polarity: string; verified: boolean; content: boolean; limit: number }>) => {
      const p = {
        q: over?.q ?? q,
        category: over?.category ?? category,
        kind: over?.kind ?? kind,
        polarity: over?.polarity ?? polarity,
        verified: over?.verified ?? verifiedOnly,
        content: over?.content ?? searchContent,
        limit: over?.limit ?? limit,
      };
      setLoading(true);
      api.kbSearch({
        q: p.q.trim() || undefined,
        category: p.category || undefined,
        kind: p.kind || undefined,
        polarity: p.polarity || undefined,
        verified: p.verified || undefined,
        content: p.content,
        limit: p.limit,
      })
        .then(setResult)
        .catch((e) => toast.error("检索失败：" + (e as Error).message))
        .finally(() => setLoading(false));
    },
    [q, category, kind, polarity, verifiedOnly, searchContent, limit],
  );

  React.useEffect(() => {
    api.kbStatus()
      .then(setStatus)
      .catch((e) => toast.error("知识库状态读取失败：" + (e as Error).message))
      .finally(() => setLoading(false));
  }, []);

  // 首次加载 / 筛选条件变化即检索（q 由回车/按钮触发，避免打字打爆库）。
  React.useEffect(() => {
    if (status?.enabled) runSearch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status?.enabled, category, kind, polarity, verifiedOnly, searchContent, limit]);

  React.useEffect(() => {
    if (!selected) {
      setDetail(null);
      return;
    }
    setDetailLoading(true);
    api.kbEntry(selected.code)
      .then(setDetail)
      .catch((e) => toast.error("条目读取失败：" + (e as Error).message))
      .finally(() => setDetailLoading(false));
  }, [selected]);

  function resetFilters() {
    setQ("");
    setCategory("");
    setKind("");
    setPolarity("");
    setVerifiedOnly(false);
    setSearchContent(true);
    setLimit(100);
  }

  async function copyCode(code: string) {
    try {
      await navigator.clipboard.writeText(code);
      toast.success("已复制 code：" + code);
    } catch {
      toast.error("复制失败，请手动选择");
    }
  }

  const total = (result?.ammo.length ?? 0) + (result?.playbook.length ?? 0) + (result?.negative.length ?? 0);

  // ── 未配置态 ──────────────────────────────────────────────────────────────
  if (status && !status.enabled) {
    return (
      <div data-content-padding="false" className="flex h-[calc(100svh-3rem)] flex-col overflow-hidden">
        <div className="flex items-center gap-3 border-b px-4 py-2.5 lg:px-6">
          <div className="flex flex-col gap-0.5">
            <h1 className="text-sm font-semibold leading-tight">武器库（知识库）</h1>
            <p className="text-muted-foreground text-xs">跨靶标武器库 · agent 开局自动预查 / 命中即用 / 取用记复用</p>
          </div>
        </div>
        <div className="flex flex-1 items-center justify-center p-6">
          <div className="max-w-md space-y-3 text-center">
            <DatabaseIcon className="mx-auto size-8 text-muted-foreground" />
            <p className="text-sm font-medium">知识库未启用</p>
            <p className="text-muted-foreground text-xs leading-5">{status.hint}</p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div data-content-padding="false" className="flex h-[calc(100svh-3rem)] flex-col overflow-hidden">
      {/* 头部 */}
      <div className="flex items-center gap-3 border-b px-4 py-2.5 lg:px-6">
        <div className="flex flex-col gap-0.5">
          <h1 className="text-sm font-semibold leading-tight">武器库（知识库）</h1>
          <p className="text-muted-foreground text-xs">
            跨靶标武器库 · agent 开局自动预查 / 命中即用 / 取用记复用
            {status?.dir && <span className="ml-2 font-mono" title={status.dir}>· {status.dir}</span>}
          </p>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <Button size="sm" variant="outline" className="h-7 gap-1 px-2 text-xs" onClick={() => setTransferOpen(true)}>
            <ArrowDownUpIcon className="size-3.5" /> 导入导出
          </Button>
          <Button size="sm" variant="outline" className="h-7 gap-1 px-2 text-xs" onClick={() => setImportOpen(true)}>
            从任务导入
          </Button>
          <Button size="sm" className="h-7 gap-1 px-2 text-xs" onClick={() => setCreateOpen(true)}>
            <PlusIcon className="size-3.5" /> 新建条目
          </Button>
          {result && (
            <>
              <Badge variant="outline" className="font-normal">总 {result.stats.total}</Badge>
              <Badge variant="outline" className="font-normal">已验证 {result.stats.verified}</Badge>
              <Badge variant="outline" className="font-normal">累计复用 {result.stats.reused}</Badge>
              {result.stats.negative > 0 && (
                <Badge variant="outline" className="border-red-500/50 font-normal text-red-600 dark:text-red-400">
                  负面 {result.stats.negative}
                </Badge>
              )}
            </>
          )}
        </div>
      </div>

      <div className="flex flex-1 overflow-hidden">
        {/* ── 左侧：检索与筛选 ── */}
        <div className="flex w-96 shrink-0 flex-col border-r">
          <div className="flex flex-col gap-2 border-b p-2">
            <div className="flex gap-1.5">
              <div className="relative min-w-0 flex-1">
                <SearchIcon className="pointer-events-none absolute left-2 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  className="h-8 pl-7 text-xs"
                  placeholder="检索：产品 / CVE / 关键词，回车"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") runSearch();
                  }}
                />
              </div>
              <Button size="sm" className="h-8 shrink-0" onClick={() => runSearch()}>搜索</Button>
            </div>

            <div className="grid grid-cols-2 gap-1.5">
              <NativeSelect size="sm" className="w-full [&>select]:text-xs" value={category} onChange={(e) => setCategory(e.target.value)}>
                <NativeSelectOption value="">全部归类</NativeSelectOption>
                {(status?.categories ?? []).map((c) => (
                  <NativeSelectOption key={c} value={c}>{catLabel(c)}</NativeSelectOption>
                ))}
              </NativeSelect>
              <NativeSelect size="sm" className="w-full [&>select]:text-xs" value={kind} onChange={(e) => setKind(e.target.value)}>
                <NativeSelectOption value="">全部类型</NativeSelectOption>
                {(status?.kinds ?? []).map((k) => (
                  <NativeSelectOption key={k} value={k}>{kindLabel(k)}</NativeSelectOption>
                ))}
              </NativeSelect>
              <NativeSelect size="sm" className="w-full [&>select]:text-xs" value={polarity} onChange={(e) => setPolarity(e.target.value)}>
                <NativeSelectOption value="">全部分档</NativeSelectOption>
                {(status?.polarities ?? []).map((p) => (
                  <NativeSelectOption key={p} value={p}>{POLARITY_LABELS[p] ?? p}</NativeSelectOption>
                ))}
              </NativeSelect>
              <NativeSelect size="sm" className="w-full [&>select]:text-xs" value={String(limit)} onChange={(e) => setLimit(Number(e.target.value))}>
                <NativeSelectOption value="50">50 条</NativeSelectOption>
                <NativeSelectOption value="100">100 条</NativeSelectOption>
                <NativeSelectOption value="200">200 条</NativeSelectOption>
              </NativeSelect>
            </div>

            <div className="flex items-center gap-4">
              <label className="flex cursor-pointer items-center gap-1.5 text-xs">
                <Checkbox checked={verifiedOnly} onCheckedChange={(v) => setVerifiedOnly(!!v)} />
                只看已验证
              </label>
              <label className="flex cursor-pointer items-center gap-1.5 text-xs" title="关闭后只匹配标题/描述等字段，不读脚本正文（更快）">
                <Checkbox checked={searchContent} onCheckedChange={(v) => setSearchContent(!!v)} />
                匹配正文
              </label>
              <Button size="sm" variant="ghost" className="ml-auto h-7 text-xs text-muted-foreground" onClick={resetFilters}>
                重置
              </Button>
            </div>
          </div>

          <div className="flex items-center gap-2 border-b px-2 py-1.5 text-[11px] text-muted-foreground">
            <span className="shrink-0 whitespace-nowrap">命中 {loading ? "…" : total} 条</span>
            {result?.hint && <span className="min-w-0 flex-1 truncate" title={result.hint}>· {result.hint}</span>}
          </div>

          <ScrollArea className="min-h-0 flex-1 [&>[data-slot=scroll-area-viewport]>div]:!block">
            <div className="space-y-3 p-2">
              {result && (
                <>
                  <TierSection
                    title="弹药（已验证，可直接取用）"
                    hint="agent 的 kb_get 会自动记复用"
                    entries={result.ammo}
                    tone="ammo"
                    selectedCode={selected?.code ?? null}
                    onSelect={setSelected}
                  />
                  <TierSection
                    title="打法 / 判据（未验证，参考思路）"
                    hint="思路参考"
                    entries={result.playbook}
                    tone="playbook"
                    selectedCode={selected?.code ?? null}
                    onSelect={setSelected}
                  />
                  <TierSection
                    title="负面情报（已证否，别再走）"
                    hint="最贵的知识：别人试过走不通"
                    entries={result.negative}
                    tone="negative"
                    selectedCode={selected?.code ?? null}
                    onSelect={setSelected}
                  />
                </>
              )}
              {!loading && result && total === 0 && (
                <p className="p-4 text-center text-xs text-muted-foreground">
                  没有命中。换个关键词（产品名 / 组件 / CVE），或清掉筛选条件浏览全部。
                </p>
              )}
            </div>
          </ScrollArea>
        </div>

        {/* ── 右侧：详情 / 概览 ── */}
        <div className="min-h-0 flex-1 flex-col overflow-auto p-4 flex">
          {!selected && (
            <div className="mx-auto w-full max-w-5xl space-y-5">
              <div>
                <h2 className="text-base font-semibold">知识库概览</h2>
                <p className="text-muted-foreground mt-1 text-sm">
                  这是 agent 与你共用的跨靶标武器库：任务开局按目标自动预查、命中即注入 prompt，
                  agent 取全文时自动记一次复用（hit_count）。本页只读，翻看不记复用。
                </p>
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border p-3">
                  <p className="text-2xl font-semibold tabular-nums">{result?.stats.total ?? status?.total ?? "—"}</p>
                  <p className="text-xs font-medium">条目总数</p>
                </div>
                <div className="rounded-lg border p-3">
                  <p className="text-2xl font-semibold tabular-nums">{result?.stats.verified ?? status?.verified ?? "—"}</p>
                  <p className="text-xs font-medium">已验证</p>
                </div>
                <div className="rounded-lg border p-3">
                  <p className="text-2xl font-semibold tabular-nums">{result?.stats.reused ?? status?.reused ?? "—"}</p>
                  <p className="text-xs font-medium">累计复用次数</p>
                </div>
                <div className="rounded-lg border p-3">
                  <p className="text-2xl font-semibold tabular-nums">{result?.stats.negative ?? status?.negative ?? "—"}</p>
                  <p className="text-xs font-medium">负面情报</p>
                </div>
              </div>
              <div className="grid gap-3 lg:grid-cols-2">
                <div className="space-y-2 rounded-lg border p-3">
                  <p className="flex items-center gap-1.5 text-xs font-medium">
                    <SparklesIcon className="size-3.5 text-amber-500" />
                    三道钩子（agent 侧自动，无需人工）
                  </p>
                  <ul className="text-muted-foreground space-y-1 text-xs leading-5">
                    <li>① 开局强制查：worker 每个 intent 启动、planner 首轮拆解时自动检索并注入 prompt（弹药≤3 / 打法≤2 / 负面≤2）。</li>
                    <li>② 结果分档返回：弹药（已验证可直接取用）/ 打法（判据参考）/ 负面情报（已证否别再走）。</li>
                    <li>③ 取用即记复用：agent 调 kb_get 取全文时 hit_count+1、写 used_on="ARTEX task#N"。</li>
                  </ul>
                </div>
                <div className="space-y-2 rounded-lg border p-3">
                  <p className="flex items-center gap-1.5 text-xs font-medium">
                    <ShieldAlertIcon className="size-3.5 text-blue-500" />
                    回填（写库）规则
                  </p>
                  <p className="text-muted-foreground text-xs leading-5">
                    漏洞在「发现」页被置为「已确认」，或复核 verdict=confirmed 时，系统会按三件套强约束
                    （category≠other、engagement+asset_target、verified+verified_note）自动回填；
                    缺项拒绝写入并记日志，不影响主流程。回填走 ON CONFLICT(code) 合并，不会覆盖已有复用统计。
                  </p>
                </div>
              </div>
            </div>
          )}

          {selected && (
            <div className="mx-auto w-full max-w-6xl space-y-4">
              <div className="flex items-start gap-2">
                <Button size="icon" variant="ghost" className="size-7 shrink-0" title="返回概览" onClick={() => setSelected(null)}>
                  <ArrowLeftIcon className="size-4" />
                </Button>
                <div className="min-w-0 flex-1">
                  <h2 className="text-sm font-semibold leading-5">{selected.title}</h2>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5">
                    <code
                      className="cursor-pointer rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] hover:bg-accent"
                      title="点击复制 code"
                      onClick={() => copyCode(selected.code)}
                    >
                      {selected.code}
                      <CopyIcon className="ml-1 inline size-3" />
                    </code>
                    {selected.verified ? (
                      <Badge variant="secondary" className="font-normal">
                        <CheckCircle2Icon className="size-3" />已验证
                      </Badge>
                    ) : (
                      <Badge variant="outline" className="font-normal text-muted-foreground">未验证</Badge>
                    )}
                    {selected.polarity && (
                      <Badge
                        variant="outline"
                        className={cn(
                          "font-normal",
                          selected.polarity === "negative" && "border-red-500/50 text-red-600 dark:text-red-400",
                        )}
                      >
                        {POLARITY_LABELS[selected.polarity] ?? selected.polarity}
                      </Badge>
                    )}
                    {selected.category && <Badge variant="outline" className="font-normal">{catLabel(selected.category)}</Badge>}
                  </div>
                </div>
                <div className="shrink-0 text-right text-[11px] text-muted-foreground">
                  <p>复用 {selected.hit_count} 次</p>
                  {selected.used_on && <p className="max-w-[12rem] truncate" title={selected.used_on}>最近：{selected.used_on}</p>}
                </div>
              </div>

              {detailLoading ? (
                <p className="text-xs text-muted-foreground">加载全文…</p>
              ) : (
                <>
                  {detail?.description && (
                    <div className="space-y-1">
                      <Label className="text-xs text-muted-foreground">用途 / 原理</Label>
                      <p className="text-sm leading-6">{detail.description}</p>
                    </div>
                  )}
                  {detail?.usage && (
                    <div className="space-y-1">
                      <Label className="text-xs text-muted-foreground">用法</Label>
                      <pre className="overflow-x-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] leading-5 whitespace-pre-wrap">{detail.usage}</pre>
                    </div>
                  )}
                  {detail?.verified_note && (
                    <div className="space-y-1">
                      <Label className="text-xs text-muted-foreground">验证证据</Label>
                      <p className="text-sm leading-6">{detail.verified_note}</p>
                    </div>
                  )}
                  {detail?.content && (
                    <div className="space-y-1">
                      <Label className="text-xs text-muted-foreground">全文（{detail.language || "text"}）</Label>
                      <pre className="max-h-[26rem] overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] leading-5">{detail.content}</pre>
                    </div>
                  )}
                  {detail && !detail.content && detail.has_content && (
                    <p className="text-xs text-muted-foreground">条目有落盘文件（{detail.path}），正文读取失败或为空。</p>
                  )}

                  <Separator />
                  <div className="space-y-1.5">
                    <Label className="text-xs text-muted-foreground">元信息</Label>
                    <MetaRow label="类型" value={kindLabel(detail?.kind ?? selected.kind)} />
                    <MetaRow label="组件" value={detail?.component} mono />
                    <MetaRow label="版本" value={detail?.versions} mono />
                    <MetaRow label="CVE" value={detail?.cve} mono />
                    <MetaRow label="严重级" value={detail?.severity} />
                    <MetaRow label="语言" value={detail?.language} mono />
                    <MetaRow label="来源" value={detail?.source} />
                    <MetaRow label="标签" value={detail?.tags} />
                    <MetaRow label="靶标" value={detail?.engagement_name || detail?.engagement_id} />
                    <MetaRow label="资产" value={detail?.asset_target} mono />
                    <MetaRow label="发现角色" value={detail?.found_by_agent} />
                    <MetaRow label="落盘" value={detail?.path} mono />
                    <MetaRow label="创建" value={fmtDate(detail?.created_at)} />
                    <MetaRow label="更新" value={fmtDate(detail?.updated_at)} />
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    提示：agent 在任务里用 kb_search 检索、kb_get 取用（自动记复用）、kb_add 回填已验证知识。本页浏览不改变任何计数。
                  </p>
                </>
              )}
            </div>
          )}
        </div>
      </div>

      <KbTransferDialog open={transferOpen} onOpenChange={setTransferOpen} />

      <ImportFromTaskDialog
        open={importOpen}
        onOpenChange={setImportOpen}
        categories={status?.categories ?? []}
        catLabel={catLabel}
        onImported={() => runSearch()}
      />

      <NewEntryDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        categories={status?.categories ?? []}
        kinds={status?.kinds ?? []}
        catLabel={catLabel}
        onCreated={() => runSearch()}
      />
    </div>
  );
}
