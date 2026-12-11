import type { ReactNode } from "react";

import { CircleAlertIcon, GitBranchIcon, GitCommitHorizontalIcon, GitCompareArrowsIcon, TagIcon } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { toneClasses, toneDot, type Tone } from "@/lib/status";
import type { FindingHistoryImpact, GithubHistoryRangePreview, HistoryLocation, SourceHistory } from "@/lib/types";
import { cn } from "@/lib/utils";

function githubLink(repo: string, sha: string, path?: string, line?: number) {
  if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(repo) || !/^[a-f0-9]{40}$/.test(sha)) return undefined;
  if (!path) return `${repo}/commit/${sha}`;
  return `${repo}/blob/${sha}/${path.split("/").map(encodeURIComponent).join("/")}#L${line}`;
}

function CommitLink({ repo, sha }: { repo: string; sha: string }) {
  const href = githubLink(repo, sha);
  return href ? (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="font-mono text-xs underline-offset-4 hover:underline"
      title={sha}
    >
      {sha.slice(0, 7)}
    </a>
  ) : (
    <code className="text-xs">{sha.slice(0, 7)}</code>
  );
}

export function SourceHistorySummary({
  history,
  showCommits = false,
}: {
  history: SourceHistory;
  showCommits?: boolean;
}) {
  if (history.mode === "change_range") return <RangeSummary history={history} showCommits={showCommits} />;
  return (
    <div className="grid min-w-0 gap-2 text-sm">
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        <span className="inline-flex min-w-0 items-center gap-1.5 font-medium">
          <GitBranchIcon className="text-muted-foreground size-4 shrink-0" />
          历史提交审计
        </span>
        {history.from && history.to ? (
          <span className="text-muted-foreground text-xs tabular-nums">
            {history.from} 至 {history.to} · UTC
          </span>
        ) : null}
        <Badge variant="secondary">{history.commits.length} 条提交</Badge>
        <Badge variant="outline">{history.tags?.length ?? 0} 个标签</Badge>
      </div>
      {showCommits && (
        <div className="text-muted-foreground flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          <span className="break-all">{history.branch || "默认分支"}</span>
          <CommitLink repo={history.repo_url} sha={history.head} />
        </div>
      )}
      {history.warnings?.length ? (
        <Alert className="border-amber-500/35 bg-amber-500/5 py-2">
          <CircleAlertIcon />
          <AlertDescription className="text-xs">
            <span className="text-foreground font-medium">覆盖不完整</span>
            {history.warnings.map((warning) => (
              <span className="block" key={warning}>
                {warning}
              </span>
            ))}
          </AlertDescription>
        </Alert>
      ) : null}
      {showCommits && history.commits.length > 0 && (
        <details className="min-w-0 border-t pt-2">
          <summary className="cursor-pointer text-xs font-medium">查看提交与快照</summary>
          <ul className="divide-y pt-1">
            {history.commits.map((commit) => (
              <li key={commit.sha} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 py-2">
                <CommitLink repo={history.repo_url} sha={commit.sha} />
                <time className="text-muted-foreground text-xs tabular-nums" dateTime={commit.date}>
                  {commit.date.slice(0, 10)}
                </time>
                <span className="text-muted-foreground text-xs">
                  {history.snapshots[commit.sha] && (!commit.parent || history.snapshots[commit.parent])
                    ? "快照已取得"
                    : "快照缺失"}
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

function RangeAnchors({ repo, baseline, tip }: { repo: string; baseline?: string; tip: string }) {
  return (
    <dl className="grid grid-cols-2 gap-2 text-xs">
      <div className="bg-muted/45 rounded-md px-2.5 py-1.5">
        <dt className="text-muted-foreground">期初基线</dt>
        <dd>{baseline ? <CommitLink repo={repo} sha={baseline} /> : "仓库起点"}</dd>
      </div>
      <div className="bg-muted/45 rounded-md px-2.5 py-1.5">
        <dt className="text-muted-foreground">期末提交</dt>
        <dd><CommitLink repo={repo} sha={tip} /></dd>
      </div>
    </dl>
  );
}

export function HistoryRangePreview({ preview, repo }: { preview: GithubHistoryRangePreview; repo: string }) {
  return (
    <div className="grid min-w-0 gap-2 rounded-md border p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-medium">提交时间线 · 由旧到新</span>
        <Badge variant="secondary">{preview.items.length} / {preview.selection_limit} 条提交</Badge>
      </div>
      <RangeAnchors repo={repo} baseline={preview.baseline} tip={preview.tip} />
      <ol className="max-h-36 min-w-0 divide-y overflow-auto">
        {preview.items.map((item) => (
          <li key={item.sha} className="grid min-w-0 grid-cols-[auto_minmax(0,1fr)] items-start gap-2 px-1 py-1.5 text-xs">
            <CommitLink repo={repo} sha={item.sha} />
            <div className="grid min-w-0 gap-0.5">
              <span className="break-words">{item.title || "无提交说明"}</span>
              <time className="text-muted-foreground" dateTime={item.date}>{new Date(item.date).toISOString().slice(0, 10)} UTC</time>
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}

function RangeSummary({ history, showCommits }: { history: SourceHistory; showCommits: boolean }) {
  const coverage = history.range_coverage;
  const reasons = coverage?.missing_reasons;
  const gaps = [
    { label: "GitHub 未提供文本补丁（可能为二进制）", count: reasons?.no_patch },
    { label: "补丁未通过校验", count: reasons?.invalid_patch },
    { label: "超出补丁字节预算", count: reasons?.patch_budget },
    { label: "文件元数据无效", count: reasons?.invalid_metadata },
    { label: "已列出但超出文件数上限", count: reasons?.file_limit },
  ].filter(({ count }) => count !== undefined && count > 0);
  const partial = !history.commits_complete || !coverage || coverage.missing > 0 || coverage.incomplete_commits > 0;
  return (
    <Card size="sm" className="min-w-0 w-full">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <GitCommitHorizontalIcon className="text-muted-foreground size-4" />
          历史区间审计
          <Badge variant={partial ? "outline" : "secondary"}>{partial ? "补丁覆盖有缺口" : "区间补丁已取得"}</Badge>
        </CardTitle>
        <p className="text-muted-foreground text-xs">{history.from} 至 {history.to} · UTC · {history.branch || "默认分支"}</p>
      </CardHeader>
      <CardContent className="grid min-w-0 gap-2">
        <RangeAnchors repo={history.repo_url} baseline={history.baseline} tip={history.tip ?? history.head} />
        <p className="text-muted-foreground text-xs">
          {history.commits.length} 条提交 · 已登记 {coverage?.files ?? 0} 项文件变更
          {!!coverage?.empty_files && `（含 ${coverage.empty_files} 项空文件变更）`}
          {" · 仅审计实际改动，期末引用仅用于核对影响。"}
        </p>
        {(!!history.warnings?.length || gaps.length > 0) && (
          <Alert className="border-amber-500/35 bg-amber-500/5 py-2">
            <CircleAlertIcon />
            <AlertDescription className="text-xs">
              {history.warnings?.map((warning) => <span className="block" key={warning}>{warning}</span>)}
              {gaps.length > 0 && (
                <ul className="flex flex-wrap gap-x-4 gap-y-1">
                  {gaps.map(({ label, count }) => (
                    <li key={label}>{label}：<span className="font-medium tabular-nums">{count}</span></li>
                  ))}
                </ul>
              )}
            </AlertDescription>
          </Alert>
        )}
        {showCommits && (
          <details className="min-w-0 border-t pt-2">
            <summary className="cursor-pointer text-xs font-medium">提交时间线 · 由旧到新</summary>
            <ol className="max-h-44 divide-y overflow-auto pt-1">
              {history.commits.map((commit) => (
                <li key={commit.sha} className="flex flex-wrap items-center justify-between gap-2 py-1.5 text-xs">
                  <CommitLink repo={history.repo_url} sha={commit.sha} />
                  <time className="text-muted-foreground" dateTime={commit.date}>{new Date(commit.date).toISOString().slice(0, 10)} UTC</time>
                  <span className="text-muted-foreground">{commit.merge ? "合并 · " : ""}{commit.changes_available ? "存在可核对补丁" : "未取得可核对补丁"}</span>
                </li>
              ))}
            </ol>
          </details>
        )}
      </CardContent>
    </Card>
  );
}

function EvidenceLink({ repo, location }: { repo: string; location: HistoryLocation }) {
  const href = githubLink(repo, location.revision ?? location.sha, location.path, location.line);
  const label = `${location.path}:${location.line}`;
  return href ? (
    <a
      className="font-mono text-xs break-all underline-offset-4 hover:underline"
      href={href}
      target="_blank"
      rel="noreferrer"
    >
      {label}
    </a>
  ) : (
    <code className="text-xs break-all">{label}</code>
  );
}

const versionLabels = { affected: "受影响", fixed: "已修复", unaffected: "未受影响", unknown: "未知" } as const;

// 每个版本结论固定一个语义色：受影响=红、已修复=绿、未受影响=中性、未知=灰。
// 与站点其它状态徽标共用同一套 tone，避免同一含义在不同页面换颜色。
const versionTones: Record<keyof typeof versionLabels, Tone> = {
  affected: "red",
  fixed: "green",
  unaffected: "slate",
  unknown: "neutral",
};

function ToneChip({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        toneClasses[tone],
      )}
    >
      {children}
    </span>
  );
}

// 一个影响节点：传统模式有「证据 / 引入 / 修复」三个提交，区间模式多了受影响位置与期末核对。
// 两种模式共用同一条时间线，用户在「历史提交」与「历史区间」之间切换时读法一致。
type ImpactStage = {
  key: string;
  label: string;
  tone: Tone;
  location?: HistoryLocation;
  empty: string;
  note?: string;
};

function ImpactTimeline({ repo, stages }: { repo: string; stages: ImpactStage[] }) {
  return (
    <ol className="grid min-w-0">
      {stages.map((stage, index) => {
        const last = index === stages.length - 1;
        return (
          <li key={stage.key} className="grid min-w-0 grid-cols-[0.75rem_minmax(0,1fr)] gap-3">
            <span aria-hidden="true" className="relative flex justify-center">
              {!last && <span className="bg-border absolute top-6 bottom-0 w-px" />}
              <span
                className={cn(
                  "ring-card relative z-10 mt-1.5 size-2.5 shrink-0 rounded-full ring-2",
                  stage.location ? toneDot[stage.tone] : "bg-border",
                )}
              />
            </span>
            <div className={cn("min-w-0", !last && "pb-3")}>
              <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className={cn("text-xs font-medium", !stage.location && "text-muted-foreground")}>
                  {stage.label}
                </span>
                {stage.location && stage.note ? (
                  <span className="text-muted-foreground text-xs">{stage.note}</span>
                ) : null}
              </div>
              <div className="mt-0.5 flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                {stage.location ? (
                  <>
                    <CommitLink repo={repo} sha={stage.location.sha} />
                    <EvidenceLink repo={repo} location={stage.location} />
                  </>
                ) : (
                  <span className="text-muted-foreground/70 text-xs">{stage.empty}</span>
                )}
              </div>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

// 详情页里是独立卡片，区间发现列表里嵌在发现卡片内，用 embedded 换成浅底分区，
// 避免出现「卡片套卡片」的厚重边框。
function ImpactCard({
  title,
  icon,
  badge,
  description,
  embedded,
  children,
}: {
  title: string;
  icon: ReactNode;
  badge?: ReactNode;
  description?: string;
  embedded?: boolean;
  children: ReactNode;
}) {
  const inner = (
    <div className="grid min-w-0 gap-3">
      <div className="grid min-w-0 gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-muted-foreground">{icon}</span>
          <h3 className="text-sm font-medium">{title}</h3>
          {badge}
        </div>
        {description ? <p className="text-muted-foreground text-xs">{description}</p> : null}
      </div>
      {children}
    </div>
  );
  if (embedded) {
    return <div className="bg-muted/20 min-w-0 rounded-lg border p-3">{inner}</div>;
  }
  return (
    <Card size="sm" className="min-w-0">
      <CardContent>{inner}</CardContent>
    </Card>
  );
}

export function FindingVersionImpact({
  impact,
  embedded = false,
}: {
  impact: FindingHistoryImpact;
  embedded?: boolean;
}) {
  if (impact.mode === "change_range") return <RangeFinding impact={impact} embedded={embedded} />;
  const stages: ImpactStage[] = [
    { key: "observed", label: "证据提交", tone: "slate", location: impact.observed, empty: "未记录证据提交" },
    { key: "introduced", label: "引入提交", tone: "amber", location: impact.introduced, empty: "未能定位引入提交" },
    { key: "fixed", label: "修复提交", tone: "green", location: impact.fixed, empty: "未确认修复提交" },
  ];
  const counts = impact.versions.reduce<Partial<Record<keyof typeof versionLabels, number>>>((acc, version) => {
    acc[version.status] = (acc[version.status] ?? 0) + 1;
    return acc;
  }, {});
  return (
    <ImpactCard
      embedded={embedded}
      icon={<TagIcon className="size-4" />}
      title="版本影响"
      badge={
        <Badge variant={impact.tags_complete ? "secondary" : "outline"}>
          {impact.tags_complete ? `${impact.versions.length} 个标签已核对` : "标签覆盖不完整"}
        </Badge>
      }
      description="同一处缺陷在清单提交与各标签快照里的实际状态；只有逐版本读过源码才标为已核对。"
    >
      <ImpactTimeline repo={impact.repo_url} stages={stages} />
      <div className="grid min-w-0 gap-2 border-t pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium">版本结论</span>
          <div className="flex flex-wrap items-center gap-1.5">
            {(Object.keys(versionLabels) as (keyof typeof versionLabels)[])
              .filter((status) => counts[status])
              .map((status) => (
                <ToneChip key={status} tone={versionTones[status]}>
                  {versionLabels[status]} · {counts[status]}
                </ToneChip>
              ))}
          </div>
        </div>
        {impact.versions.length > 0 ? (
          <ul className="divide-y overflow-hidden rounded-md border">
            {impact.versions.map((version) => (
              <li
                key={version.tag}
                className="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-3 py-2"
              >
                <div className="grid min-w-0 gap-0.5">
                  <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <span className="font-mono text-xs font-medium break-all">{version.tag}</span>
                    {version.sha ? <CommitLink repo={impact.repo_url} sha={version.sha} /> : null}
                  </div>
                  {version.evidence ? (
                    <EvidenceLink repo={impact.repo_url} location={version.evidence} />
                  ) : (
                    <span className="text-muted-foreground text-xs">未核对该标签的源码</span>
                  )}
                </div>
                <ToneChip tone={versionTones[version.status]}>{versionLabels[version.status]}</ToneChip>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground text-xs">没有可列出的标签。</p>
        )}
        {!impact.tags_complete && (
          <p className="text-muted-foreground text-xs">标签覆盖不完整，未列出的版本影响未知。</p>
        )}
      </div>
    </ImpactCard>
  );
}

function RangeFinding({ impact, embedded }: { impact: FindingHistoryImpact; embedded: boolean }) {
  const status = impact.period_status ?? "unknown";
  const statusTone: Tone = status === "fixed" ? "green" : status === "open" ? "red" : "neutral";
  const statusLabel = { fixed: "期末已修复", open: "期末仍存在", unknown: "期末状态未知" }[status];
  const stages: ImpactStage[] = ([
    {
      key: "introduced",
      label: "引入变更",
      tone: "amber",
      location: impact.introduced,
      empty: "缺少引入证据：未定位到首次引入缺陷的提交",
    },
    {
      key: "affected",
      label: "受影响位置",
      tone: "red",
      location: impact.affected,
      empty: "未确认关联调用位置：影响范围未知",
    },
    {
      key: "fixed",
      label: "修复变更",
      tone: "green",
      location: impact.fixed,
      empty: "未确认修复提交：期末仍按原缺陷计",
    },
    {
      key: "at_end",
      label: "期末核对",
      tone: "blue",
      location: impact.at_end,
      empty: "没有足够的期末证据：无法确认净状态",
    },
  ] satisfies ImpactStage[]).map((stage) =>
    stage.location?.side === "before" ? { ...stage, note: "删除行 · 对照父提交" } : stage,
  );
  return (
    <ImpactCard
      embedded={embedded}
      icon={<GitCompareArrowsIcon className="size-4" />}
      title="区间影响链"
      badge={<ToneChip tone={statusTone}>{statusLabel}</ToneChip>}
      description="按引入、影响、修复、期末的顺序核对，每个节点都能点开到对应的提交与代码行。"
    >
      {impact.symbol ? (
        <div className="flex min-w-0 flex-wrap items-center gap-2 text-xs">
          <span className="text-muted-foreground">关联符号</span>
          <code className="bg-muted rounded px-1.5 py-0.5 font-mono text-xs">{impact.symbol}</code>
        </div>
      ) : null}
      <ImpactTimeline repo={impact.repo_url} stages={stages} />
      <p className="text-muted-foreground border-t pt-2 text-xs">
        期末结论只采用实际提交证据；没有发现后续改动不等于已修复。
      </p>
    </ImpactCard>
  );
}
