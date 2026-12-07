import { CircleAlertIcon, GitBranchIcon, TagIcon } from "lucide-react";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { FindingHistoryImpact, HistoryLocation, SourceHistory } from "@/lib/types";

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

function EvidenceLink({ repo, location }: { repo: string; location: HistoryLocation }) {
  const href = githubLink(repo, location.sha, location.path, location.line);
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

export function FindingVersionImpact({ impact }: { impact: FindingHistoryImpact }) {
  const points = [
    { name: "证据提交", value: impact.observed },
    { name: "引入提交", value: impact.introduced },
    { name: "修复提交", value: impact.fixed },
  ];
  return (
    <Card size="sm" className="min-w-0">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <TagIcon className="text-muted-foreground size-4" />
          版本影响
        </CardTitle>
      </CardHeader>
      <CardContent className="grid min-w-0 gap-3">
        <dl className="text-muted-foreground grid min-w-0 grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-xs">
          {points.map(({ name, value }) => (
            <div key={name} className="contents">
              <dt>{name}</dt>
              <dd className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                {value ? (
                  <>
                    <CommitLink repo={impact.repo_url} sha={value.sha} />
                    <EvidenceLink repo={impact.repo_url} location={value} />
                  </>
                ) : (
                  "未知"
                )}
              </dd>
            </div>
          ))}
        </dl>
        {impact.versions.length > 0 ? (
          <ul className="min-w-0 divide-y border-y">
            {impact.versions.map((version) => (
              <li className="grid min-w-0 grid-cols-[minmax(0,1fr)_auto] items-start gap-1.5 py-2" key={version.tag}>
                <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="font-mono text-xs break-all">{version.tag}</span>
                  <CommitLink repo={impact.repo_url} sha={version.sha} />
                  {version.evidence && <EvidenceLink repo={impact.repo_url} location={version.evidence} />}
                </div>
                <Badge
                  variant={
                    version.status === "affected"
                      ? "destructive"
                      : version.status === "unknown"
                        ? "outline"
                        : "secondary"
                  }
                >
                  {versionLabels[version.status]}
                </Badge>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-muted-foreground text-xs">没有可列出的标签。</p>
        )}
        {!impact.tags_complete && (
          <p className="text-muted-foreground text-xs">标签覆盖不完整，未列出的版本影响未知。</p>
        )}
      </CardContent>
    </Card>
  );
}
