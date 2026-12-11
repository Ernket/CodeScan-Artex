import type { FindingHistoryImpact, GithubHistoryCommitPage, GithubHistoryRangePreview, HistoryWindow, SourceHistory } from "@/lib/types";

const head = "3d8e417".padEnd(40, "0");
const previous = "8cdf2e1".padEnd(40, "0");
const earlier = "c072ad6".padEnd(40, "0");
const unknown = "be632b9".padEnd(40, "0");
const repo = "https://github.com/demo/repo";

const mockCommits = [
  { sha: head, parent: previous, title: "Enforce workspace scope in the policy resolver", author: "release-bot", date: "2026-11-25T12:00:00Z" },
  { sha: previous, parent: earlier, title: "Add workspace-level access policies", author: "dev-lin", date: "2026-11-21T09:00:00Z" },
  { sha: earlier, parent: unknown, title: "Update request validation for audit exports", author: "dev-ryan", date: "2026-11-18T09:00:00Z" },
  { sha: unknown, title: "Prepare v1.4.9 release notes and compatibility updates", author: "release-bot", date: "2026-11-14T12:00:00Z" },
];

export function demoHistoryCommitPage(cursor: string): GithubHistoryCommitPage {
  const rows = cursor ? mockCommits.slice(3) : mockCommits.slice(0, 3);
  return {
    items: rows.map(({ sha, title, author, date }) => ({ sha, title, author, date, token: sha })),
    next_cursor: cursor ? "" : "older",
    selection_limit: 12,
  };
}

export function demoSelectedHistory(tokens: string[], repoURL: string, branch: string): SourceHistory {
  const history = demoSourceHistory({ from: "2026-11-14", to: "2026-11-25" }, branch || "main");
  return {
    ...history,
    repo_url: repoURL,
    from: undefined,
    to: undefined,
    commits: mockCommits.filter(({ sha }) => tokens.includes(sha)).map(({ sha, parent, date }) => ({ sha, parent, date, changes_available: true })),
  };
}

export function demoSourceHistory(window: HistoryWindow, branch = "main"): SourceHistory {
  return {
    ...window,
    repo_url: repo,
    branch,
    head,
    commits: [
      { sha: head, parent: previous, date: `${window.to}T12:00:00Z`, changes_available: true },
      { sha: previous, parent: earlier, date: `${window.from}T09:00:00Z`, changes_available: true },
    ],
    tags: [
      { name: "v1.5.1", sha: head },
      { name: "v1.5.0", sha: previous },
      { name: "v1.4.9", sha: unknown },
    ],
    snapshots: { [head]: true, [previous]: true, [earlier]: true, [unknown]: false },
    commits_complete: true,
    tags_complete: true,
    warnings: ["有 1 份历史源码快照因大小限制或下载失败未取得。"],
  };
}

const after = { sha: head, path: "src/access/policy.ts", line: 108 };
const before = { sha: previous, path: "src/access/policy.ts", line: 96 };

export function demoRangePreview(window: HistoryWindow): GithubHistoryRangePreview {
  const rows = [...mockCommits].reverse().filter((row) => row.date.slice(0, 10) >= window.from && row.date.slice(0, 10) <= window.to);
  if (!rows.length) throw new Error("该日期范围内没有第一父链提交");
  return { items: rows, head, tip: rows[rows.length - 1].sha, baseline: rows[0].parent, proof: "mock-range", selection_limit: 40 };
}

export function demoRangeHistory(window: HistoryWindow, branch: string): SourceHistory {
  const preview = demoRangePreview(window);
  const partial = preview.tip !== head;
  return {
    ...window, mode: "change_range", repo_url: repo, branch, head, baseline: preview.baseline, tip: preview.tip,
    commits: mockCommits.filter((item) => preview.items.some((row) => row.sha === item.sha)).reverse().map((item) => ({ ...item, changes_available: true })),
    tags: [], snapshots: {}, tags_complete: false, commits_complete: true,
    range_coverage: {
      files: 12, empty_files: 2, missing: partial ? 3 : 0, incomplete_commits: 0, context_ready: true,
      missing_reasons: partial ? { no_patch: 2, patch_budget: 1 } : undefined,
    },
    warnings: partial ? ["3 项文件变更未取得可核对的文本证据。"] : undefined,
  };
}

export const demoRangeImpact: FindingHistoryImpact = {
  mode: "change_range", repo_url: repo, observed: before, introduced: before, fixed: after,
  affected: { sha: head, path: "src/export/WorkspaceExports.ts", line: 42 }, at_end: after,
  symbol: "resolveWorkspacePolicy", period_status: "fixed", versions: [], tags_complete: false,
};

export const demoVersionImpact: FindingHistoryImpact = {
  repo_url: repo,
  observed: before,
  introduced: before,
  fixed: after,
  versions: [
    { tag: "v1.5.1", sha: head, status: "fixed", evidence: after },
    { tag: "v1.5.0", sha: previous, status: "affected", evidence: before },
    { tag: "v1.4.9", sha: unknown, status: "unknown" },
  ],
  tags_complete: false,
};
