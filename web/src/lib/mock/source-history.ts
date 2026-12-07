import type { FindingHistoryImpact, GithubHistoryCommitPage, HistoryWindow, SourceHistory } from "@/lib/types";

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
