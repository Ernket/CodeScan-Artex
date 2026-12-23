import type { FindingRetest } from "@/lib/types";

const statusLabels: Record<string, string> = {
  pending: "等待启动",
  running: "复核中",
  completed: "已完成",
  failed: "复核失败",
  stopped: "已停止",
};

export function retestStatusLabel(status: string): string {
  return statusLabels[status] ?? status;
}

/** 版本修复核验（选择了任务下的候选源码版本），区别于原基线真实性复核。 */
export function isVersionRetest(r: Pick<FindingRetest, "target_version_label">): boolean {
  return !!r.target_version_label?.trim();
}

/**
 * 复核结论的展示文案。原基线三态与旧版历史值保持原口径；版本修复核验的四态
 * 必须带上目标版本名，避免与「旧版复测已修复」或原基线「无法确认」混淆。
 */
export function retestVerdictLabel(verdict: string, targetVersionLabel?: string): string {
  const target = targetVersionLabel?.trim();
  if (target) {
    switch (verdict) {
      case "fixed":
        return `已修复 · 版本 ${target}`;
      case "still_vulnerable":
        return `仍存在 · 版本 ${target}`;
      case "partial":
        return `部分修复 · 版本 ${target}`;
      case "inconclusive":
        return `无法判断 · 版本 ${target}`;
    }
  }
  const base: Record<string, string> = {
    confirmed: "漏洞真实",
    refuted: "漏洞不成立",
    inconclusive: "无法确认",
    reproduced: "仍可复现（旧版复测）",
    fixed: "已修复（旧版复测）",
  };
  return base[verdict] ?? verdict;
}

export type RetestBadgeTone = "neutral" | "danger" | "success" | "warning";

export function retestVerdictTone(verdict: string, targetVersionLabel?: string): RetestBadgeTone {
  if (targetVersionLabel?.trim()) {
    switch (verdict) {
      case "fixed":
        return "success";
      case "still_vulnerable":
        return "danger";
      case "partial":
        return "warning";
      default:
        return "neutral";
    }
  }
  if (verdict === "confirmed" || verdict === "reproduced") return "danger";
  if (verdict === "refuted") return "neutral";
  return "neutral";
}

type RetestDisplayInput = Pick<FindingRetest, "status" | "verdict" | "error" | "target_version_label">;

/**
 * 只有正常完成、已有结论且没有说明性 error 的复核，结论才真正回写到了漏洞。
 * 后端会保留 Agent 的原始 verdict（如 fixed），同时用 error 说明未应用原因
 * （当前为误报/忽略/重复、目标源码已清理、自动复核期间证据变化等）。展示层
 * 不能再把这种原始结论渲染成已生效的绿色「已修复」。
 */
export function retestVerdictApplied(r: Pick<FindingRetest, "status" | "verdict" | "error">): boolean {
  return r.status === "completed" && !!r.verdict && !r.error?.trim();
}

/** 复核记录主徽标文案：区分已生效结论、仅留存未应用结论与进行中/失败状态。 */
export function retestDisplayLabel(r: RetestDisplayInput): string {
  if (!r.verdict || r.status !== "completed") return retestStatusLabel(r.status);
  const label = retestVerdictLabel(r.verdict, r.target_version_label);
  return retestVerdictApplied(r) ? label : `未应用 · ${label}`;
}

/** 复核记录主徽标色调：未应用的原始结论统一用警告色，不能显示成已修复/仍存在。 */
export function retestDisplayTone(r: RetestDisplayInput): RetestBadgeTone {
  if (!r.verdict || r.status !== "completed") return "neutral";
  if (!retestVerdictApplied(r)) return "warning";
  return retestVerdictTone(r.verdict, r.target_version_label);
}
