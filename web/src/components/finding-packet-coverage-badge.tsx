import { Badge } from "@/components/ui/badge";
import { toneClasses } from "@/lib/status";
import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";

// 复测报文覆盖徽标：全局「发现」页与任务详情「发现」页签共用，保证同一个漏洞
// 在两处显示的文案、配色与计数口径完全一致。
// 没有锚定接口（coverage 缺省或 total=0）时不渲染，避免把「不适用」误报成「未生成」。
export function PacketCoverageBadge({ coverage }: { coverage?: Finding["packet_coverage"] }) {
  if (!coverage || coverage.total === 0) return null;
  const { generated, total } = coverage;
  let label = "部分接口未生成";
  let tone: "green" | "amber" | "red" = "amber";
  if (generated === total) {
    label = total === 1 ? "复测报文已生成" : "复测报文齐全";
    tone = "green";
  } else if (generated === 0) {
    label = "复测报文未生成";
    tone = "red";
  }

  return (
    <Badge variant="outline" className={cn(toneClasses[tone], "tabular-nums")}>
      {label}
      {total > 1 ? ` ${generated}/${total}` : ""}
    </Badge>
  );
}
