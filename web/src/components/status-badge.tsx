import { cn } from "@/lib/utils";
import {
  statusMeta,
  toneClasses,
  toneDot,
  type StatusDomain,
  type Tone,
} from "@/lib/status";

export function StatusBadge({
  domain,
  value,
  dot = false,
  className,
  suffix,
}: {
  domain: StatusDomain;
  value: string;
  dot?: boolean;
  className?: string;
  /** 可选附加信息（如「已修复」后的目标版本名），与状态同色展示。 */
  suffix?: string;
}) {
  const meta = statusMeta(domain, value);
  return (
    <span
      title={suffix ? `${meta.label} · ${suffix}` : undefined}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
        toneClasses[meta.tone],
        className,
      )}
    >
      {dot && (
        <span className={cn("size-1.5 rounded-full", toneDot[meta.tone])} />
      )}
      {meta.label}
      {suffix ? <span className="max-w-[10rem] truncate font-normal opacity-90">· {suffix}</span> : null}
    </span>
  );
}

export function ToneDot({ tone }: { tone: Tone }) {
  return <span className={cn("size-2 rounded-full", toneDot[tone])} />;
}
