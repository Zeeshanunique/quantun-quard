import type { ReactNode } from "react";
import type { Severity } from "@/lib/types";

export type Status = Severity | "clear" | "error";

const STATUS_STYLES: Record<Status, string> = {
  critical: "bg-red-500/15 text-red-300 ring-red-500/30",
  high: "bg-orange-500/15 text-orange-300 ring-orange-500/30",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  info: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  clear: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  error: "bg-zinc-500/15 text-zinc-300 ring-zinc-500/30",
};

const STATUS_LABELS: Record<Status, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  info: "Info",
  clear: "Clear",
  error: "Unreachable",
};

export function StatusBadge({ status }: { status: Status }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wider ring-1 ring-inset ${STATUS_STYLES[status]}`}
    >
      <span aria-hidden className="size-1.5 bg-current" />
      {STATUS_LABELS[status]}
    </span>
  );
}

export function Chip({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: "neutral" | "good" | "bad";
}) {
  const tones = {
    neutral: "bg-zinc-800 text-zinc-300",
    good: "bg-emerald-500/15 text-emerald-300",
    bad: "bg-red-500/15 text-red-300",
  };
  return (
    <span className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-xs ${tones[tone]}`}>
      {children}
    </span>
  );
}
