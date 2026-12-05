import { worstSeverity } from "../policy";
import type { ScanEntry } from "../types";
import type { MonitorEvent, MonitorEventKind, Snapshot } from "./types";

export function toSnapshot(entry: ScanEntry, checkedAt: string): Snapshot {
  const { probe, findings } = entry;
  if (!probe.ok) {
    return { host: probe.host, checkedAt, status: "error", error: probe.error, findings: [] };
  }
  return {
    host: probe.host,
    checkedAt,
    status: worstSeverity(findings) ?? "clear",
    tls: probe.tlsVersion,
    hybrid: probe.supportsHybridKex,
    findings: findings.map(({ ruleId, severity, title }) => ({ ruleId, severity, title })),
  };
}

/** What changed for one host since the previous snapshot. */
export function diffSnapshots(prev: Snapshot | undefined, next: Snapshot): MonitorEvent[] {
  const at = next.checkedAt;
  const event = (
    kind: MonitorEventKind,
    title: string,
    extra: Partial<Pick<MonitorEvent, "ruleId" | "severity">> = {},
  ): MonitorEvent => ({ id: crypto.randomUUID(), at, host: next.host, kind, title, ...extra });

  if (!prev) {
    const summary = next.error
      ? `First check failed: ${next.error}`
      : `First check: ${next.findings.length} finding${next.findings.length === 1 ? "" : "s"}`;
    return [event("baseline", summary)];
  }

  if (next.status === "error") {
    return prev.status === "error" ? [] : [event("unreachable", `Unreachable: ${next.error ?? "unknown error"}`)];
  }

  const events: MonitorEvent[] = [];
  if (prev.status === "error") events.push(event("recovered", "Reachable again"));

  const before = new Map(prev.findings.map((f) => [f.ruleId, f]));
  const after = new Map(next.findings.map((f) => [f.ruleId, f]));

  for (const [ruleId, f] of after) {
    if (!before.has(ruleId)) {
      events.push(event("new-finding", f.title, { ruleId, severity: f.severity }));
    }
  }
  for (const [ruleId, f] of before) {
    if (!after.has(ruleId)) {
      events.push(event("resolved", f.title, { ruleId, severity: f.severity }));
    }
  }
  return events;
}
