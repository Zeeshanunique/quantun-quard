import { evaluate, worstSeverity } from "./policy";
import { probeHost } from "./probe";
import type { Finding, ScanEntry, Severity } from "./types";

export const MAX_HOSTS = 25;

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index]);
    }
  });
  await Promise.all(workers);
  return results;
}

export function cleanHosts(hosts: string[], max = MAX_HOSTS): string[] {
  return [...new Set(hosts.map((h) => h.trim()).filter(Boolean))].slice(0, max);
}

export async function scanHosts(hosts: string[], max = MAX_HOSTS): Promise<ScanEntry[]> {
  return mapLimit(cleanHosts(hosts, max), 5, async (host) => {
    const probe = await probeHost(host);
    return { probe, findings: evaluate(probe) };
  });
}

/** Compact shape for the chat tool: small enough for the model, rich enough for the UI. */
export type ScanSummary = {
  host: string;
  error?: string;
  worst: Severity | "clear" | "error";
  tls?: string;
  hybridKex?: boolean;
  negotiatedGroup?: string | null;
  chain?: { role: string; name: string; key: string; notAfter: string }[];
  findings: Pick<Finding, "ruleId" | "severity" | "title" | "fix">[];
};

export function summarize(entry: ScanEntry): ScanSummary {
  const { probe, findings } = entry;
  if (!probe.ok) {
    return { host: probe.host, error: probe.error, worst: "error", findings: [] };
  }
  return {
    host: probe.host,
    worst: worstSeverity(findings) ?? "clear",
    tls: probe.tlsVersion,
    hybridKex: probe.supportsHybridKex,
    negotiatedGroup: probe.negotiatedGroup,
    chain: probe.chain.map((c) => ({
      role: c.role,
      name: c.subject.match(/CN=([^,]+)/)?.[1] ?? c.subject,
      key: c.keyLabel,
      notAfter: c.notAfter.slice(0, 10),
    })),
    findings: findings.map(({ ruleId, severity, title, fix }) => ({ ruleId, severity, title, fix })),
  };
}
