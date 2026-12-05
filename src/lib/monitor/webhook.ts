import { GuardError, resolveTarget } from "../net-guard";
import type { MonitorEvent } from "./types";

/** Only https URLs on public hosts. Checked on save and again before every send. */
export async function assertWebhookUrl(raw: string): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new GuardError("Webhook must be a valid URL");
  }
  if (url.protocol !== "https:") throw new GuardError("Webhook must use https");
  if (url.username || url.password) throw new GuardError("Webhook URL must not contain credentials");
  if (url.port && url.port !== "443") throw new GuardError("Webhook must use port 443");
  await resolveTarget(url.hostname);
  return url;
}

export function maskWebhook(raw: string | null): string | null {
  if (!raw) return null;
  try {
    return `${new URL(raw).hostname}/…`;
  } catch {
    return null;
  }
}

const LABELS: Record<MonitorEvent["kind"], string> = {
  baseline: "baseline",
  "new-finding": "NEW",
  resolved: "resolved",
  unreachable: "UNREACHABLE",
  recovered: "recovered",
};

/** Slack uses `text`, Discord uses `content`; sending both keeps one payload working for either. */
export async function sendWebhook(raw: string, events: MonitorEvent[]): Promise<void> {
  const url = await assertWebhookUrl(raw);
  const lines = events.map((e) => {
    const sev = e.severity ? ` [${e.severity}]` : "";
    return `• ${e.host}: ${LABELS[e.kind]}${sev} ${e.title}`;
  });
  const text = `QuantumGuard: ${events.length} change${events.length === 1 ? "" : "s"}\n${lines.join("\n")}`.slice(0, 1900);

  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, content: text, events }),
    redirect: "manual",
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`Webhook responded with ${res.status}`);
}
