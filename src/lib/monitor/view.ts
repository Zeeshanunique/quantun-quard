import type { MonitorState } from "./types";
import { maskWebhook } from "./webhook";

/** What the API returns: never the raw webhook URL, which can embed a secret. */
export function view(state: MonitorState) {
  return {
    hosts: state.hosts,
    webhook: maskWebhook(state.webhookUrl),
    snapshots: state.hosts.map((h) => state.snapshots[h]).filter(Boolean),
    events: state.events.slice(0, 50),
    lastRunAt: state.lastRunAt,
    lastWebhookError: state.lastWebhookError,
  };
}

export type MonitorView = ReturnType<typeof view>;
