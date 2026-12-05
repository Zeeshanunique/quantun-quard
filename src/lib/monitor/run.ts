import { scanHosts } from "../scan";
import { diffSnapshots, toSnapshot } from "./diff";
import { loadState, saveState } from "./store";
import { MAX_EVENTS, MAX_WATCHED_HOSTS, type MonitorEvent, type MonitorState } from "./types";
import { sendWebhook } from "./webhook";

export type RunSummary = {
  checked: number;
  changes: number;
  webhook: "sent" | "skipped" | "failed";
};

/** Scan the watchlist, record what changed, notify the webhook, and persist. */
export async function runMonitor(): Promise<{ state: MonitorState; summary: RunSummary }> {
  const state = await loadState();
  const now = new Date().toISOString();

  const entries = await scanHosts(state.hosts, MAX_WATCHED_HOSTS);
  const newEvents: MonitorEvent[] = [];
  const snapshots: MonitorState["snapshots"] = {};

  for (const entry of entries) {
    const snapshot = toSnapshot(entry, now);
    newEvents.push(...diffSnapshots(state.snapshots[snapshot.host], snapshot));
    snapshots[snapshot.host] = snapshot;
  }

  const notable = newEvents.filter((e) => e.kind !== "baseline");
  let webhook: RunSummary["webhook"] = "skipped";
  let lastWebhookError: string | null = state.lastWebhookError;

  if (state.webhookUrl && notable.length > 0) {
    try {
      await sendWebhook(state.webhookUrl, notable);
      webhook = "sent";
      lastWebhookError = null;
    } catch (error) {
      webhook = "failed";
      lastWebhookError = error instanceof Error ? error.message : "Webhook failed";
    }
  }

  const next: MonitorState = {
    ...state,
    snapshots,
    events: [...newEvents, ...state.events].slice(0, MAX_EVENTS),
    lastRunAt: now,
    lastWebhookError,
  };
  await saveState(next);
  return { state: next, summary: { checked: entries.length, changes: notable.length, webhook } };
}
