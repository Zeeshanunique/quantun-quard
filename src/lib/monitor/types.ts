import type { Severity } from "../types";

export type MonitorStatus = Severity | "clear" | "error";

export type Snapshot = {
  host: string;
  checkedAt: string;
  status: MonitorStatus;
  tls?: string;
  hybrid?: boolean;
  error?: string;
  findings: { ruleId: string; severity: Severity; title: string }[];
};

export type MonitorEventKind =
  | "baseline"
  | "new-finding"
  | "resolved"
  | "unreachable"
  | "recovered";

export type MonitorEvent = {
  id: string;
  at: string;
  host: string;
  kind: MonitorEventKind;
  ruleId?: string;
  severity?: Severity;
  title: string;
};

export type MonitorState = {
  hosts: string[];
  webhookUrl: string | null;
  snapshots: Record<string, Snapshot>;
  events: MonitorEvent[];
  lastRunAt: string | null;
  lastWebhookError: string | null;
};

export const MAX_WATCHED_HOSTS = 25;
export const MAX_EVENTS = 200;

export function emptyState(): MonitorState {
  return {
    hosts: [],
    webhookUrl: null,
    snapshots: {},
    events: [],
    lastRunAt: null,
    lastWebhookError: null,
  };
}
