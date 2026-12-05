"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import type { MonitorView } from "@/lib/monitor/view";
import type { MonitorEvent } from "@/lib/monitor/types";
import { Chip, StatusBadge } from "./ui";

const TOKEN_KEY = "quantumguard-monitor-token";
const TOKEN_EVENT = "quantumguard-token";

function subscribe(callback: () => void) {
  window.addEventListener("storage", callback);
  window.addEventListener(TOKEN_EVENT, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(TOKEN_EVENT, callback);
  };
}

/** The token lives in sessionStorage only: it is gone when the tab closes. */
function useToken() {
  const token = useSyncExternalStore(
    subscribe,
    () => sessionStorage.getItem(TOKEN_KEY),
    () => null,
  );
  const update = useCallback((value: string | null) => {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
    window.dispatchEvent(new Event(TOKEN_EVENT));
  }, []);
  return [token, update] as const;
}

const KIND_LABEL: Record<MonitorEvent["kind"], string> = {
  baseline: "First check",
  "new-finding": "New",
  resolved: "Resolved",
  unreachable: "Unreachable",
  recovered: "Recovered",
};

function formatTime(iso: string | null) {
  return iso ? new Date(iso).toLocaleString() : "never";
}

export function MonitorPanel() {
  const [token, setToken] = useToken();
  const [tokenInput, setTokenInput] = useState("");
  const [data, setData] = useState<MonitorView | null>(null);
  const [hostsText, setHostsText] = useState("");
  const [webhookInput, setWebhookInput] = useState("");
  const [busy, setBusy] = useState<"save" | "run" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const call = useCallback(
    async <T,>(method: "GET" | "PUT" | "POST", path: string, body?: unknown): Promise<T> => {
      const res = await fetch(path, {
        method,
        headers: {
          Authorization: `Bearer ${token ?? ""}`,
          ...(body ? { "Content-Type": "application/json" } : {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });
      const json = (await res.json().catch(() => ({}))) as T & { error?: string };
      if (res.status === 401) setToken(null);
      if (!res.ok) throw new Error(json.error ?? "Request failed");
      return json;
    },
    [token, setToken],
  );

  useEffect(() => {
    if (!token) return;
    let live = true;
    call<MonitorView>("GET", "/api/monitor")
      .then((d) => {
        if (!live) return;
        setError(null);
        setData(d);
        setHostsText(d.hosts.join("\n"));
      })
      .catch((e: Error) => live && setError(e.message));
    return () => {
      live = false;
    };
  }, [token, call]);

  async function save(webhookUrl?: string | null) {
    setBusy("save");
    setError(null);
    setNotice(null);
    try {
      const hosts = hostsText.split(/[\s,]+/).filter(Boolean);
      const typed = webhookInput.trim();
      const payload: { hosts: string[]; webhookUrl?: string | null } = { hosts };
      if (webhookUrl !== undefined) payload.webhookUrl = webhookUrl;
      else if (typed) payload.webhookUrl = typed;
      const d = await call<MonitorView>("PUT", "/api/monitor", payload);
      setData(d);
      setHostsText(d.hosts.join("\n"));
      setWebhookInput("");
      setNotice("Saved.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setBusy(null);
    }
  }

  async function runNow() {
    setBusy("run");
    setError(null);
    setNotice(null);
    try {
      const d = await call<MonitorView & { summary: { checked: number; changes: number; webhook: string } }>(
        "POST",
        "/api/monitor/run",
      );
      setData(d);
      setNotice(
        `Checked ${d.summary.checked} host${d.summary.checked === 1 ? "" : "s"}, ${d.summary.changes} change${d.summary.changes === 1 ? "" : "s"}, webhook ${d.summary.webhook}.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Run failed");
    } finally {
      setBusy(null);
    }
  }

  if (!token) {
    return (
      <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
        <h2 className="text-sm font-semibold text-zinc-100">Scheduled monitoring</h2>
        <p className="mt-1 text-xs text-zinc-500">
          Watch hosts on a schedule and get notified when something changes. Enter the monitor token from
          your server&apos;s MONITOR_TOKEN setting.
        </p>
        <form
          className="mt-4 flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (tokenInput.trim()) {
              setError(null);
              setToken(tokenInput.trim());
              setTokenInput("");
            }
          }}
        >
          <input
            type="password"
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="Monitor token"
            autoComplete="off"
            className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
          />
          <button className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider hover:bg-violet-500">
            Connect
          </button>
        </form>
        {error && <p className="mt-3 text-sm text-red-400">{error}</p>}
      </section>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold text-zinc-100">Watchlist</h2>
          <span className="text-xs text-zinc-500">Last run: {formatTime(data?.lastRunAt ?? null)}</span>
          <button
            onClick={() => setToken(null)}
            className="ml-auto text-xs text-zinc-500 underline-offset-2 hover:text-zinc-300 hover:underline"
          >
            Disconnect
          </button>
        </div>
        <p className="mt-1 text-xs text-zinc-500">
          Checked daily at 06:00 UTC when deployed on Vercel (Cron). Use Run now to check immediately.
        </p>

        <textarea
          value={hostsText}
          onChange={(e) => setHostsText(e.target.value)}
          rows={4}
          spellCheck={false}
          placeholder="One host per line, up to 25"
          className="mt-3 w-full resize-y rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-sm text-zinc-100 outline-none focus:border-violet-500"
        />

        <label htmlFor="webhook" className="mt-3 block text-xs font-medium text-zinc-300">
          Webhook (Slack, Discord or any https endpoint)
        </label>
        <div className="mt-1 flex gap-2">
          <input
            id="webhook"
            value={webhookInput}
            onChange={(e) => setWebhookInput(e.target.value)}
            placeholder={data?.webhook ? `Configured: ${data.webhook}` : "https://hooks.slack.com/services/…"}
            autoComplete="off"
            className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
          />
          {data?.webhook && (
            <button
              onClick={() => save(null)}
              disabled={busy !== null}
              className="rounded-lg border border-zinc-700 px-3 py-2 text-sm text-zinc-300 hover:bg-zinc-800 disabled:opacity-50"
            >
              Clear
            </button>
          )}
        </div>
        {data?.lastWebhookError && (
          <p className="mt-2 text-xs text-amber-300">Last webhook failed: {data.lastWebhookError}</p>
        )}

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <button
            onClick={() => save()}
            disabled={busy !== null}
            className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider hover:bg-violet-500 disabled:opacity-50"
          >
            {busy === "save" ? "Saving…" : "Save"}
          </button>
          <button
            onClick={runNow}
            disabled={busy !== null || !data || data.hosts.length === 0}
            className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
          >
            {busy === "run" ? "Checking…" : "Run now"}
          </button>
          {notice && <span className="text-sm text-emerald-300">{notice}</span>}
          {error && <span className="text-sm text-red-400">{error}</span>}
        </div>
      </section>

      {data && data.snapshots.length > 0 && (
        <section className="flex flex-col gap-2">
          {data.snapshots.map((s) => (
            <div
              key={s.host}
              className="flex flex-wrap items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-3"
            >
              <span className="font-mono text-sm text-zinc-100">{s.host}</span>
              <StatusBadge status={s.status} />
              {s.error ? (
                <span className="text-xs text-zinc-500">{s.error}</span>
              ) : (
                <>
                  <Chip>{s.tls}</Chip>
                  <Chip tone={s.hybrid ? "good" : "bad"}>{s.hybrid ? "Hybrid PQ" : "Classical"}</Chip>
                  <span className="text-xs text-zinc-500">
                    {s.findings.length} finding{s.findings.length === 1 ? "" : "s"}
                  </span>
                </>
              )}
              <span className="ml-auto text-xs text-zinc-600">{formatTime(s.checkedAt)}</span>
            </div>
          ))}
        </section>
      )}

      {data && (
        <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
          <h2 className="text-sm font-semibold text-zinc-100">Changes</h2>
          {data.events.length === 0 ? (
            <p className="mt-2 text-xs text-zinc-500">Nothing yet. Run a check to record the baseline.</p>
          ) : (
            <ul className="mt-3 flex flex-col gap-2">
              {data.events.map((e) => (
                <li key={e.id} className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="w-36 shrink-0 text-zinc-600">{formatTime(e.at)}</span>
                  <span className="font-mono text-zinc-300">{e.host}</span>
                  {e.severity ? (
                    <StatusBadge status={e.severity} />
                  ) : null}
                  <Chip tone={e.kind === "resolved" || e.kind === "recovered" ? "good" : e.kind === "unreachable" ? "bad" : "neutral"}>
                    {KIND_LABEL[e.kind]}
                  </Chip>
                  <span className="text-zinc-400">{e.title}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
