"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { pathRole } from "@/lib/file-kinds";
import type { RepoFinding } from "@/lib/repo-types";

const TOKEN_KEY = "quantaguard:quantabot-token";
const TOKEN_EVENT = "quantaguard:quantabot-token";

function subscribe(callback: () => void) {
  window.addEventListener("storage", callback);
  window.addEventListener(TOKEN_EVENT, callback);
  return () => {
    window.removeEventListener("storage", callback);
    window.removeEventListener(TOKEN_EVENT, callback);
  };
}

/** Kept in sessionStorage only, like the monitoring token: gone when the tab closes. */
function useToken() {
  const token = useSyncExternalStore(subscribe, () => sessionStorage.getItem(TOKEN_KEY), () => null);
  const update = useCallback((value: string | null) => {
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
    window.dispatchEvent(new Event(TOKEN_EVENT));
  }, []);
  return [token, update] as const;
}

type Status = { configured: false } | { configured: true; installed?: boolean; installUrl?: string; error?: string };
type RunResult =
  | { status: "opened" | "updated"; pullRequest: string; changes: number; files: number; skipped: number }
  | { status: "nothing-to-fix"; skipped: number; remaining: number };

/** Findings QuantaBot can change: a machine-applicable fix, in the project's own files. */
function countFixable(findings: RepoFinding[]): number {
  const lines = new Set<string>();
  for (const f of findings) {
    const autofix = (f as RepoFinding & { autofix?: unknown[] }).autofix;
    if (f.source === "config" && autofix?.length && pathRole(f.file) === null) lines.add(`${f.file}:${f.line}`);
  }
  return lines.size;
}

export function QuantabotPanel({ repo, findings }: { repo: string; findings: RepoFinding[] }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [token, setToken] = useToken();
  const [tokenInput, setTokenInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fixable = countFixable(findings);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/quantabot/status?repo=${encodeURIComponent(repo)}`)
      .then((r) => r.json())
      .then((s: Status) => !cancelled && setStatus(s))
      .catch(() => !cancelled && setStatus({ configured: false }));
    return () => {
      cancelled = true;
    };
  }, [repo]);

  if (!status?.configured) return null;

  async function run() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch("/api/quantabot/fix", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ repo }),
      });
      const json = await res.json().catch(() => ({}));
      if (res.status === 401) setToken(null);
      if (!res.ok) throw new Error(json.error ?? "QuantaBot failed");
      setResult(json as RunResult);
    } catch (e) {
      setError(e instanceof Error ? e.message : "QuantaBot failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="rounded-2xl border border-violet-600/40 bg-violet-600/5 p-5">
      <h2 className="text-sm font-semibold text-zinc-100">QuantaBot</h2>
      <p className="mt-1 text-xs text-zinc-400">
        Opens a pull request on <span className="font-mono text-zinc-300">{repo}</span> with the fixes that are safe to
        apply automatically (TLS versions and hybrid post-quantum groups in nginx, Apache and HAProxy configs), and a
        checklist of everything that needs a person. It only writes to its own branch.
      </p>

      {status.installed === false ? (
        <p className="mt-3 text-xs text-zinc-300">
          QuantaBot is not installed on this repository.{" "}
          {status.installUrl && (
            <a href={status.installUrl} target="_blank" rel="noreferrer" className="text-violet-300 underline underline-offset-2">
              Install QuantaBot
            </a>
          )}{" "}
          and choose this repository, then scan again.
        </p>
      ) : fixable === 0 ? (
        <p className="mt-3 text-xs text-zinc-400">
          Nothing here that QuantaBot can fix automatically. The findings above need a person.
        </p>
      ) : !token ? (
        <form
          className="mt-3 flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (tokenInput.trim()) {
              setToken(tokenInput.trim());
              setTokenInput("");
            }
          }}
        >
          <input
            type="password"
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="QuantaBot token"
            aria-label="QuantaBot token"
            autoComplete="off"
            className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
          />
          <button className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 hover:bg-zinc-800">Unlock</button>
        </form>
      ) : (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button
            onClick={run}
            disabled={busy}
            className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider hover:bg-violet-500 disabled:opacity-50"
          >
            {busy ? "Opening pull request…" : `Fix with QuantaBot (${fixable} line${fixable === 1 ? "" : "s"})`}
          </button>
          <button onClick={() => setToken(null)} className="text-xs text-zinc-500 hover:text-zinc-300">
            Forget token
          </button>
        </div>
      )}

      {result?.status === "opened" || result?.status === "updated" ? (
        <p className="mt-3 text-sm text-emerald-300">
          {result.status === "opened" ? "Opened" : "Updated"} a pull request with {result.changes} change
          {result.changes === 1 ? "" : "s"} in {result.files} file{result.files === 1 ? "" : "s"}:{" "}
          <a href={result.pullRequest} target="_blank" rel="noreferrer" className="underline underline-offset-2">
            {result.pullRequest.replace("https://github.com/", "")}
          </a>
          {result.skipped > 0 ? ` (${result.skipped} file${result.skipped === 1 ? "" : "s"} left for a person)` : ""}
        </p>
      ) : result?.status === "nothing-to-fix" ? (
        <p className="mt-3 text-sm text-zinc-300">Nothing to fix automatically on the default branch, so no pull request was opened.</p>
      ) : null}
      {error && <p className="mt-3 text-sm text-red-400">{error}</p>}
    </section>
  );
}
