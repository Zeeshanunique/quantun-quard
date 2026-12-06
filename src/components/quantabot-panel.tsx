"use client";

import { useEffect, useState } from "react";
import { inSampleDir, pathRole } from "@/lib/file-kinds";
import type { RepoFinding } from "@/lib/repo-types";

type Status =
  | { configured: false }
  | { configured: true; login: string | null; installed?: boolean; installUrl?: string; error?: string };
type RunResult =
  | { status: "opened" | "updated"; pullRequest: string; changes: number; files: number; skipped: number }
  | { status: "nothing-to-fix"; skipped: number; remaining: number };

/** Findings QuantaBot can change: a machine-applicable fix, in the project's own files. */
function countFixable(findings: RepoFinding[]): number {
  const lines = new Set<string>();
  for (const f of findings) {
    const autofix = (f as RepoFinding & { autofix?: unknown[] }).autofix;
    if (f.source === "config" && autofix?.length && pathRole(f.file) === null && !inSampleDir(f.file)) lines.add(`${f.file}:${f.line}`);
  }
  return lines.size;
}

/** Shown under a repository scan: install link, or the button that opens the pull request. */
export function QuantabotPanel({ repo, findings }: { repo: string; findings: RepoFinding[] }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<RunResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fixable = countFixable(findings);
  // Findings that need action: info is inventory, and "post-quantum in use" is good news.
  const actionable = findings.filter((f) => f.severity !== "info" && f.ruleId !== "code-pq-present").length;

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
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo }),
      });
      const json = await res.json().catch(() => ({}));
      if (res.status === 401) setStatus((s) => (s?.configured ? { ...s, login: null } : s));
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
          and choose this repository, then scan again. After that it also checks automatically when you push a config change.
        </p>
      ) : fixable === 0 ? (
        <p className="mt-3 text-xs text-zinc-400">
          {actionable === 0
            ? "Nothing to fix: this repository has no weak or quantum-vulnerable cryptography that needs action."
            : `Nothing here that QuantaBot can fix automatically. The ${actionable} finding${actionable === 1 ? "" : "s"} in the fix list need${actionable === 1 ? "s" : ""} a person.`}
        </p>
      ) : !status.login ? (
        <p className="mt-3 text-xs text-zinc-300">
          <a href="/api/auth/github/login" className="text-violet-300 underline underline-offset-2">
            Sign in with GitHub
          </a>{" "}
          to have QuantaBot open the pull request.
        </p>
      ) : (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button
            onClick={run}
            disabled={busy}
            className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider hover:bg-violet-500 disabled:opacity-50"
          >
            {busy ? "Opening pull request…" : `Fix with QuantaBot (${fixable} line${fixable === 1 ? "" : "s"})`}
          </button>
          <span className="text-xs text-zinc-500">Signed in as @{status.login}</span>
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
