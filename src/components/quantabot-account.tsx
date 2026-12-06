"use client";

import { useCallback, useEffect, useState } from "react";

type Repos =
  | { configured: false }
  | { configured: true; login: string | null; repos: { fullName: string; private: boolean }[]; installUrl: string | null; error?: string };

const AUTH_MESSAGES: Record<string, string> = {
  failed: "GitHub sign-in did not complete. Try again.",
  unavailable: "Sign in with GitHub is not set up on this server.",
};

/**
 * Sign in with GitHub, and the repositories where QuantaBot is installed. Shown above the repository form
 * when the server has QuantaBot set up. Picking a repository scans it, private ones included, with no token.
 */
export function QuantabotAccount({
  authResult,
  busy,
  onPick,
}: {
  authResult: string | null;
  busy: boolean;
  onPick: (repo: string) => void;
}) {
  const [data, setData] = useState<Repos | null>(null);

  const load = useCallback(() => {
    fetch("/api/quantabot/repos")
      .then((r) => r.json())
      .then((d: Repos) => setData(d))
      .catch(() => setData({ configured: false }));
  }, []);

  useEffect(load, [load]);

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    load();
  }

  if (!data?.configured) return null;

  const message = authResult && AUTH_MESSAGES[authResult];
  return (
    <section className="rounded-2xl border border-violet-600/40 bg-violet-600/5 p-5">
      <h2 className="text-sm font-semibold text-zinc-100">QuantaBot</h2>
      <p className="mt-1 text-xs text-zinc-400">
        Fixes TLS settings in nginx, Apache and HAProxy configs and opens a pull request. It checks a repository
        automatically when you install it and when you push a config change to the default branch.
      </p>
      {message && <p className="mt-3 text-xs text-red-400">{message}</p>}

      {!data.login ? (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          {/* A full navigation, not fetch: GitHub's sign-in page must open in this tab. */}
          <a
            href="/api/auth/github/login"
            className="rounded-lg bg-violet-600 px-4 py-2 font-mono text-sm font-medium uppercase tracking-wider text-black hover:bg-violet-500"
          >
            Sign in with GitHub
          </a>
          <span className="text-xs text-zinc-500">No token to paste. Private repositories where QuantaBot is installed scan too.</span>
        </div>
      ) : (
        <div className="mt-3 flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
            Signed in as <span className="font-mono text-zinc-200">@{data.login}</span>
            <button onClick={signOut} className="text-zinc-500 underline-offset-2 hover:text-zinc-300 hover:underline">
              Sign out
            </button>
          </div>
          {data.error && <p className="text-xs text-red-400">{data.error}</p>}
          {data.repos.length > 0 ? (
            <div className="flex flex-wrap gap-2">
              {data.repos.map((r) => (
                <button
                  key={r.fullName}
                  disabled={busy}
                  onClick={() => onPick(r.fullName)}
                  className="rounded-lg border border-zinc-700 px-3 py-1.5 font-mono text-xs text-zinc-200 hover:bg-zinc-800 disabled:opacity-50"
                >
                  {r.fullName}
                  {r.private && <span className="ml-1.5 text-zinc-500">private</span>}
                </button>
              ))}
            </div>
          ) : (
            !data.error && <p className="text-xs text-zinc-400">QuantaBot is not installed on any repository you can write to yet.</p>
          )}
          {data.installUrl && (
            <a href={data.installUrl} target="_blank" rel="noreferrer" className="text-xs text-violet-300 underline underline-offset-2">
              Install QuantaBot on more repositories
            </a>
          )}
        </div>
      )}
    </section>
  );
}
