"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { CHROME_P256_CUTOFF, POLICY_VERSION } from "@/lib/policy";
import { Chat, type ExternalPrompt } from "./chat";
import { ConfigScanner } from "./config-scanner";
import { HowItWorks } from "./how-it-works";
import { MonitorPanel } from "./monitor-panel";
import { RepoScanner } from "./repo-scanner";
import { Scanner, type IncomingScan } from "./scanner";

const noopSubscribe = () => () => {};

/** Days until the Chrome P-256 cutoff. Null on the server so the static shell stays deterministic. */
function useDaysToCutoff(): number | null {
  return useSyncExternalStore(
    noopSubscribe,
    () => Math.ceil((new Date(`${CHROME_P256_CUTOFF}T00:00:00Z`).getTime() - Date.now()) / 86_400_000),
    () => null,
  );
}

/** Reads ?hosts=a.com,b.com from a share link and hands it up once. Lives in Suspense because it reads the URL. */
function UrlHosts({ onHosts, onAuth }: { onHosts: (hosts: string[]) => void; onAuth: (result: string) => void }) {
  const params = useSearchParams();
  const raw = params.get("hosts");
  const auth = params.get("auth");
  const done = useRef(false);
  const authDone = useRef(false);

  // Back from "Sign in with GitHub": open the Repository tab, then drop ?auth= so a reload does not repeat it.
  useEffect(() => {
    if (!auth || authDone.current) return;
    authDone.current = true;
    onAuth(auth);
    window.history.replaceState(null, "", window.location.pathname);
  }, [auth, onAuth]);

  useEffect(() => {
    if (!raw || done.current) return;
    done.current = true;
    const hosts = raw
      .split(",")
      .map((h) => h.trim().slice(0, 300))
      .filter(Boolean)
      .slice(0, 25);
    if (hosts.length > 0) onHosts(hosts);
  }, [raw, onHosts]);

  return null;
}

const TABS = [
  { id: "endpoints", label: "Endpoints" },
  { id: "config", label: "Config files" },
  { id: "repo", label: "Repository" },
  { id: "monitor", label: "Monitoring" },
  { id: "how", label: "How it works" },
] as const;

export function Dashboard() {
  const [prompt, setPrompt] = useState<ExternalPrompt | null>(null);
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("endpoints");
  const [incoming, setIncoming] = useState<IncomingScan | null>(null);
  const [authResult, setAuthResult] = useState<string | null>(null);
  const days = useDaysToCutoff();
  const ask = (text: string) => setPrompt({ id: Date.now(), text });
  const [onHosts] = useState(() => (hosts: string[]) => {
    setTab("endpoints");
    setIncoming({ id: Date.now(), hosts });
  });

  const [onAuth] = useState(() => (result: string) => {
    setTab("repo");
    setAuthResult(result);
  });

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 px-4 py-8 sm:px-6">
      <Suspense fallback={null}>
        <UrlHosts onHosts={onHosts} onAuth={onAuth} />
      </Suspense>
      <header className="border border-zinc-800 bg-zinc-950/80 backdrop-blur">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-zinc-800 px-4 py-1.5 font-mono text-[11px] uppercase tracking-wider text-zinc-500">
          <span className="flex items-center gap-1.5 text-emerald-300">
            <span aria-hidden className="size-1.5 bg-emerald-400" />
            Policy engine online
          </span>
          <span>Rules {POLICY_VERSION}</span>
          <span className="hidden sm:inline">TLS 1.3 · ML-KEM · CNSA 2.0</span>
          {days !== null && days > 0 && (
            <span className="ml-auto text-violet-300">
              T-{days}d · Chrome P-256 CA cutoff {CHROME_P256_CUTOFF}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-4 px-4 py-4">
          <div className="flex size-10 items-center justify-center border border-violet-600/60 bg-violet-600/10 text-violet-400">
            <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.6">
              <path d="M12 3 4 6v6c0 4.5 3.2 7.8 8 9 4.8-1.2 8-4.5 8-9V6l-8-3Z" strokeLinejoin="round" />
              <path d="M9 12h6M12 9v6" strokeLinecap="square" />
            </svg>
          </div>
          <div>
            <h1 className="font-mono text-xl font-semibold uppercase tracking-[0.2em] text-zinc-50">
              Quantum<span className="text-violet-500">Guard</span>
              <span aria-hidden className="cursor-blink ml-1 text-violet-500">_</span>
            </h1>
            <p className="font-mono text-xs text-zinc-500">
              &gt; post-quantum readiness for endpoints, configs and code
            </p>
          </div>
        </div>
      </header>

      <div className="grid flex-1 gap-6 lg:grid-cols-[minmax(0,1fr)_420px]">
        <div className="flex min-w-0 flex-col gap-4">
          <div role="tablist" className="flex flex-wrap border-b border-zinc-800">
            {TABS.map((t, i) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => setTab(t.id)}
                className={`-mb-px flex items-baseline gap-2 border-b-2 px-4 py-2.5 font-mono text-xs uppercase tracking-wider transition ${
                  tab === t.id
                    ? "border-violet-600 text-zinc-50"
                    : "border-transparent text-zinc-500 hover:border-zinc-600 hover:text-zinc-300"
                }`}
              >
                <span className={tab === t.id ? "text-violet-500" : "text-zinc-600"}>
                  {String(i + 1).padStart(2, "0")}
                </span>
                {t.label}
              </button>
            ))}
          </div>
          {/* All tabs stay mounted so results survive switching. */}
          <div hidden={tab !== "endpoints"}>
            <Scanner onAsk={ask} incoming={incoming} />
          </div>
          <div hidden={tab !== "config"}>
            <ConfigScanner onAsk={ask} />
          </div>
          <div hidden={tab !== "repo"}>
            <RepoScanner onAsk={ask} authResult={authResult} />
          </div>
          <div hidden={tab !== "monitor"}>
            <MonitorPanel />
          </div>
          <div hidden={tab !== "how"}>
            <HowItWorks />
          </div>
        </div>

        <aside className="lg:sticky lg:top-6 lg:h-[calc(100vh-8rem)]">
          <Chat prompt={prompt} />
        </aside>
      </div>
    </div>
  );
}
