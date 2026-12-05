"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { CHROME_P256_CUTOFF, POLICY_VERSION } from "@/lib/policy";
import { Chat, type ExternalPrompt } from "./chat";
import { ConfigScanner } from "./config-scanner";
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
function UrlHosts({ onHosts }: { onHosts: (hosts: string[]) => void }) {
  const params = useSearchParams();
  const raw = params.get("hosts");
  const done = useRef(false);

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
] as const;

export function Dashboard() {
  const [prompt, setPrompt] = useState<ExternalPrompt | null>(null);
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("endpoints");
  const [incoming, setIncoming] = useState<IncomingScan | null>(null);
  const days = useDaysToCutoff();
  const ask = (text: string) => setPrompt({ id: Date.now(), text });
  const [onHosts] = useState(() => (hosts: string[]) => {
    setTab("endpoints");
    setIncoming({ id: Date.now(), hosts });
  });

  return (
    <div className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-6 px-4 py-8 sm:px-6">
      <Suspense fallback={null}>
        <UrlHosts onHosts={onHosts} />
      </Suspense>
      <header className="flex flex-wrap items-center gap-3">
        <div className="flex size-9 items-center justify-center rounded-lg bg-violet-600/20 text-violet-300">
          <svg viewBox="0 0 24 24" className="size-5" fill="none" stroke="currentColor" strokeWidth="1.8">
            <path d="M12 3 4 6v6c0 4.5 3.2 7.8 8 9 4.8-1.2 8-4.5 8-9V6l-8-3Z" strokeLinejoin="round" />
            <path d="m9 12 2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </div>
        <div>
          <h1 className="text-lg font-semibold tracking-tight">QuantumGuard</h1>
          <p className="text-xs text-zinc-500">Post-quantum readiness for endpoints, configs and code</p>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2 text-xs">
          {days !== null && days > 0 && (
            <span className="rounded-md bg-red-500/10 px-2 py-1 text-red-300">
              {days} days to Chrome P-256 CA cutoff ({CHROME_P256_CUTOFF})
            </span>
          )}
          <span className="rounded-md bg-zinc-800 px-2 py-1 text-zinc-400">Policy {POLICY_VERSION}</span>
        </div>
      </header>

      <div className="grid flex-1 gap-6 lg:grid-cols-[minmax(0,1fr)_420px]">
        <div className="flex min-w-0 flex-col gap-4">
          <div role="tablist" className="flex gap-1 rounded-xl bg-zinc-900 p-1 self-start">
            {TABS.map((t) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                onClick={() => setTab(t.id)}
                className={`rounded-lg px-4 py-1.5 text-sm transition ${
                  tab === t.id ? "bg-zinc-800 text-zinc-100" : "text-zinc-500 hover:text-zinc-300"
                }`}
              >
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
            <RepoScanner onAsk={ask} />
          </div>
          <div hidden={tab !== "monitor"}>
            <MonitorPanel />
          </div>
        </div>

        <aside className="lg:sticky lg:top-6 lg:h-[calc(100vh-8rem)]">
          <Chat prompt={prompt} />
        </aside>
      </div>
    </div>
  );
}
