"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { algorithmLabel, blastRadius, observedAlgorithms } from "@/lib/blast";
import { download, exportName, toCycloneDxCbom, toMarkdownReport } from "@/lib/export";
import { worstSeverity } from "@/lib/policy";
import type { ScanEntry } from "@/lib/types";
import { SnippetTabs } from "./snippets";
import { Chip, StatusBadge, type Status } from "./ui";

const EXAMPLES = ["cloudflare.com", "github.com", "letsencrypt.org", "www.google.com"];

function entryStatus(entry: ScanEntry): Status {
  if (!entry.probe.ok) return "error";
  return worstSeverity(entry.findings) ?? "clear";
}

export type IncomingScan = { id: number; hosts: string[] };

function parseHosts(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((h) => h.trim())
    .filter(Boolean);
}

export function Scanner({
  onAsk,
  incoming,
}: {
  onAsk: (text: string) => void;
  incoming: IncomingScan | null;
}) {
  const [hostsText, setHostsText] = useState(EXAMPLES.join("\n"));
  const [entries, setEntries] = useState<ScanEntry[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedAlgorithm, setSelectedAlgorithm] = useState<string | null>(null);

  const probes = useMemo(() => (entries ?? []).map((e) => e.probe), [entries]);
  const observed = useMemo(() => observedAlgorithms(probes), [probes]);
  const algorithm =
    selectedAlgorithm && observed.some((o) => o.id === selectedAlgorithm)
      ? selectedAlgorithm
      : (observed.find((o) => o.id === "ec-p256") ?? observed[0])?.id ?? null;
  const blast = useMemo(
    () => (algorithm ? blastRadius(probes, algorithm) : []),
    [probes, algorithm],
  );

  const stats = useMemo(() => {
    const list = entries ?? [];
    const reachable = list.filter((e) => e.probe.ok);
    return {
      scanned: list.length,
      critical: list.filter((e) => entryStatus(e) === "critical").length,
      hybrid: reachable.filter((e) => e.probe.ok && e.probe.supportsHybridKex).length,
      reachable: reachable.length,
      p256Ca: list.filter((e) => e.findings.some((f) => f.ruleId === "chrome-p256-ca")).length,
    };
  }, [entries]);

  const [shared, setShared] = useState(false);
  const handledIncoming = useRef<number | null>(null);

  const runScan = useCallback(async (hosts: string[]) => {
    if (hosts.length === 0) return;
    setHostsText(hosts.join("\n"));
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hosts }),
      });
      if (res.status === 429) {
        const body: { error?: string } = await res.json().catch(() => ({}));
        throw new Error(body.error ?? "Too many requests. Try again shortly.");
      }
      if (!res.ok) throw new Error("The scan failed. Try again.");
      const data: { entries: ScanEntry[] } = await res.json();
      setEntries(data.entries);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The scan failed. Try again.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (incoming && handledIncoming.current !== incoming.id) {
      handledIncoming.current = incoming.id;
      void runScan(incoming.hosts);
    }
  }, [incoming, runScan]);

  async function copyShareLink() {
    const url = new URL(window.location.href);
    url.search = "";
    url.searchParams.set("hosts", parseHosts(hostsText).join(","));
    try {
      await navigator.clipboard.writeText(url.toString());
      setShared(true);
      setTimeout(() => setShared(false), 1500);
    } catch {
      setError("Could not copy the link. Copy it from the address bar after scanning.");
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
        <label htmlFor="hosts" className="text-sm font-medium text-zinc-200">
          Hosts to probe
        </label>
        <p className="mt-1 text-xs text-zinc-500">
          One per line. Public HTTPS endpoints only, ports 443 and 8443, up to 25.
        </p>
        <textarea
          id="hosts"
          value={hostsText}
          onChange={(e) => setHostsText(e.target.value)}
          rows={4}
          spellCheck={false}
          className="mt-3 w-full resize-y rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-sm text-zinc-100 outline-none focus:border-violet-500"
        />
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <button
            onClick={() => runScan(parseHosts(hostsText))}
            disabled={loading}
            className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider transition hover:bg-violet-500 disabled:opacity-50"
          >
            {loading ? "Probing…" : "Scan"}
          </button>
          {entries && (
            <button
              onClick={() =>
                onAsk(
                  `I just scanned ${entries.map((e) => e.probe.host).join(", ")}. Re-scan them and give me a prioritized fix list, most urgent first.`,
                )
              }
              className="rounded-lg border border-zinc-700 px-4 py-2 text-sm text-zinc-200 transition hover:bg-zinc-800"
            >
              Ask the assistant to prioritize fixes
            </button>
          )}
          {error && <span className="text-sm text-red-400">{error}</span>}
        </div>
      </section>

      {entries && (
        <>
          <section className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Tile label="Hosts scanned" value={stats.scanned} />
            <Tile
              label="Critical"
              value={stats.critical}
              tone={stats.critical > 0 ? "bad" : "good"}
            />
            <Tile
              label="Hybrid PQ key exchange"
              value={`${stats.hybrid}/${stats.reachable}`}
              tone={stats.hybrid === stats.reachable ? "good" : "neutral"}
            />
            <Tile
              label="P-256 CA in chain"
              value={stats.p256Ca}
              tone={stats.p256Ca > 0 ? "bad" : "good"}
            />
          </section>

          <section className="flex flex-wrap items-center gap-2 text-xs text-zinc-500">
            Export
            <button
              onClick={() =>
                download(exportName("cbom.json"), JSON.stringify(toCycloneDxCbom(entries), null, 2), "application/json")
              }
              className="rounded-md bg-zinc-800 px-2.5 py-1 text-zinc-300 hover:bg-zinc-700"
            >
              CycloneDX CBOM
            </button>
            <button
              onClick={() => download(exportName("md"), toMarkdownReport(entries), "text/markdown")}
              className="rounded-md bg-zinc-800 px-2.5 py-1 text-zinc-300 hover:bg-zinc-700"
            >
              Markdown report
            </button>
            <button
              onClick={() => download(exportName("json"), JSON.stringify(entries, null, 2), "application/json")}
              className="rounded-md bg-zinc-800 px-2.5 py-1 text-zinc-300 hover:bg-zinc-700"
            >
              Raw JSON
            </button>
            <button
              onClick={copyShareLink}
              className="ml-auto rounded-md border border-zinc-700 px-2.5 py-1 text-zinc-300 hover:bg-zinc-800"
            >
              {shared ? "Link copied" : "Copy share link"}
            </button>
          </section>

          <section className="flex flex-col gap-3">
            {entries.map((entry) => (
              <HostRow key={entry.probe.host} entry={entry} />
            ))}
          </section>

          {observed.length > 0 && (
            <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="text-sm font-semibold text-zinc-100">Blast radius</h2>
              <p className="mt-1 text-xs text-zinc-500">
                If this algorithm were broken tomorrow, what would be exposed?
              </p>
              <select
                value={algorithm ?? ""}
                onChange={(e) => setSelectedAlgorithm(e.target.value)}
                className="mt-3 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
              >
                {observed.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.label} ({o.hosts} host{o.hosts === 1 ? "" : "s"})
                  </option>
                ))}
              </select>

              {algorithm && (
                <div className="mt-4 flex flex-col gap-3">
                  <p className="text-sm text-zinc-300">
                    {blast.length} of {stats.reachable} reachable hosts rely on{" "}
                    <span className="font-medium text-zinc-100">{algorithmLabel(algorithm)}</span>.
                  </p>
                  {blast.map((b) => (
                    <div key={b.host} className="rounded-lg bg-zinc-950 p-3">
                      <div className="font-mono text-sm text-zinc-100">{b.host}</div>
                      <ul className="mt-2 flex flex-col gap-1 text-xs text-zinc-400">
                        {b.uses.map((u, i) => (
                          <li key={i}>
                            {u.where}
                            {u.mitigated && (
                              <span className="ml-2 text-emerald-400">({u.mitigated})</span>
                            )}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}

function Tile({
  label,
  value,
  tone = "neutral",
}: {
  label: string;
  value: string | number;
  tone?: "neutral" | "good" | "bad";
}) {
  const color = { neutral: "text-zinc-100", good: "text-emerald-300", bad: "text-red-300" }[tone];
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
      <div className={`text-2xl font-semibold ${color}`}>{value}</div>
      <div className="mt-1 text-xs text-zinc-500">{label}</div>
    </div>
  );
}

function HostRow({ entry }: { entry: ScanEntry }) {
  const { probe, findings } = entry;
  const status = entryStatus(entry);

  return (
    <details className="group rounded-xl border border-zinc-800 bg-zinc-900/50">
      <summary className="flex cursor-pointer flex-wrap items-center gap-2 p-4">
        <span className="font-mono text-sm text-zinc-100">{probe.host}</span>
        <StatusBadge status={status} />
        {probe.ok ? (
          <>
            <Chip tone={probe.supportsHybridKex ? "good" : "bad"}>
              {probe.supportsHybridKex ? "Hybrid PQ key exchange" : "Classical key exchange"}
            </Chip>
            <Chip>{probe.tlsVersion}</Chip>
            <Chip>leaf {probe.chain[0]?.keyLabel}</Chip>
          </>
        ) : (
          <span className="text-xs text-zinc-500">{probe.error}</span>
        )}
        <span className="ml-auto text-xs text-zinc-600 group-open:hidden">Details</span>
      </summary>

      {probe.ok && (
        <div className="flex flex-col gap-5 border-t border-zinc-800 p-4">
          {findings.length > 0 ? (
            <ul className="flex flex-col gap-3">
              {findings.map((f) => (
                <li key={f.ruleId} className="rounded-lg bg-zinc-950 p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge status={f.severity} />
                    <span className="text-sm font-medium text-zinc-100">{f.title}</span>
                  </div>
                  <p className="mt-2 text-xs text-zinc-400">{f.detail}</p>
                  <p className="mt-2 text-xs text-zinc-300">
                    <span className="font-medium text-violet-300">Fix: </span>
                    {f.fix}
                  </p>
                  <SnippetTabs snippets={f.snippets} />
                  <a
                    href={f.source.url}
                    target="_blank"
                    rel="noreferrer"
                    className="mt-2 inline-block font-mono text-[11px] text-zinc-500 underline-offset-2 hover:underline"
                  >
                    {f.ruleId} · {f.source.label}
                  </a>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-emerald-300">No findings under the current policy.</p>
          )}

          <div>
            <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-zinc-500">
              Certificate chain
            </h3>
            <ul className="flex flex-col gap-1.5">
              {probe.chain.map((cert, i) => (
                <li
                  key={i}
                  className="flex flex-wrap items-center gap-2 rounded-lg bg-zinc-950 px-3 py-2 text-xs"
                >
                  <span className="w-20 shrink-0 text-zinc-500">{cert.role}</span>
                  <span className="min-w-0 flex-1 truncate text-zinc-300" title={cert.subject}>
                    {cert.subject.match(/CN=([^,]+)/)?.[1] ?? cert.subject}
                  </span>
                  <Chip tone={cert.role !== "leaf" && cert.algorithm === "ec-p256" ? "bad" : "neutral"}>
                    {cert.keyLabel}
                  </Chip>
                  <span className="text-zinc-600">exp {cert.notAfter.slice(0, 10)}</span>
                </li>
              ))}
            </ul>
            {!probe.rootFound && (
              <p className="mt-2 text-xs text-zinc-500">
                Root not found in the local trust store, so its key type was not checked.
              </p>
            )}
          </div>
        </div>
      )}
    </details>
  );
}
