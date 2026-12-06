"use client";

import { useMemo, useState } from "react";
import { download, exportName } from "@/lib/export";
import { MAX_FILE_BYTES, isScannable } from "@/lib/file-kinds";
import { buildPlan, countBySeverity, emptyPlanMessage, toRepoMarkdown } from "@/lib/plan";
import { toRepoCbom } from "@/lib/repo-cbom";
import type { RepoFinding, RepoScan } from "@/lib/repo-types";
import { QuantabotAccount } from "./quantabot-account";
import { QuantabotPanel } from "./quantabot-panel";
import { CodeBlock } from "./snippets";
import { StatusBadge } from "./ui";

const MAX_FILES = 400;
const MAX_TOTAL_BYTES = 4_000_000;
const MAX_LISTED = 300;

type Picked = { path: string; file: File };

function pick(list: FileList | null): { picked: Picked[]; skipped: number } {
  const picked: Picked[] = [];
  let skipped = 0;
  for (const file of Array.from(list ?? [])) {
    const path = file.webkitRelativePath || file.name;
    if (isScannable(path) && file.size <= MAX_FILE_BYTES) picked.push({ path, file });
    else skipped++;
  }
  return { picked, skipped };
}

export function RepoScanner({ onAsk, authResult = null }: { onAsk: (text: string) => void; authResult?: string | null }) {
  const [scan, setScan] = useState<RepoScan | null>(null);
  const [skipped, setSkipped] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [repo, setRepo] = useState("");
  const [branch, setBranch] = useState("");
  const [token, setToken] = useState("");

  async function runGithub(target = repo) {
    if (!target.trim()) return;
    setError(null);
    setScan(null);
    setSkipped(0);
    setBusy(true);
    try {
      const res = await fetch("/api/repo-scan/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo: target, ref: branch || undefined, token: token || undefined }),
      });
      const json = (await res.json().catch(() => ({}))) as RepoScan & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "Scan failed");
      setScan(json);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed");
    } finally {
      setBusy(false);
    }
  }

  async function run(list: FileList | null) {
    const { picked, skipped: skippedCount } = pick(list);
    setError(null);
    setScan(null);
    setSkipped(skippedCount);

    if (picked.length === 0) {
      setError("No scannable files found. Looked for source code, certificates, keys and nginx, Apache, HAProxy, sshd or Terraform configs.");
      return;
    }
    if (picked.length > MAX_FILES || picked.reduce((sum, p) => sum + p.file.size, 0) > MAX_TOTAL_BYTES) {
      setError(`That is more than the web upload allows (${MAX_FILES} files, 4 MB). Pick a subfolder, or use the CLI for the whole repository.`);
      return;
    }

    setBusy(true);
    try {
      const body = new FormData();
      for (const { path, file } of picked) {
        body.append("paths", path);
        body.append("files", file);
      }
      const res = await fetch("/api/repo-scan", { method: "POST", body });
      const json = (await res.json().catch(() => ({}))) as RepoScan & { error?: string };
      if (!res.ok) throw new Error(json.error ?? "Scan failed");
      setScan(json);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed");
    } finally {
      setBusy(false);
    }
  }

  const plan = useMemo(() => (scan ? buildPlan(scan.findings) : []), [scan]);
  const counts = useMemo(() => (scan ? countBySeverity(scan.findings) : null), [scan]);
  const listed = useMemo(() => {
    const byFile = new Map<string, RepoFinding[]>();
    for (const f of (scan?.findings ?? []).filter((f) => f.ruleId !== "code-pq-present").slice(0, MAX_LISTED)) {
      byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
    }
    return [...byFile];
  }, [scan]);
  const pqFiles = scan?.findings.filter((f) => f.ruleId === "code-pq-present") ?? [];

  const button =
    "cursor-pointer rounded-lg px-4 py-2 text-sm font-medium transition";

  return (
    <div className="flex flex-col gap-6">
      <QuantabotAccount
        authResult={authResult}
        busy={busy}
        onPick={(name) => {
          setRepo(name);
          setBranch("");
          runGithub(name);
        }}
      />
      <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
        <h2 className="text-sm font-semibold text-zinc-100">Scan a GitHub repository</h2>
        <p className="mt-1 text-xs text-zinc-500">
          Paste a repository and QuantumGuard downloads it from GitHub and scans the whole thing. Public
          repositories need nothing else.
        </p>
        <form
          className="mt-3 flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            runGithub();
          }}
        >
          <input
            value={repo}
            onChange={(e) => setRepo(e.target.value)}
            placeholder="owner/repo or https://github.com/owner/repo"
            aria-label="GitHub repository"
            spellCheck={false}
            className="min-w-0 flex-[3] basis-64 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
          />
          <input
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            placeholder="Branch or tag (default branch)"
            aria-label="Branch or tag"
            spellCheck={false}
            className="min-w-0 flex-1 basis-40 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
          />
          <button
            disabled={busy || !repo.trim()}
            className="rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider hover:bg-violet-500 disabled:opacity-50"
          >
            {busy ? "Scanning…" : "Scan repository"}
          </button>
        </form>
        <details className="mt-3 text-xs text-zinc-500">
          <summary className="cursor-pointer text-zinc-400">Private repository without QuantaBot</summary>
          <p className="mt-2">
            Paste a fine-grained personal access token with read-only Contents access to that one repository.
            It is sent over HTTPS, used for this download only, and never stored or logged.
          </p>
          <input
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="GitHub token"
            aria-label="GitHub token"
            autoComplete="off"
            className="mt-2 w-full rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
          />
        </details>
      </section>

      <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
        <h2 className="text-sm font-semibold text-zinc-100">Or upload a folder or files</h2>
        <p className="mt-1 text-xs text-zinc-500">
          Scans source code, certificates, keys and server configs. node_modules, .git and build folders are
          skipped. Files are analyzed on this server and not stored.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-3">
          <label className={`${button} bg-violet-600 text-black font-mono uppercase tracking-wider hover:bg-violet-500 ${busy ? "pointer-events-none opacity-50" : ""}`}>
            Choose folder
            <input
              type="file"
              className="hidden"
              // webkitdirectory is not in React's typings but is supported by all current browsers.
              {...({ webkitdirectory: "", directory: "" } as Record<string, string>)}
              multiple
              onChange={(e) => {
                run(e.target.files);
                e.target.value = "";
              }}
            />
          </label>
          <label className={`${button} border border-zinc-700 text-zinc-200 hover:bg-zinc-800 ${busy ? "pointer-events-none opacity-50" : ""}`}>
            Choose files
            <input
              type="file"
              className="hidden"
              multiple
              onChange={(e) => {
                run(e.target.files);
                e.target.value = "";
              }}
            />
          </label>
          {busy && <span className="text-sm text-zinc-400">Scanning…</span>}
        </div>
        <p className="mt-3 text-xs text-zinc-500">
          Limit: {MAX_FILES} files and 4 MB per upload. For whole repositories or pull requests, use the CLI or
          the GitHub Action.
        </p>
        {error && <p className="mt-3 text-sm text-red-400">{error}</p>}
      </section>

      {scan && counts && (
        <>
          {scan.root !== "upload" && <QuantabotPanel repo={scan.root.split("@")[0]} findings={scan.findings} />}
          <section className="flex flex-wrap items-center gap-3">
            {(["critical", "high", "medium", "info"] as const).map((s) => (
              <div key={s} className="flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900/50 px-4 py-2">
                <StatusBadge status={s} />
                <span className="text-lg font-semibold text-zinc-100">{counts[s]}</span>
              </div>
            ))}
            <span className="text-xs text-zinc-500">
              {scan.root !== "upload" ? `${scan.root}: ` : ""}
              {scan.filesScanned} files scanned{skipped > 0 ? `, ${skipped} skipped` : ""}
              {scan.truncated ? " (partial: size limit reached, use the CLI for the rest)" : ""}
            </span>
            <div className="ml-auto flex flex-wrap gap-2">
              <button
                onClick={() => download(exportName("cbom.json"), JSON.stringify(toRepoCbom(scan), null, 2), "application/json")}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                CycloneDX CBOM
              </button>
              <button
                onClick={() => download(exportName("md"), toRepoMarkdown(scan), "text/markdown")}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                Markdown report
              </button>
              <button
                onClick={() => download(exportName("json"), JSON.stringify({ plan, ...scan }, null, 2), "application/json")}
                className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
              >
                Raw JSON
              </button>
            </div>
          </section>

          {plan.length === 0 ? (
            <p
              className={`rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 text-sm ${
                counts.info > 0 ? "text-sky-300" : "text-emerald-300"
              }`}
            >
              {emptyPlanMessage(counts.info)}
            </p>
          ) : (
            <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="text-sm font-semibold text-zinc-100">Fix this first</h2>
              <ol className="mt-3 flex flex-col gap-4">
                {plan.slice(0, 10).map((item, i) => (
                  <li key={`${item.ruleId}:${item.title}`} className="flex gap-3">
                    <span className="mt-0.5 w-5 shrink-0 text-right text-xs text-zinc-600">{i + 1}.</span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={item.severity} />
                        <span className="text-sm font-medium text-zinc-100">{item.title}</span>
                        <span className="text-xs text-zinc-500">
                          {item.count} place{item.count === 1 ? "" : "s"}
                        </span>
                      </div>
                      <p className="mt-1 break-all font-mono text-[11px] text-zinc-500">{item.where.join("  ·  ")}</p>
                      <p className="mt-1 text-xs text-zinc-300">{item.fix}</p>
                      <p className="mt-1 text-xs text-zinc-500">
                        <span className="text-zinc-400">{item.standard.area}:</span> {item.standard.guidance}
                      </p>
                      <button
                        onClick={() =>
                          onAsk(
                            `Explain "${item.title}" (rule ${item.ruleId}, ${item.count} places, e.g. ${item.where[0]}) and give a concrete migration path.`,
                          )
                        }
                        className="mt-1 text-xs text-zinc-400 underline-offset-2 hover:text-zinc-200 hover:underline"
                      >
                        Ask the assistant
                      </button>
                    </div>
                  </li>
                ))}
              </ol>
            </section>
          )}

          {pqFiles.length > 0 && (
            <p className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 text-xs text-emerald-300">
              Post-quantum algorithms already referenced in {pqFiles.length} file{pqFiles.length === 1 ? "" : "s"}:{" "}
              <span className="font-mono text-zinc-400">{pqFiles.slice(0, 5).map((f) => f.file).join(", ")}</span>
            </p>
          )}

          {listed.length > 0 && (
            <section className="flex flex-col gap-2">
              <h2 className="text-sm font-semibold text-zinc-100">All findings</h2>
              {listed.map(([file, findings], index) => (
                <details
                  key={file}
                  open={index < 3}
                  className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4"
                >
                  <summary className="cursor-pointer break-all font-mono text-sm text-zinc-200">
                    {file} <span className="text-xs text-zinc-500">({findings.length})</span>
                  </summary>
                  <div className="mt-3 flex flex-col gap-4">
                    {findings.map((f, i) => (
                      <article key={`${f.ruleId}-${f.line}-${i}`}>
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusBadge status={f.severity} />
                          <span className="text-sm text-zinc-100">{f.title}</span>
                          <span className="ml-auto font-mono text-xs text-zinc-500">line {f.line}</span>
                        </div>
                        <pre className="mt-2 overflow-x-auto rounded-lg bg-red-500/5 p-2 font-mono text-xs text-red-200/80">
                          {f.text}
                        </pre>
                        <p className="mt-2 text-xs text-zinc-400">{f.detail}</p>
                        <div className="mt-2">
                          <CodeBlock code={f.suggestion} />
                        </div>
                        <span className="mt-1 block font-mono text-[11px] text-zinc-600">{f.ruleId}</span>
                      </article>
                    ))}
                  </div>
                </details>
              ))}
              {scan.findings.length > MAX_LISTED && (
                <p className="text-xs text-zinc-500">Showing the first {MAX_LISTED} findings. Export the report for the rest.</p>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}
