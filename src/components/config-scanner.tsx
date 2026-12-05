"use client";

import { useMemo, useState } from "react";
import { CONFIG_EXAMPLES } from "@/lib/config-examples";
import { CONFIG_KINDS, detectKind, scanConfig, type ConfigKind } from "@/lib/config-scan";
import { CodeBlock } from "./snippets";
import { StatusBadge } from "./ui";

const MAX_BYTES = 500_000;

export function ConfigScanner({ onAsk }: { onAsk: (text: string) => void }) {
  const [content, setContent] = useState("");
  const [filename, setFilename] = useState("");
  const [manualKind, setManualKind] = useState<ConfigKind | null>(null);
  const [error, setError] = useState<string | null>(null);

  const detected = useMemo(() => detectKind(filename, content), [filename, content]);
  const kind: ConfigKind = manualKind ?? detected ?? "nginx";

  const findings = useMemo(
    () => (content.trim() ? scanConfig(content, kind).sort((a, b) => a.line - b.line) : []),
    [content, kind],
  );

  async function onFile(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      setError("File is larger than 500 KB.");
      return;
    }
    setError(null);
    setFilename(file.name);
    setManualKind(null);
    setContent(await file.text());
  }

  function loadExample(id: ConfigKind) {
    setError(null);
    setFilename(CONFIG_EXAMPLES[id].filename);
    setManualKind(id);
    setContent(CONFIG_EXAMPLES[id].content);
  }

  const counts = {
    high: findings.filter((f) => f.severity === "critical" || f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    info: findings.filter((f) => f.severity === "info").length,
  };

  return (
    <div className="flex flex-col gap-6">
      <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
        <div className="flex flex-wrap items-center gap-3">
          <label className="cursor-pointer rounded-lg bg-violet-600 px-4 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider transition hover:bg-violet-500">
            Upload config
            <input
              type="file"
              accept=".conf,.cfg,.tf,.txt,text/plain"
              className="hidden"
              onChange={(e) => {
                onFile(e.target.files?.[0]);
                e.target.value = "";
              }}
            />
          </label>
          <select
            value={kind}
            onChange={(e) => setManualKind(e.target.value as ConfigKind)}
            className="rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100"
            aria-label="Config type"
          >
            {CONFIG_KINDS.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
                {detected === k.id && manualKind === null ? " (detected)" : ""}
              </option>
            ))}
          </select>
          <span className="text-xs text-zinc-500">Analyzed in your browser. Nothing is uploaded.</span>
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-zinc-500">
          Try an example:
          {CONFIG_KINDS.map((k) => (
            <button
              key={k.id}
              onClick={() => loadExample(k.id)}
              className="rounded-md bg-zinc-800 px-2 py-1 text-zinc-300 hover:bg-zinc-700"
            >
              {k.label}
            </button>
          ))}
        </div>

        <textarea
          value={content}
          onChange={(e) => {
            setContent(e.target.value);
            setFilename("");
          }}
          rows={10}
          spellCheck={false}
          placeholder="Paste an nginx, Apache, HAProxy, sshd_config or Terraform file here"
          className="mt-3 w-full resize-y rounded-lg border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 outline-none focus:border-violet-500"
        />
        {error && <p className="mt-2 text-sm text-red-400">{error}</p>}
      </section>

      {content.trim() && (
        <section className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-400">
            <span>
              {findings.length} finding{findings.length === 1 ? "" : "s"}
            </span>
            {counts.high > 0 && <StatusBadge status="high" />}
            {counts.high > 0 && <span>{counts.high}</span>}
            {counts.medium > 0 && <StatusBadge status="medium" />}
            {counts.medium > 0 && <span>{counts.medium}</span>}
            {counts.info > 0 && <StatusBadge status="info" />}
            {counts.info > 0 && <span>{counts.info}</span>}
          </div>

          {findings.length === 0 && (
            <p className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4 text-sm text-emerald-300">
              No findings for {CONFIG_KINDS.find((k) => k.id === kind)?.label}. Check that the type above
              matches your file.
            </p>
          )}

          {findings.map((f, i) => (
            <article key={`${f.ruleId}-${f.line}-${i}`} className="rounded-xl border border-zinc-800 bg-zinc-900/50 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge status={f.severity} />
                <span className="text-sm font-medium text-zinc-100">{f.title}</span>
                <span className="ml-auto font-mono text-xs text-zinc-500">line {f.line}</span>
              </div>
              <pre className="mt-3 overflow-x-auto rounded-lg bg-red-500/5 p-2 font-mono text-xs text-red-200/80">
                {f.text}
              </pre>
              <p className="mt-2 text-xs text-zinc-400">{f.detail}</p>
              <p className="mt-3 text-xs font-medium text-violet-300">Suggested change</p>
              <div className="mt-1">
                <CodeBlock code={f.suggestion} />
              </div>
              <div className="mt-3 flex items-center gap-3">
                <span className="font-mono text-[11px] text-zinc-600">{f.ruleId}</span>
                <button
                  onClick={() =>
                    onAsk(
                      `Explain this ${kind} finding and the safest way to fix it. Rule ${f.ruleId}, line ${f.line}: ${f.text}`,
                    )
                  }
                  className="text-xs text-zinc-400 underline-offset-2 hover:text-zinc-200 hover:underline"
                >
                  Ask the assistant
                </button>
              </div>
            </article>
          ))}
        </section>
      )}
    </div>
  );
}
