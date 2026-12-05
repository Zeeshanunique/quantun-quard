"use client";

import { useState } from "react";
import type { Snippet } from "@/lib/types";

export function CodeBlock({ code }: { code: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard can be unavailable on insecure origins; the text stays selectable.
    }
  }

  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-lg bg-black/50 p-3 pr-16 font-mono text-xs leading-relaxed text-zinc-200">
        {code}
      </pre>
      <button
        onClick={copy}
        className="absolute right-2 top-2 rounded-md bg-zinc-800 px-2 py-1 text-[11px] text-zinc-300 hover:bg-zinc-700"
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function SnippetTabs({ snippets }: { snippets: Snippet[] }) {
  const [active, setActive] = useState(0);
  if (snippets.length === 0) return null;
  const current = snippets[Math.min(active, snippets.length - 1)];

  return (
    <div className="mt-3">
      <div className="mb-2 flex flex-wrap gap-1">
        {snippets.map((s, i) => (
          <button
            key={s.label}
            onClick={() => setActive(i)}
            className={`rounded-md px-2 py-1 text-[11px] transition ${
              i === active ? "bg-violet-600/30 text-violet-200" : "bg-zinc-800 text-zinc-400 hover:text-zinc-200"
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>
      <CodeBlock code={current.code} />
    </div>
  );
}
