"use client";

import { useChat } from "@ai-sdk/react";
import { DefaultChatTransport } from "ai";
import { useEffect, useRef, useState } from "react";
import type { ChatMessage } from "@/lib/chat-tools";
import type { ScanSummary } from "@/lib/scan";
import { StatusBadge } from "./ui";

const transport = new DefaultChatTransport({ api: "/api/chat" });

const SUGGESTIONS = [
  "Scan cloudflare.com and github.com and tell me what to fix first.",
  "If P-256 broke tomorrow, which of cloudflare.com, github.com and letsencrypt.org are exposed?",
  "What do I need to change in nginx to get hybrid post-quantum key exchange?",
];

export type ExternalPrompt = { id: number; text: string };

/** Show our own rate-limit message; keep every other server detail out of the UI. */
function describeError(error: Error): string {
  try {
    const body = JSON.parse(error.message) as { error?: string };
    if (body.error?.startsWith("Too many requests")) return body.error;
  } catch {
    // not JSON: fall through
  }
  return "The assistant is unavailable. Check that GEMINI_API_KEY is set in .env.local.";
}

export function Chat({ prompt }: { prompt: ExternalPrompt | null }) {
  const { messages, sendMessage, status, stop, error } = useChat<ChatMessage>({ transport });
  const [input, setInput] = useState("");
  const scrollRef = useRef<HTMLDivElement>(null);
  const handledPrompt = useRef<number | null>(null);

  useEffect(() => {
    if (prompt && handledPrompt.current !== prompt.id) {
      handledPrompt.current = prompt.id;
      sendMessage({ text: prompt.text });
    }
  }, [prompt, sendMessage]);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [messages, status]);

  const busy = status === "submitted" || status === "streaming";

  return (
    <div className="flex h-full min-h-0 flex-col rounded-2xl border border-zinc-800 bg-zinc-900/50">
      <div className="border-b border-zinc-800 px-4 py-3">
        <h2 className="text-sm font-semibold text-zinc-100">Migration assistant</h2>
        <p className="text-xs text-zinc-500">Probes hosts and answers from the policy rules.</p>
      </div>

      <div ref={scrollRef} className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-4">
        {messages.length === 0 && (
          <div className="flex flex-col gap-2">
            {SUGGESTIONS.map((s) => (
              <button
                key={s}
                onClick={() => sendMessage({ text: s })}
                className="rounded-lg border border-zinc-800 p-3 text-left text-xs text-zinc-300 transition hover:bg-zinc-800"
              >
                {s}
              </button>
            ))}
          </div>
        )}

        {messages.map((message) => (
          <div
            key={message.id}
            className={
              message.role === "user"
                ? "ml-8 self-end rounded-2xl bg-violet-600 px-3.5 py-2 text-sm text-black"
                : "flex flex-col gap-2 text-sm text-zinc-200"
            }
          >
            {message.parts.map((part, index) => {
              switch (part.type) {
                case "text":
                  return (
                    <p key={index} className="whitespace-pre-wrap">
                      {part.text}
                    </p>
                  );
                case "tool-scanHosts":
                  return <ScanToolCard key={part.toolCallId} part={part} />;
                case "tool-simulateBreak":
                  return <BreakToolCard key={part.toolCallId} part={part} />;
                default:
                  return null;
              }
            })}
          </div>
        ))}

        {status === "submitted" && <p className="text-xs text-zinc-500">Thinking…</p>}
        {error && (
          <p className="rounded-lg bg-red-500/10 p-3 text-xs text-red-300">{describeError(error)}</p>
        )}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          const text = input.trim();
          if (!text || busy) return;
          sendMessage({ text });
          setInput("");
        }}
        className="flex gap-2 border-t border-zinc-800 p-3"
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about a host, a rule, or a fix…"
          className="min-w-0 flex-1 rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-violet-500"
        />
        {busy ? (
          <button
            type="button"
            onClick={() => stop()}
            className="rounded-lg border border-zinc-700 px-3 py-2 text-sm text-zinc-200 hover:bg-zinc-800"
          >
            Stop
          </button>
        ) : (
          <button
            type="submit"
            disabled={!input.trim()}
            className="rounded-lg bg-violet-600 px-3 py-2 text-sm font-medium text-black font-mono uppercase tracking-wider hover:bg-violet-500 disabled:opacity-50"
          >
            Send
          </button>
        )}
      </form>
    </div>
  );
}

type ToolPart<I, O> = {
  state: string;
  input?: I;
  output?: O;
  errorText?: string;
};

function ToolShell({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-zinc-800 bg-zinc-950 p-3">
      <div className="text-[11px] font-medium uppercase tracking-wide text-zinc-500">{title}</div>
      <div className="mt-2 flex flex-col gap-2">{children}</div>
    </div>
  );
}

function ScanToolCard({
  part,
}: {
  part: ToolPart<{ hosts?: (string | undefined)[] }, ScanSummary[]>;
}) {
  if (part.state === "output-error") {
    return <ToolShell title="Scan failed">{part.errorText}</ToolShell>;
  }
  if (part.state !== "output-available" || !part.output) {
    return (
      <ToolShell title="Probing">
        <span className="text-xs text-zinc-400">{part.input?.hosts?.join(", ") ?? "…"}</span>
      </ToolShell>
    );
  }
  return (
    <ToolShell title="Scan results">
      {part.output.map((s) => (
        <div key={s.host} className="flex flex-wrap items-center gap-2 text-xs">
          <span className="font-mono text-zinc-200">{s.host}</span>
          <StatusBadge status={s.worst} />
          {s.error ? (
            <span className="text-zinc-500">{s.error}</span>
          ) : (
            <span className="text-zinc-500">
              {s.tls} · {s.hybridKex ? "hybrid PQ" : "classical"} · {s.findings.length} finding
              {s.findings.length === 1 ? "" : "s"}
            </span>
          )}
        </div>
      ))}
    </ToolShell>
  );
}

type BreakOutput =
  | { error: string; observedAlgorithms: string[] }
  | {
      algorithm: string;
      affected: { host: string; uses: { where: string; mitigated: string | null }[] }[];
      unaffected: string[];
      unreachable: { host: string; error: string }[];
    };

function BreakToolCard({
  part,
}: {
  part: ToolPart<{ algorithm?: string; hosts?: (string | undefined)[] }, BreakOutput>;
}) {
  if (part.state === "output-error") {
    return <ToolShell title="Blast radius failed">{part.errorText}</ToolShell>;
  }
  if (part.state !== "output-available" || !part.output) {
    return (
      <ToolShell title={`If ${part.input?.algorithm ?? "…"} broke`}>
        <span className="text-xs text-zinc-400">Probing hosts…</span>
      </ToolShell>
    );
  }
  const out = part.output;
  if ("error" in out) {
    return <ToolShell title="Blast radius">{out.error}</ToolShell>;
  }
  return (
    <ToolShell title={`If ${out.algorithm} broke tomorrow`}>
      {out.affected.length === 0 && (
        <span className="text-xs text-emerald-300">None of the reachable hosts rely on it.</span>
      )}
      {out.affected.map((a) => (
        <div key={a.host} className="text-xs">
          <span className="font-mono text-zinc-200">{a.host}</span>
          <ul className="mt-1 text-zinc-500">
            {a.uses.map((u, i) => (
              <li key={i}>
                {u.where}
                {u.mitigated && <span className="text-emerald-400"> ({u.mitigated})</span>}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </ToolShell>
  );
}
