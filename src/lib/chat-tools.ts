import { tool, type InferUITools, type UIDataTypes, type UIMessage } from "ai";
import { z } from "zod";
import { algorithmLabel, blastRadius, normalizeAlgorithm, observedAlgorithms } from "./blast";
import { scanHosts, summarize } from "./scan";

const hostsSchema = z
  .array(z.string().describe("A public hostname, e.g. example.com or example.com:8443"))
  .min(1)
  .max(10);

export type ToolContext = {
  /** Returns false when the caller has used up its probe budget. */
  allowProbes: (hosts: number) => boolean;
};

export function createChatTools(ctx: ToolContext) {
  const guard = (hosts: string[]) => {
    if (!ctx.allowProbes(hosts.length)) {
      throw new Error("Scan limit reached. Ask the user to wait a minute and try again.");
    }
  };

  return {
    scanHosts: tool({
      description:
        "Probe public HTTPS hosts and report their TLS version, post-quantum key exchange support, certificate chain key types, and policy findings. Use this before making any claim about a specific host.",
      inputSchema: z.object({ hosts: hostsSchema }),
      execute: async ({ hosts }) => {
        guard(hosts);
        return (await scanHosts(hosts, 10)).map(summarize);
      },
    }),

    simulateBreak: tool({
      description:
        "Blast-radius query: probe the hosts, then report which of them (and which part: certificate chain or key exchange) rely on an algorithm, as if that algorithm were broken tomorrow. Algorithm examples: P-256, P-384, Ed25519, X25519, RSA-2048.",
      inputSchema: z.object({
        algorithm: z.string().describe("Algorithm that falls, e.g. 'P-256' or 'RSA-2048'"),
        hosts: hostsSchema,
      }),
      execute: async ({ algorithm, hosts }) => {
        guard(hosts);
        const id = normalizeAlgorithm(algorithm);
        const entries = await scanHosts(hosts, 10);
        const probes = entries.map((e) => e.probe);
        if (!id) {
          return {
            error: `Unrecognized algorithm "${algorithm}"`,
            observedAlgorithms: observedAlgorithms(probes).map((a) => a.label),
          };
        }
        const affected = blastRadius(probes, id);
        const affectedHosts = new Set(affected.map((a) => a.host));
        return {
          algorithm: algorithmLabel(id),
          affected: affected.map((a) => ({
            host: a.host,
            uses: a.uses.map((u) => ({ where: u.where, mitigated: u.mitigated ?? null })),
          })),
          unaffected: probes.filter((p) => p.ok && !affectedHosts.has(p.host)).map((p) => p.host),
          unreachable: probes.filter((p) => !p.ok).map((p) => ({ host: p.host, error: p.ok ? "" : p.error })),
        };
      },
    }),
  };
}

export type ChatTools = InferUITools<ReturnType<typeof createChatTools>>;
export type ChatMessage = UIMessage<never, UIDataTypes, ChatTools>;
