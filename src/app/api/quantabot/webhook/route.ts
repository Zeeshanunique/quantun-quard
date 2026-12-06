import { after } from "next/server";
import { claim, enqueue } from "@/lib/quantabot/queue";
import { appSlug, quantabotConfigured } from "@/lib/quantabot/github-app";
import { runQuantabot } from "@/lib/quantabot/run";
import { targetsFor, verifySignature, type WebhookPayload } from "@/lib/quantabot/webhook";

export const maxDuration = 300;

/** A repository already handled in the last minute is skipped, so a burst of pushes makes one run. */
const COOLDOWN_MS = 60_000;
const MAX_BODY_BYTES = 5_000_000;

/**
 * GitHub's webhook for the QuantaBot App. When the App is installed (or given more repositories), or a
 * web-server config changes on a default branch, QuantaBot checks the repository and opens or updates its
 * pull request. Every delivery must carry a valid signature, so only GitHub can trigger a run.
 */
export async function POST(req: Request) {
  const secret = process.env.QUANTABOT_WEBHOOK_SECRET;
  if (!secret || !quantabotConfigured()) return Response.json({ error: "Webhooks are not set up." }, { status: 503 });
  if (Number(req.headers.get("content-length") ?? 0) > MAX_BODY_BYTES) return Response.json({ error: "Too large." }, { status: 413 });

  const raw = await req.text();
  if (!verifySignature(secret, raw, req.headers.get("x-hub-signature-256"))) {
    return Response.json({ error: "Bad signature." }, { status: 401 });
  }

  const event = req.headers.get("x-github-event") ?? "";
  if (event === "ping") return Response.json({ ok: true });

  let payload: WebhookPayload;
  try {
    payload = JSON.parse(raw) as WebhookPayload;
  } catch {
    return Response.json({ error: "Bad payload." }, { status: 400 });
  }

  // Answer GitHub straight away (it gives up after 10 seconds) and do the work afterwards.
  after(async () => {
    try {
      const targets = targetsFor(event, payload, `${await appSlug()}[bot]`);
      // One line per delivery, so a missing or ignored event is visible in the logs.
      console.log(
        "QuantaBot webhook received",
        `${event}${payload.action ? `.${payload.action}` : ""}`,
        payload.repository?.full_name ?? `${payload.repositories?.length ?? payload.repositories_added?.length ?? 0} repos`,
        `targets=${targets.length}`,
      );
      for (const repo of targets) {
        if (claim(repo, COOLDOWN_MS) > 0) continue;
        const job = enqueue(() => runQuantabot(repo));
        if (!job) {
          console.error("QuantaBot webhook queue full, skipped", repo);
          continue;
        }
        const result = await job.catch((error: unknown) => {
          console.error("QuantaBot webhook run failed", repo, error instanceof Error ? error.message : error);
          return null;
        });
        if (result) console.log("QuantaBot webhook", event, repo, result.status);
      }
    } catch (error) {
      console.error("QuantaBot webhook failed", error instanceof Error ? error.message : error);
    }
  });
  return Response.json({ ok: true }, { status: 202 });
}
