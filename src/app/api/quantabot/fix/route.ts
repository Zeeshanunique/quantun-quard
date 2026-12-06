import { z } from "zod";
import { GithubError, parseGithubRepo } from "@/lib/github";
import { authorize } from "@/lib/monitor/auth";
import { quantabotConfigured } from "@/lib/quantabot/github-app";
import { runQuantabot } from "@/lib/quantabot/run";

export const maxDuration = 300;

/** One run per repository every 10 minutes, and one run at a time on this server. */
const COOLDOWN_MS = 10 * 60_000;
const lastRun = new Map<string, number>();
let running = false;

const bodySchema = z.object({ repo: z.string().min(1).max(300) });

export async function POST(req: Request) {
  if (!quantabotConfigured() || !process.env.QUANTABOT_TOKEN) {
    return Response.json({ error: "QuantaBot is not set up on this server." }, { status: 503 });
  }
  const denied = authorize(req, ["QUANTABOT_TOKEN"]);
  if (denied) return denied;

  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return Response.json({ error: "Send { repo }." }, { status: 400 });

  let key: string;
  try {
    const { owner, repo } = parseGithubRepo(parsed.data.repo);
    key = `${owner}/${repo}`.toLowerCase();
  } catch (error) {
    return Response.json({ error: error instanceof Error ? error.message : "Invalid repository." }, { status: 400 });
  }

  const wait = (lastRun.get(key) ?? 0) + COOLDOWN_MS - Date.now();
  if (wait > 0) {
    const minutes = Math.ceil(wait / 60_000);
    return Response.json(
      { error: `QuantaBot ran on this repository recently. Try again in ${minutes} min.` },
      { status: 429, headers: { "Retry-After": String(Math.ceil(wait / 1000)) } },
    );
  }
  if (running) {
    return Response.json({ error: "QuantaBot is busy with another repository. Try again in a minute." }, { status: 503 });
  }

  running = true;
  lastRun.set(key, Date.now());
  try {
    return Response.json(await runQuantabot(parsed.data.repo));
  } catch (error) {
    if (error instanceof GithubError) return Response.json({ error: error.message }, { status: error.status });
    console.error("QuantaBot run failed", error instanceof Error ? error.message : error);
    return Response.json({ error: "QuantaBot could not finish. Check the server logs." }, { status: 500 });
  } finally {
    running = false;
  }
}
