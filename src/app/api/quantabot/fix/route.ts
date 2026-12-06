import { z } from "zod";
import { GithubError, parseGithubRepo } from "@/lib/github";
import { quantabotConfigured } from "@/lib/quantabot/github-app";
import { repoAccess } from "@/lib/quantabot/oauth";
import { claim, enqueue } from "@/lib/quantabot/queue";
import { runQuantabot } from "@/lib/quantabot/run";
import { oauthConfigured, sameOrigin, sessionFrom } from "@/lib/quantabot/session";

export const maxDuration = 300;

/** One run per repository every 10 minutes: the button cannot be used to hammer GitHub. */
const COOLDOWN_MS = 10 * 60_000;

const bodySchema = z.object({ repo: z.string().min(1).max(300) });

/** "Fix with QuantaBot", for a signed-in user with push access to a repository where the App is installed. */
export async function POST(req: Request) {
  if (!quantabotConfigured() || !oauthConfigured()) {
    return Response.json({ error: "QuantaBot is not set up on this server." }, { status: 503 });
  }
  if (!sameOrigin(req)) return Response.json({ error: "Cross-site request refused." }, { status: 403 });
  const session = sessionFrom(req);
  if (!session) return Response.json({ error: "Sign in with GitHub first." }, { status: 401 });

  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return Response.json({ error: "Send { repo }." }, { status: 400 });

  let owner: string;
  let repo: string;
  try {
    ({ owner, repo } = parseGithubRepo(parsed.data.repo));
  } catch (error) {
    return Response.json({ error: error instanceof Error ? error.message : "Invalid repository." }, { status: 400 });
  }

  try {
    const access = await repoAccess(session.token, owner, repo);
    if (!access.read) {
      return Response.json({ error: `QuantaBot is not installed on ${owner}/${repo}, or your account cannot see it.` }, { status: 404 });
    }
    if (!access.push) {
      return Response.json({ error: "You need write access to this repository to have QuantaBot open a pull request." }, { status: 403 });
    }
  } catch (error) {
    if (error instanceof GithubError && /\(401\)/.test(error.message)) {
      return Response.json({ error: "Your GitHub session expired. Sign in again." }, { status: 401 });
    }
    return Response.json({ error: "Could not check your access to that repository." }, { status: 502 });
  }

  const wait = claim(`${owner}/${repo}`, COOLDOWN_MS);
  if (wait > 0) {
    const minutes = Math.ceil(wait / 60_000);
    return Response.json(
      { error: `QuantaBot ran on this repository recently. Try again in ${minutes} min.` },
      { status: 429, headers: { "Retry-After": String(Math.ceil(wait / 1000)) } },
    );
  }

  const job = enqueue(() => runQuantabot(`${owner}/${repo}`));
  if (!job) return Response.json({ error: "QuantaBot is busy with other repositories. Try again in a minute." }, { status: 503 });
  try {
    return Response.json(await job);
  } catch (error) {
    if (error instanceof GithubError) return Response.json({ error: error.message }, { status: error.status });
    console.error("QuantaBot run failed", error instanceof Error ? error.message : error);
    return Response.json({ error: "QuantaBot could not finish. Check the server logs." }, { status: 500 });
  }
}
