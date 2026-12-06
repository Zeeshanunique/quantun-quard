import { connection } from "next/server";
import { parseGithubRepo } from "@/lib/github";
import { findInstallation, quantabotConfigured } from "@/lib/quantabot/github-app";
import { oauthConfigured, sessionFrom } from "@/lib/quantabot/session";
import { installUrl } from "@/lib/quantabot/run";
import { clientIp, consume, tooManyRequests } from "@/lib/rate-limit";

/** Whether QuantaBot is set up on this server, who is signed in, and whether it is installed on a repository. */
export async function GET(req: Request) {
  await connection();
  // Reading the request (cookies, URL) makes this route render per request, not at build time.
  const session = sessionFrom(req);
  if (!quantabotConfigured() || !oauthConfigured()) return Response.json({ configured: false });

  const limit = consume(`qb-status:${clientIp(req)}`, 1, 30, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  const input = new URL(req.url).searchParams.get("repo") ?? "";
  try {
    const { owner, repo } = parseGithubRepo(input);
    const installed = (await findInstallation(owner, repo)) !== null;
    return Response.json({ configured: true, login: session?.login ?? null, installed, installUrl: await installUrl() });
  } catch (error) {
    return Response.json({ configured: true, login: session?.login ?? null, error: error instanceof Error ? error.message : "Unavailable" }, { status: 400 });
  }
}
