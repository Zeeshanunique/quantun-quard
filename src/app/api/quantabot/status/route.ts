import { connection } from "next/server";
import { parseGithubRepo } from "@/lib/github";
import { findInstallation, quantabotConfigured } from "@/lib/quantabot/github-app";
import { installUrl } from "@/lib/quantabot/run";
import { clientIp, consume, tooManyRequests } from "@/lib/rate-limit";

/** Whether QuantaBot is set up on this server, and installed on a repository. Reveals nothing private. */
export async function GET(req: Request) {
  // Read env per request: without this the route is prerendered at build time, before the env exists.
  await connection();
  if (!quantabotConfigured() || !process.env.QUANTABOT_TOKEN) return Response.json({ configured: false });

  const limit = consume(`qb-status:${clientIp(req)}`, 1, 30, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  const input = new URL(req.url).searchParams.get("repo") ?? "";
  try {
    const { owner, repo } = parseGithubRepo(input);
    const installed = (await findInstallation(owner, repo)) !== null;
    return Response.json({ configured: true, installed, installUrl: await installUrl() });
  } catch (error) {
    return Response.json({ configured: true, error: error instanceof Error ? error.message : "Unavailable" }, { status: 400 });
  }
}
