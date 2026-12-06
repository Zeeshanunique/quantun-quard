import { connection } from "next/server";
import { GithubError } from "@/lib/github";
import { quantabotConfigured } from "@/lib/quantabot/github-app";
import { installedRepos } from "@/lib/quantabot/oauth";
import { installUrl } from "@/lib/quantabot/run";
import { oauthConfigured, sessionFrom } from "@/lib/quantabot/session";
import { clientIp, consume, tooManyRequests } from "@/lib/rate-limit";

/** The signed-in user's repositories where QuantaBot is installed, for the repository picker. */
export async function GET(req: Request) {
  await connection();
  const session = sessionFrom(req);
  if (!quantabotConfigured() || !oauthConfigured()) return Response.json({ configured: false });

  const limit = consume(`qb-repos:${clientIp(req)}`, 1, 20, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  const base = { configured: true, installUrl: await installUrl().catch(() => null) };
  if (!session) return Response.json({ ...base, login: null, repos: [] });
  try {
    return Response.json({ ...base, login: session.login, repos: await installedRepos(session.token) });
  } catch (error) {
    // 401 from GitHub means the user token expired: the session is no longer useful.
    const expired = error instanceof GithubError && error.status === 502 && /401/.test(error.message);
    return Response.json({ ...base, login: expired ? null : session.login, repos: [], error: expired ? "Your GitHub session expired. Sign in again." : "Could not list your repositories." });
  }
}
