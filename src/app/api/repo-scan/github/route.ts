import { z } from "zod";
import { GithubError, fetchRepoFiles, parseGithubRepo } from "@/lib/github";
import { clientIp, consume, tooManyRequests } from "@/lib/rate-limit";
import { READ_PERMISSIONS, findInstallation, installationToken, quantabotConfigured } from "@/lib/quantabot/github-app";
import { repoAccess } from "@/lib/quantabot/oauth";
import { sessionFrom } from "@/lib/quantabot/session";
import { scanUploaded } from "@/lib/repo-scan";

export const maxDuration = 180;

/** Large repositories take tens of seconds and a few hundred MB, so run at most two at once. */
const MAX_CONCURRENT_SCANS = 2;
let running = 0;

const bodySchema = z.object({
  repo: z.string().min(1).max(300),
  ref: z.string().max(200).optional(),
  /** Used for this request only. Never stored or logged. */
  token: z.string().max(300).optional(),
});

/**
 * For a signed-in user, a read-only token for a repository where QuantaBot is installed and that user can
 * see, so private repositories scan without pasting a token. Anything else falls back to the normal path.
 */
async function appReadToken(req: Request, owner: string, repo: string): Promise<string | undefined> {
  const session = sessionFrom(req);
  if (!session || !quantabotConfigured()) return undefined;
  try {
    const installation = await findInstallation(owner, repo);
    if (!installation || !(await repoAccess(session.token, owner, repo)).read) return undefined;
    return await installationToken(installation, repo, READ_PERMISSIONS);
  } catch {
    return undefined;
  }
}

export async function POST(req: Request) {
  const limit = consume(`gh:${clientIp(req)}`, 1, 4, 60_000);
  if (!limit.ok) return tooManyRequests(limit.retryAfterSeconds);

  const parsed = bodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return Response.json({ error: "Send { repo, ref?, token? }." }, { status: 400 });

  if (running >= MAX_CONCURRENT_SCANS) {
    return Response.json(
      { error: "The server is busy scanning other repositories. Try again in a minute." },
      { status: 503, headers: { "Retry-After": "30" } },
    );
  }
  running++;
  try {
    const target = parseGithubRepo(parsed.data.repo, parsed.data.ref);
    const token = parsed.data.token?.trim() || (await appReadToken(req, target.owner, target.repo));
    const { files, truncated, label } = await fetchRepoFiles(target, token);
    const scan = scanUploaded(files, label);
    return Response.json({ ...scan, truncated });
  } catch (error) {
    if (error instanceof GithubError) return Response.json({ error: error.message }, { status: error.status });
    return Response.json({ error: "Could not scan that repository." }, { status: 500 });
  } finally {
    running--;
  }
}
