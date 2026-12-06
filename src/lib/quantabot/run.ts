import { GithubError, fetchRepoFiles, parseGithubRepo } from "../github";
import { scanUploaded } from "../repo-scan";
import { planFixes } from "./fixes";
import { BOT_BRANCH, appSlug, findInstallation, installationToken, repoClient } from "./github-app";
import { commitMessage, prBody, prTitle, remainingFindings } from "./pr-body";

export type QuantabotResult =
  | { status: "opened" | "updated"; pullRequest: string; changes: number; files: number; skipped: number }
  | { status: "nothing-to-fix"; skipped: number; remaining: number };

/** Link for a repository owner to install QuantaBot on their repositories. */
export async function installUrl(): Promise<string> {
  return `https://github.com/apps/${await appSlug()}/installations/new`;
}

/**
 * Scans the repository at its default branch's current commit, applies the safe fixes on QuantaBot's own
 * branch in a single commit, and opens or updates the pull request. Never writes to any other branch.
 */
export async function runQuantabot(input: string): Promise<QuantabotResult> {
  const { owner, repo } = parseGithubRepo(input);
  const installation = await findInstallation(owner, repo);
  if (!installation) throw new GithubError(`QuantaBot is not installed on ${owner}/${repo}. Install it first: ${await installUrl()}`, 409);

  const token = await installationToken(installation, repo);
  const client = repoClient(token, owner, repo);
  const base = await client.defaultBranch();

  // Scan the exact commit the fix will build on, so the patched lines match.
  const { files, truncated } = await fetchRepoFiles({ owner, repo, ref: base.sha }, token);
  const plan = planFixes(files);
  const remaining = remainingFindings(scanUploaded(files, `${owner}/${repo}`).findings, plan);

  if (plan.fixes.length === 0) {
    return { status: "nothing-to-fix", skipped: plan.skipped.length, remaining: remaining.filter((f) => f.severity !== "info").length };
  }

  const existing = await client.botBranch();
  const bot = `${await appSlug()}[bot]`;
  if (existing && existing.authorLogin !== bot) {
    throw new GithubError(
      `The branch ${BOT_BRANCH} has a newer commit by ${existing.authorLogin ?? "someone else"}. QuantaBot will not overwrite it: merge or delete that branch, then run QuantaBot again.`,
      409,
    );
  }

  const sha = await client.commit(
    base.sha,
    base.treeSha,
    plan.fixes.map((f) => ({ path: f.path, content: f.content })),
    commitMessage(plan),
  );
  await client.setBotBranch(sha, !!existing);
  const pr = await client.upsertPullRequest(
    base.branch,
    prTitle(plan),
    prBody({ repo: `${owner}/${repo}`, plan, remaining, truncated }),
  );

  return {
    status: pr.created ? "opened" : "updated",
    pullRequest: pr.url,
    changes: plan.fixes.reduce((sum, f) => sum + f.changes.length, 0),
    files: plan.fixes.length,
    skipped: plan.skipped.length,
  };
}
