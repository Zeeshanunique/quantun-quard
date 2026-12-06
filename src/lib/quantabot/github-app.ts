import { createPrivateKey, createSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { GithubError } from "../github";

/**
 * QuantaBot's GitHub App. Configured with QUANTABOT_APP_ID and QUANTABOT_PRIVATE_KEY_FILE (the PEM GitHub
 * generates). The app needs only Contents: write, Pull requests: write and Metadata: read, on the
 * repositories its owner selects. Installation tokens are minted per run, scoped to one repository,
 * expire within an hour and are never logged.
 */
const API = "https://api.github.com";
export const BOT_BRANCH = "quantaguard/pqc-fixes";

export function quantabotConfigured(): boolean {
  return !!(process.env.QUANTABOT_APP_ID && process.env.QUANTABOT_PRIVATE_KEY_FILE);
}

let cachedKey: ReturnType<typeof createPrivateKey> | null = null;
function privateKey() {
  if (!cachedKey) cachedKey = createPrivateKey(readFileSync(process.env.QUANTABOT_PRIVATE_KEY_FILE!, "utf8"));
  return cachedKey;
}

const b64url = (value: string | Buffer) => Buffer.from(value).toString("base64url");

/** A 10-minute app JWT (RS256), backdated a minute for clock drift, as GitHub recommends. */
function appJwt(): string {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }))}.${b64url(
    JSON.stringify({ iat: now - 60, exp: now + 540, iss: process.env.QUANTABOT_APP_ID }),
  )}`;
  const signature = createSign("RSA-SHA256").update(body).sign(privateKey());
  return `${body}.${b64url(signature)}`;
}

export async function call<T>(token: string, method: string, path: string, body?: unknown): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API}${path}`, {
      method,
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "User-Agent": "QuantaBot",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new GithubError("QuantaBot could not reach GitHub.", 502);
  }
  if (!res.ok) {
    const message = ((await res.json().catch(() => null)) as { message?: string } | null)?.message ?? "";
    throw new GithubError(`GitHub ${method} ${path.split("?")[0]} failed (${res.status})${message ? `: ${message.slice(0, 200)}` : ""}`, res.status === 404 ? 404 : 502);
  }
  return (res.status === 204 ? null : await res.json()) as T;
}

let cachedSlug: string | null = null;
/** The app's URL name, for the install link and to recognize its own commits. */
export async function appSlug(): Promise<string> {
  if (!cachedSlug) cachedSlug = (await call<{ slug: string }>(appJwt(), "GET", "/app")).slug;
  return cachedSlug;
}

/** The installation covering this repository, or null when the app is not installed there. */
export async function findInstallation(owner: string, repo: string): Promise<number | null> {
  try {
    return (await call<{ id: number }>(appJwt(), "GET", `/repos/${owner}/${repo}/installation`)).id;
  } catch (error) {
    if (error instanceof GithubError && error.status === 404) return null;
    throw error;
  }
}

const WRITE_PERMISSIONS = { contents: "write", pull_requests: "write", metadata: "read" };
export const READ_PERMISSIONS = { contents: "read", metadata: "read" };

/** A token for one repository only, with only the permissions asked for (default: what QuantaBot needs to open a PR). */
export async function installationToken(
  installationId: number,
  repo: string,
  permissions: Record<string, string> = WRITE_PERMISSIONS,
): Promise<string> {
  const res = await call<{ token: string }>(appJwt(), "POST", `/app/installations/${installationId}/access_tokens`, {
    repositories: [repo],
    permissions,
  });
  return res.token;
}

export type RepoClient = ReturnType<typeof repoClient>;

/** Git Data API calls for one repository: no clone, nothing written to disk. */
export function repoClient(token: string, owner: string, repo: string) {
  const base = `/repos/${owner}/${repo}`;
  return {
    async defaultBranch(): Promise<{ branch: string; sha: string; treeSha: string }> {
      const { default_branch: branch } = await call<{ default_branch: string }>(token, "GET", base);
      const ref = await call<{ object: { sha: string } }>(token, "GET", `${base}/git/ref/heads/${encodeURIComponent(branch)}`);
      const commit = await call<{ tree: { sha: string } }>(token, "GET", `${base}/git/commits/${ref.object.sha}`);
      return { branch, sha: ref.object.sha, treeSha: commit.tree.sha };
    },

    /** Head of the bot branch and who made that commit, or null when the branch does not exist. */
    async botBranch(): Promise<{ sha: string; authorLogin: string | null } | null> {
      try {
        const ref = await call<{ object: { sha: string } }>(token, "GET", `${base}/git/ref/heads/${BOT_BRANCH}`);
        const commit = await call<{ author: { login: string } | null }>(token, "GET", `${base}/commits/${ref.object.sha}`);
        return { sha: ref.object.sha, authorLogin: commit.author?.login ?? null };
      } catch (error) {
        if (error instanceof GithubError && error.status === 404) return null;
        throw error;
      }
    },

    /** One commit on top of `parentSha` that replaces the given files. */
    async commit(parentSha: string, treeSha: string, files: { path: string; content: string }[], message: string): Promise<string> {
      const tree = await call<{ sha: string }>(token, "POST", `${base}/git/trees`, {
        base_tree: treeSha,
        // Inline content creates the blobs. Config files are regular, non-executable files.
        tree: files.map((f) => ({ path: f.path, mode: "100644", type: "blob", content: f.content })),
      });
      const commit = await call<{ sha: string }>(token, "POST", `${base}/git/commits`, {
        message,
        tree: tree.sha,
        parents: [parentSha],
      });
      return commit.sha;
    },

    /** Points the bot branch at `sha`, creating it if needed. Only ever QuantaBot's own branch. */
    async setBotBranch(sha: string, exists: boolean): Promise<void> {
      if (exists) await call(token, "PATCH", `${base}/git/refs/heads/${BOT_BRANCH}`, { sha, force: true });
      else await call(token, "POST", `${base}/git/refs`, { ref: `refs/heads/${BOT_BRANCH}`, sha });
    },

    /** Opens the pull request, or updates the open one from the bot branch. */
    async upsertPullRequest(baseBranch: string, title: string, body: string): Promise<{ number: number; url: string; created: boolean }> {
      const open = await call<{ number: number; html_url: string }[]>(
        token,
        "GET",
        `${base}/pulls?state=open&head=${encodeURIComponent(`${owner}:${BOT_BRANCH}`)}`,
      );
      if (open[0]) {
        await call(token, "PATCH", `${base}/pulls/${open[0].number}`, { title, body });
        return { number: open[0].number, url: open[0].html_url, created: false };
      }
      const pr = await call<{ number: number; html_url: string }>(token, "POST", `${base}/pulls`, {
        title,
        body,
        head: BOT_BRANCH,
        base: baseBranch,
      });
      // A label is a convenience: it needs Issues permission on some setups, so a failure is ignored.
      await call(token, "POST", `${base}/issues/${pr.number}/labels`, { labels: ["quantaguard"] }).catch(() => undefined);
      return { number: pr.number, url: pr.html_url, created: true };
    },
  };
}
