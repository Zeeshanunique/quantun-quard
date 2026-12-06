import { GithubError } from "../github";
import { call } from "./github-app";
import { siteUrl } from "./session";

export const callbackUrl = () => `${siteUrl()}/api/auth/github/callback`;

export function authorizeUrl(state: string): string {
  const params = new URLSearchParams({ client_id: process.env.QUANTABOT_CLIENT_ID!, redirect_uri: callbackUrl(), state });
  return `https://github.com/login/oauth/authorize?${params}`;
}

/** Trades the one-time code for the user's token. The token is only ever put in the encrypted session cookie. */
export async function exchangeCode(code: string): Promise<string> {
  let res: Response;
  try {
    res = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json", "User-Agent": "QuantaBot" },
      body: JSON.stringify({
        client_id: process.env.QUANTABOT_CLIENT_ID,
        client_secret: process.env.QUANTABOT_CLIENT_SECRET,
        code,
        redirect_uri: callbackUrl(),
      }),
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new GithubError("Could not reach GitHub to sign you in.", 502);
  }
  const json = (await res.json().catch(() => ({}))) as { access_token?: string };
  if (!res.ok || !json.access_token) throw new GithubError("GitHub did not accept the sign-in. Try again.", 401);
  return json.access_token;
}

export async function githubLogin(userToken: string): Promise<string> {
  return (await call<{ login: string }>(userToken, "GET", "/user")).login;
}

export type AccessibleRepo = { fullName: string; private: boolean };

/** Repositories where QuantaBot is installed and this user has push access: the ones they may fix. */
export async function installedRepos(userToken: string): Promise<AccessibleRepo[]> {
  const out: AccessibleRepo[] = [];
  const installs = await call<{ installations: { id: number }[] }>(userToken, "GET", "/user/installations?per_page=100");
  for (const { id } of installs.installations.slice(0, 20)) {
    for (let page = 1; page <= 5; page++) {
      const res = await call<{ repositories: { full_name: string; private: boolean; permissions?: { push?: boolean; admin?: boolean } }[] }>(
        userToken,
        "GET",
        `/user/installations/${id}/repositories?per_page=100&page=${page}`,
      );
      for (const r of res.repositories) if (r.permissions?.push || r.permissions?.admin) out.push({ fullName: r.full_name, private: r.private });
      if (res.repositories.length < 100) break;
    }
  }
  return out.sort((a, b) => a.fullName.localeCompare(b.fullName));
}

/** What the signed-in user can do on one repository. GitHub limits an App user token to repositories the App is installed on. */
export async function repoAccess(userToken: string, owner: string, repo: string): Promise<{ read: boolean; push: boolean }> {
  try {
    const res = await call<{ permissions?: { push?: boolean; admin?: boolean } }>(userToken, "GET", `/repos/${owner}/${repo}`);
    return { read: true, push: !!(res.permissions?.push || res.permissions?.admin) };
  } catch (error) {
    if (error instanceof GithubError && error.status === 404) return { read: false, push: false };
    throw error;
  }
}
