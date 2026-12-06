import { createHmac, timingSafeEqual } from "node:crypto";
import { isConfigFile } from "../file-kinds";

/** GitHub signs every delivery: "sha256=" + HMAC-SHA256(secret, raw body). */
export function verifySignature(secret: string, rawBody: string, header: string | null): boolean {
  if (!secret || !header?.startsWith("sha256=")) return false;
  const expected = Buffer.from(createHmac("sha256", secret).update(rawBody).digest("hex"));
  const given = Buffer.from(header.slice("sha256=".length));
  return given.length === expected.length && timingSafeEqual(given, expected);
}

type Repo = { full_name?: string; default_branch?: string };
export type WebhookPayload = {
  action?: string;
  ref?: string;
  deleted?: boolean;
  repository?: Repo;
  repositories?: Repo[];
  repositories_added?: Repo[];
  sender?: { login?: string };
  commits?: { added?: string[]; modified?: string[] }[];
};

/** More than this in one event (an installation on "all repositories") is left for a person to run. */
const MAX_REPOS_PER_EVENT = 25;

const names = (repos: Repo[] | undefined) =>
  (repos ?? [])
    .map((r) => r.full_name)
    .filter((n): n is string => !!n)
    .slice(0, MAX_REPOS_PER_EVENT);

/**
 * Which repositories QuantaBot should check for this event:
 *  - the App was installed on them, or they were added to an installation;
 *  - someone pushed a web-server config change to the default branch.
 * Its own commits never trigger it: those go to its own branch, and `botLogin` covers any other bot push.
 */
export function targetsFor(event: string, payload: WebhookPayload, botLogin: string): string[] {
  if (event === "installation" && payload.action === "created") return names(payload.repositories);
  if (event === "installation_repositories" && payload.action === "added") return names(payload.repositories_added);

  if (event === "push") {
    const repo = payload.repository;
    if (!repo?.full_name || !repo.default_branch || payload.deleted) return [];
    if (payload.ref !== `refs/heads/${repo.default_branch}`) return [];
    if (payload.sender?.login?.toLowerCase() === botLogin.toLowerCase()) return [];
    const touched = (payload.commits ?? []).flatMap((c) => [...(c.added ?? []), ...(c.modified ?? [])]);
    return touched.some((path) => isConfigFile(path.split("/").pop() ?? path)) ? [repo.full_name] : [];
  }
  return [];
}
