import { Readable } from "node:stream";
import { createGunzip } from "node:zlib";
import { MAX_FILE_BYTES, isScannable, pathRole } from "./file-kinds";

export class GithubError extends Error {
  constructor(
    message: string,
    readonly status = 400,
  ) {
    super(message);
  }
}

/**
 * Sized for a self-hosted server (the app left Vercel's 60-second functions), so repositories the size
 * of Kubernetes are read far deeper. Past any limit the scan returns what it read, marked partial.
 * Kept files are at most 1 MB each and usually far smaller, so 20,000 of them stay well within memory.
 */
const MAX_DOWNLOAD_BYTES = 300_000_000;
const MAX_UNPACKED_BYTES = 1_500_000_000;
const MAX_KEPT_FILES = 20_000;
/**
 * Bundled dependencies, tests, examples and benchmarks get their own smaller budget, so they cannot use up
 * the project's own. GitHub archives list files roughly alphabetically: in nodejs/node, deps/ alone filled
 * the whole budget before lib/ and src/ were reached.
 */
const MAX_SECONDARY_FILES = 5_000;
const isSecondary = (path: string) => {
  const role = pathRole(path);
  return role !== null && role !== "ci";
};
const DOWNLOAD_TIMEOUT_MS = 150_000;

/** Raised on the download stream at the size cap: the extractor stops there and returns a partial result. */
class DownloadCapReached extends Error {}

const NAME = /^[A-Za-z0-9_.-]{1,100}$/;
const REF = /^[A-Za-z0-9_./-]{1,200}$/;

export type RepoRef = { owner: string; repo: string; ref?: string };

/** Accepts "owner/repo", "https://github.com/owner/repo(.git)" and ".../tree/<branch>". */
export function parseGithubRepo(input: string, ref?: string): RepoRef {
  const text = input.trim().replace(/^https?:\/\/(www\.)?github\.com\//i, "").replace(/\.git$/i, "").replace(/\/+$/, "");
  const [owner, repo, kind, ...rest] = text.split("/");
  if (!owner || !repo || !NAME.test(owner) || !NAME.test(repo) || repo === "." || repo === "..") {
    throw new GithubError("Enter a repository as owner/repo or a github.com URL.");
  }
  const branch = ref?.trim() || (kind === "tree" && rest.length > 0 ? rest.join("/") : undefined);
  if (branch && (!REF.test(branch) || branch.includes(".."))) throw new GithubError("That branch or tag name is not valid.");
  return { owner, repo, ref: branch };
}

function octal(buf: Buffer): number {
  return parseInt(buf.toString("latin1").replace(/\0.*$/, "").trim() || "0", 8);
}

function cString(buf: Buffer): string {
  const end = buf.indexOf(0);
  return buf.subarray(0, end === -1 ? buf.length : end).toString("utf8");
}

/** pax extended header: repeated "<len> <key>=<value>\n". */
function paxPath(data: Buffer): string | null {
  let at = 0;
  while (at < data.length) {
    const space = data.indexOf(0x20, at);
    if (space === -1) break;
    const length = parseInt(data.subarray(at, space).toString(), 10);
    if (!length) break;
    const record = data.subarray(space + 1, at + length - 1).toString("utf8");
    if (record.startsWith("path=")) return record.slice(5);
    at += length;
  }
  return null;
}

type Entry = { path: string; size: number; keep: boolean; kind: "file" | "pax" | "longname" | "skip"; chunks: Buffer[]; read: number; left: number };

/** Reads a gzipped tarball and keeps only the files the scanner can use. The top-level folder is stripped from paths. */
export async function extractRepoFiles(source: Readable): Promise<{ files: { path: string; data: Buffer }[]; truncated: boolean }> {
  let unpacked = 0;
  let truncated = false;
  const files: { path: string; data: Buffer }[] = [];
  let ownKept = 0;
  let secondaryKept = 0;

  const gunzip = createGunzip();
  source.on("error", (error) => gunzip.destroy(error));
  source.pipe(gunzip);

  let buf = Buffer.alloc(0);
  let entry: Entry | null = null;
  let nextPath: string | null = null;

  try {
    outer: for await (const chunk of gunzip as AsyncIterable<Buffer>) {
      unpacked += chunk.length;
      if (unpacked > MAX_UNPACKED_BYTES) {
        truncated = true;
        break;
      }
      buf = Buffer.concat([buf, chunk]);

      while (true) {
        if (!entry) {
          if (buf.length < 512) break;
          const header = buf.subarray(0, 512);
          buf = buf.subarray(512);
          if (header.every((b) => b === 0)) continue;

          const type = String.fromCharCode(header[156] || 0x30);
          const size = octal(header.subarray(124, 136));
          const prefix = cString(header.subarray(345, 500));
          const own = cString(header.subarray(0, 100));
          const full = nextPath ?? (prefix ? `${prefix}/${own}` : own);
          const path = full.split("/").slice(1).join("/");

          let kind: Entry["kind"] = "skip";
          let keep = false;
          if (type === "x") kind = "pax";
          else if (type === "L") kind = "longname";
          else if (type === "0") {
            kind = "file";
            keep = size <= MAX_FILE_BYTES && isScannable(path);
            if (keep) {
              const secondary = isSecondary(path);
              if (secondary ? secondaryKept >= MAX_SECONDARY_FILES : ownKept >= MAX_KEPT_FILES) {
                truncated = true;
                keep = false;
              } else if (secondary) secondaryKept++;
              else ownKept++;
            }
          }
          if (kind === "file" || kind === "skip") nextPath = null;
          entry = { path, size, keep, kind, chunks: [], read: 0, left: Math.ceil(size / 512) * 512 };
        }

        if (entry.left > 0) {
          const take = Math.min(buf.length, entry.left);
          if (take === 0) break;
          const wanted = Math.max(0, Math.min(take, entry.size - entry.read));
          if (wanted > 0 && (entry.keep || entry.kind === "pax" || entry.kind === "longname")) {
            entry.chunks.push(buf.subarray(0, wanted));
          }
          entry.read += take;
          entry.left -= take;
          buf = buf.subarray(take);
          if (entry.left > 0) break;
        }

        const data = Buffer.concat(entry.chunks);
        if (entry.kind === "file" && entry.keep) files.push({ path: entry.path, data });
        else if (entry.kind === "pax") nextPath = paxPath(data) ?? nextPath;
        else if (entry.kind === "longname") nextPath = cString(data);
        entry = null;
        // Keep reading past a full secondary budget: the project's own files may still be ahead.
        if (ownKept >= MAX_KEPT_FILES && truncated) break outer;
      }
    }
  } catch (error) {
    if (error instanceof DownloadCapReached) truncated = true;
    else if (error instanceof GithubError) throw error;
    else throw new GithubError("Could not read the repository archive.", 502);
  } finally {
    source.destroy();
    gunzip.destroy();
  }
  return { files, truncated };
}

async function githubFetch(url: string, token: string | undefined, timeoutMs: number): Promise<Response> {
  try {
    return await fetch(url, {
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": "QuantumGuard",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const code = (error as { cause?: { code?: string } }).cause?.code;
    throw new GithubError(
      code?.includes("CERT")
        ? `This server cannot verify GitHub's certificate (${code}). A TLS-inspecting proxy is likely in the way: start the server with NODE_EXTRA_CA_CERTS pointing at its CA file.`
        : "This server could not reach GitHub.",
      502,
    );
  }
}

/** Turns a GitHub error response into a message. A 403 is only a rate limit when GitHub says so. */
async function githubFailure(res: Response, userToken: boolean): Promise<GithubError> {
  if (res.status === 404) {
    return new GithubError(
      userToken ? "Repository or branch not found, or the token cannot read it." : "Repository or branch not found. If it is private, add a token.",
      404,
    );
  }
  if (res.status === 401) return new GithubError(userToken ? "GitHub rejected the token." : "This server's GitHub token is invalid.", userToken ? 401 : 502);

  const limited = res.status === 429 || res.headers.get("x-ratelimit-remaining") === "0";
  if (limited) {
    const reset = Number(res.headers.get("x-ratelimit-reset"));
    const minutes = reset ? Math.max(1, Math.ceil((reset * 1000 - Date.now()) / 60_000)) : null;
    return new GithubError(
      `GitHub rate limit reached${minutes ? `, resets in about ${minutes} min` : ""}. Add a token to use your own limit.`,
      429,
    );
  }
  if (res.status === 403) {
    const message = ((await res.json().catch(() => null)) as { message?: string } | null)?.message;
    return new GithubError(
      `GitHub refused access${message ? `: ${message.slice(0, 200)}` : "."} If the organization uses SSO, authorize the token for it.`,
      403,
    );
  }
  return new GithubError(`GitHub returned ${res.status}.`, 502);
}

/**
 * Downloads a repository tarball from GitHub and returns only the files the scanner can use.
 * Only api.github.com and its redirect target are contacted, so user input can never point this elsewhere.
 *
 * Without a user token, the server's GITHUB_TOKEN (if set) is used so visitors share its 5,000/hour limit
 * instead of the 60/hour anonymous one. That token is only ever used for public repositories.
 */
export async function fetchRepoFiles(
  { owner, repo, ref }: RepoRef,
  userToken?: string,
): Promise<{ files: { path: string; data: Buffer }[]; truncated: boolean; label: string }> {
  const serverToken = userToken ? undefined : process.env.GITHUB_TOKEN?.trim() || undefined;
  const token = userToken ?? serverToken;

  if (serverToken) {
    // Never let an anonymous visitor read a private repository through the server's token.
    const meta = await githubFetch(`https://api.github.com/repos/${owner}/${repo}`, serverToken, 10_000);
    if (!meta.ok) throw await githubFailure(meta, false);
    const { private: isPrivate } = (await meta.json()) as { private?: boolean };
    if (isPrivate !== false) throw new GithubError("Repository or branch not found. If it is private, add a token.", 404);
  }

  const refPath = ref ? `/${ref.split("/").map(encodeURIComponent).join("/")}` : "";
  const res = await githubFetch(`https://api.github.com/repos/${owner}/${repo}/tarball${refPath}`, token, DOWNLOAD_TIMEOUT_MS);
  if (!res.ok) throw await githubFailure(res, !!userToken);
  if (!res.body) throw new GithubError("GitHub returned an empty response.", 502);

  let downloaded = 0;
  const source = Readable.fromWeb(res.body as import("node:stream/web").ReadableStream);
  source.on("data", (chunk: Buffer) => {
    downloaded += chunk.length;
    if (downloaded > MAX_DOWNLOAD_BYTES) source.destroy(new DownloadCapReached());
  });

  const { files, truncated } = await extractRepoFiles(source);
  return { files, truncated, label: `${owner}/${repo}${ref ? `@${ref}` : ""}` };
}
