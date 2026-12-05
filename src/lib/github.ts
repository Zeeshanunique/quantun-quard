import { Readable } from "node:stream";
import { createGunzip } from "node:zlib";
import { MAX_FILE_BYTES, isScannable } from "./file-kinds";

export class GithubError extends Error {
  constructor(
    message: string,
    readonly status = 400,
  ) {
    super(message);
  }
}

const MAX_DOWNLOAD_BYTES = 80_000_000;
const MAX_UNPACKED_BYTES = 400_000_000;
const MAX_KEPT_FILES = 5_000;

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
            if (keep && files.length >= MAX_KEPT_FILES) {
              truncated = true;
              keep = false;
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
        if (files.length >= MAX_KEPT_FILES && truncated) break outer;
      }
    }
  } catch (error) {
    if (error instanceof GithubError) throw error;
    throw new GithubError("Could not read the repository archive.", 502);
  } finally {
    source.destroy();
    gunzip.destroy();
  }
  return { files, truncated };
}

/**
 * Downloads a repository tarball from GitHub and returns only the files the scanner can use.
 * Only api.github.com and its redirect target are contacted, so user input can never point this elsewhere.
 */
export async function fetchRepoFiles(
  { owner, repo, ref }: RepoRef,
  token?: string,
): Promise<{ files: { path: string; data: Buffer }[]; truncated: boolean; label: string }> {
  const refPath = ref ? `/${ref.split("/").map(encodeURIComponent).join("/")}` : "";
  let res: Response;
  try {
    res = await fetch(`https://api.github.com/repos/${owner}/${repo}/tarball${refPath}`, {
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": "QuantumGuard",
        "X-GitHub-Api-Version": "2022-11-28",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      signal: AbortSignal.timeout(25_000),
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

  if (res.status === 404) {
    throw new GithubError(token ? "Repository or branch not found, or the token cannot read it." : "Repository or branch not found. If it is private, add a token.", 404);
  }
  if (res.status === 401) throw new GithubError("GitHub rejected the token.", 401);
  if (res.status === 403 || res.status === 429) {
    throw new GithubError("GitHub rate limit reached. Try again later, or add a token to raise the limit.", 429);
  }
  if (!res.ok || !res.body) throw new GithubError(`GitHub returned ${res.status}.`, 502);

  let downloaded = 0;
  const source = Readable.fromWeb(res.body as import("node:stream/web").ReadableStream);
  source.on("data", (chunk: Buffer) => {
    downloaded += chunk.length;
    if (downloaded > MAX_DOWNLOAD_BYTES) source.destroy(new GithubError("Repository is too large for the web scan. Use the CLI.", 413));
  });

  const { files, truncated } = await extractRepoFiles(source);
  return { files, truncated, label: `${owner}/${repo}${ref ? `@${ref}` : ""}` };
}
