import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { keystoreFinding, scanCertFile, scanPrivateKeys, type CertFinding } from "./cert-scan";
import { scanCode } from "./code-scan";
import { detectKind, scanConfig } from "./config-scan";
import { MAX_FILE_BYTES, SKIP_DIRS, isCertFile, isCodeFile, isConfigFile, isKeystoreFile, isKnownFile, isTestPath } from "./file-kinds";
import { SEVERITY_RANK, type RepoScan } from "./repo-types";

export { SEVERITY_RANK };
export type { RepoFinding, RepoScan } from "./repo-types";

function emptyScan(root: string): RepoScan {
  return { root, filesScanned: 0, truncated: false, findings: [], assets: [] };
}

/**
 * Private keys under test folders are almost always fixtures, so they become info-level inventory
 * instead of crowding out real problems. Certificates and code findings keep their severity.
 */
function addCertFindings(result: RepoScan, file: string, findings: CertFinding[]): void {
  const testFile = isTestPath(file);
  for (const { privateKey, ...f } of findings) {
    if (privateKey && testFile) {
      result.findings.push({
        source: "cert",
        file,
        ...f,
        severity: "info",
        title: `Test fixture: ${f.title}`,
        detail: `${f.detail} It is in a test folder, so it is most likely a fixture: make sure it is not used outside tests.`,
      });
    } else {
      result.findings.push({ source: "cert", file, ...f });
    }
  }
}

/** Run every analyzer that applies to one file and add the results to `result`. */
function scanFileInto(result: RepoScan, file: string, buffer: Buffer): void {
  const name = path.posix.basename(file);
  result.filesScanned++;

  if (isCertFile(name)) {
    const { findings, assets } = scanCertFile(buffer);
    addCertFindings(result, file, findings);
    for (const a of assets) result.assets.push({ file, ...a });
    return;
  }

  if (isKeystoreFile(name)) {
    addCertFindings(result, file, [keystoreFinding()]);
    return;
  }

  const content = buffer.toString("utf8");
  // Keys pasted into code, YAML, JSON or .env files.
  const keys = scanPrivateKeys(content);
  addCertFindings(result, file, keys.findings);
  for (const a of keys.assets) result.assets.push({ file, ...a });

  if (isConfigFile(name)) {
    const kind = detectKind(name, content);
    if (kind) {
      for (const f of scanConfig(content, kind)) result.findings.push({ source: "config", file, ...f });
    }
  }
  if (isCodeFile(name)) {
    for (const f of scanCode(name, content)) result.findings.push({ source: "code", file, ...f });
  }
}

function sortFindings(result: RepoScan): RepoScan {
  result.findings.sort(
    (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.file.localeCompare(b.file) || a.line - b.line,
  );
  return result;
}

async function* walk(dir: string): AsyncGenerator<string> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) yield* walk(full);
    } else if (entry.isFile()) {
      yield full;
    }
  }
}

export async function scanRepo(
  root: string,
  options: { exclude?: string[]; maxFiles?: number } = {},
): Promise<RepoScan> {
  const { exclude = [], maxFiles = 20_000 } = options;
  const result = emptyScan(root);

  for await (const full of walk(root)) {
    const file = path.relative(root, full).split(path.sep).join("/");
    const name = path.basename(full);
    if (exclude.some((pattern) => file.includes(pattern))) continue;
    if (!isKnownFile(name)) continue;

    if (result.filesScanned >= maxFiles) {
      result.truncated = true;
      break;
    }
    try {
      if ((await stat(full)).size > MAX_FILE_BYTES) continue;
      scanFileInto(result, file, await readFile(full));
    } catch {
      // Unreadable file: skip it rather than fail the scan.
    }
  }
  return sortFindings(result);
}

/** Scan files that arrived over the network (the web upload). Paths are only used as labels. */
export function scanUploaded(files: { path: string; data: Buffer }[], label = "upload"): RepoScan {
  const result = emptyScan(label);
  for (const { path: file, data } of files) {
    try {
      if (data.length <= MAX_FILE_BYTES) scanFileInto(result, file, data);
    } catch {
      // A file that crashes an analyzer should not fail the whole upload.
    }
  }
  return sortFindings(result);
}
