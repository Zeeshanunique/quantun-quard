import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { keystoreFinding, scanCertFile, scanPrivateKeys, type CertFinding } from "./cert-scan";
import { scanCode } from "./code-scan";
import { detectKind, scanConfig } from "./config-scan";
import { MAX_FILE_BYTES, SKIP_DIRS, isCertFile, isCodeFile, isConfigFile, isKeystoreFile, isKnownFile, pathRole, type PathRole } from "./file-kinds";
import { SEVERITY_RANK, type RepoFinding, type RepoScan } from "./repo-types";

export { SEVERITY_RANK };
export type { RepoFinding, RepoScan } from "./repo-types";

function emptyScan(root: string): RepoScan {
  return { root, filesScanned: 0, truncated: false, findings: [], assets: [] };
}

/** Turns a finding in test code or a test fixture into info-level inventory, so it stays listed but out of the fix list. */
function asTestFinding<T extends { severity: RepoFinding["severity"]; title: string; detail: string }>(f: T, label: string, note: string): T {
  if (f.severity === "info") return f;
  return { ...f, severity: "info", title: `${label}: ${f.title}`, detail: `${f.detail} ${note}` };
}

const CODE_NOTE: Record<PathRole, [label: string, note: string]> = {
  test: ["Test code", "This is test code: change it when the code it tests moves."],
  example: ["Example code", "This is demo or example code: update it so people do not copy weak settings, but it does not ship."],
  benchmark: ["Benchmark code", "This is benchmark code that measures algorithm speed, not code that protects data."],
  "third-party": ["Third-party", "This is bundled third-party code: update or replace the dependency rather than editing it."],
  ci: ["CI config", "This is CI configuration that builds or tests the code, not code that ships."],
};

/** Server configs (nginx, Apache, sshd, ...) in the same places: fixtures for parsers and tests, not deployed. */
const CONFIG_NOTE: Record<PathRole, [label: string, note: string]> = {
  test: ["Test config", "This config is a test fixture, not one that is deployed."],
  example: ["Example config", "This is a demo or example config: update it so people do not copy weak settings, but it is not deployed."],
  benchmark: ["Benchmark config", "This config is used by benchmarks, not deployed."],
  "third-party": ["Third-party", "This config is part of bundled third-party code."],
  ci: ["CI config", "This config is used by CI to build or test, not deployed."],
};

/**
 * Keys, key stores and certificates in tests, test vectors, examples, benchmarks and bundled third-party
 * code are fixtures (a key inside deps/openssl/ is OpenSSL's demo key, not yours), so they become info.
 * In CI folders, certificates become info but a private key keeps its severity: it is the project's own
 * and a committed key is a leak.
 */
function addCertFindings(result: RepoScan, file: string, findings: CertFinding[]): void {
  const role = pathRole(file);
  const FIXTURE: Partial<Record<PathRole, [label: string, where: string]>> = {
    test: ["Test fixture", "test files"],
    example: ["Example fixture", "demo or example code"],
    benchmark: ["Benchmark fixture", "benchmark code"],
    "third-party": ["Third-party", "bundled third-party code"],
  };
  for (const { privateKey, ...f } of findings) {
    let finding = f;
    const fixture = role ? FIXTURE[role] : undefined;
    if (fixture) {
      const [label, where] = fixture;
      finding = asTestFinding(
        f,
        label,
        privateKey
          ? `It is in ${where}, so it is most likely a fixture: make sure it is not used anywhere real.`
          : `It is in ${where}, so it is most likely a fixture: make sure no real deployment trusts or serves it.`,
      );
    } else if (role === "ci" && !privateKey) {
      finding = asTestFinding(f, "CI fixture", "It is in CI configuration, which uses it to build or test, not to serve.");
    }
    result.findings.push({ source: "cert", file, ...finding });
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
      const role = pathRole(file);
      for (const f of scanConfig(content, kind)) {
        const finding = role ? asTestFinding(f, ...CONFIG_NOTE[role]) : f;
        result.findings.push({ source: "config", file, ...finding });
      }
    }
  }
  if (isCodeFile(name)) {
    // Tests, examples, bundled dependencies and CI exercise crypto rather than ship it, so their findings
    // are inventory, not the migration plan.
    const role = pathRole(file);
    for (const f of scanCode(name, content)) {
      const finding = role ? asTestFinding(f, ...CODE_NOTE[role]) : f;
      result.findings.push({ source: "code", file, ...finding });
    }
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
