import { toMarkdownReport } from "./export";
import { POLICY_VERSION } from "./policy";
import { SEVERITY_RANK, type RepoFinding, type RepoScan } from "./repo-types";
import type { ScanEntry, Severity } from "./types";

type Standard = { area: string; guidance: string };

const STANDARDS = {
  legacy: {
    area: "Already below current guidance",
    guidance: "Not a post-quantum issue: this is weak today. Fix it before any PQC work.",
  },
  chrome: {
    area: "Browser root programs",
    guidance: "Chrome and Edge distrust ECDSA P-256 CA keys in TLS chains from 2027-03-15.",
  },
  keyExchange: {
    area: "Key establishment",
    guidance:
      "NIST IR 8547: RSA, ECDH and finite-field DH are deprecated after 2030 and disallowed after 2035. CNSA 2.0 target: ML-KEM-1024. Deploy hybrid X25519MLKEM768 first where clients support it.",
  },
  signature: {
    area: "Signatures and keys",
    guidance:
      "NIST IR 8547: RSA and ECDSA are deprecated after 2030 and disallowed after 2035. CNSA 2.0 target: ML-DSA-87 (LMS or XMSS for firmware signing).",
  },
  symmetric: {
    area: "Symmetric crypto and hashes",
    guidance: "CNSA 2.0 requires AES-256 and SHA-384 or SHA-512.",
  },
  secrets: {
    area: "Secrets handling",
    guidance: "Rotate the key, purge it from git history, and load keys from a secrets manager.",
  },
  general: { area: "Hygiene", guidance: "Review against your crypto policy." },
} satisfies Record<string, Standard>;

export function standardFor(finding: Pick<RepoFinding, "ruleId" | "category">): Standard {
  const id = finding.ruleId;
  if (/private-key/.test(id)) return STANDARDS.secrets;
  if (/p256-ca|chrome/.test(id)) return STANDARDS.chrome;
  if (/legacy|weak|expired|private-key/.test(id)) return STANDARDS.legacy;
  if (/aes128/.test(id)) return STANDARDS.symmetric;
  if (/pq-|kex|group|hybrid|dh-|tls13/.test(id) || finding.category === "key-exchange") return STANDARDS.keyExchange;
  if (/rsa|curve|ec-|p256|eddsa|acm-key|non-cnsa|quantum|key|tf-/.test(id) || finding.category === "signature") {
    return STANDARDS.signature;
  }
  return STANDARDS.general;
}

export type PlanItem = {
  ruleId: string;
  severity: Severity;
  title: string;
  count: number;
  /** Up to three example locations, as "file:line". */
  where: string[];
  fix: string;
  standard: Standard;
};

/** Key sizes in titles ("RSA-2047 key", "Diffie-Hellman (1024-bit)") vary per finding but are one problem. */
const SIZE_IN_TITLE = /(RSA-)(\d+)|\((\d+)-bit\)/;

function sizeKey(title: string): string {
  return title.replace(SIZE_IN_TITLE, (_, rsa: string | undefined) => (rsa ? "RSA-#" : "(#-bit)"));
}

/** "RSA-512/1024/2047 key" (or "RSA-512…2047 key" past four sizes) for a group, or the title itself for one size. */
function groupTitle(items: RepoFinding[]): string {
  const sizes = [...new Set(items.map((f) => Number(f.title.match(SIZE_IN_TITLE)?.slice(2).find(Boolean))).filter(Boolean))];
  if (sizes.length < 2) return items[0].title;
  sizes.sort((a, b) => a - b);
  const list = sizes.length > 4 ? `${sizes[0]}…${sizes[sizes.length - 1]}` : sizes.join("/");
  return items[0].title.replace(SIZE_IN_TITLE, (_, rsa: string | undefined) => (rsa ? `RSA-${list}` : `(${list}-bit)`));
}

/**
 * One entry per actionable problem, worst severity first, then most occurrences. Info-level inventory
 * notes are excluded. Grouped by rule and title, since one rule can cover several algorithms (MD5 and
 * SHA-1), with key sizes folded together so RSA-2040 and RSA-2047 do not become separate items.
 */
export function buildPlan(findings: RepoFinding[]): PlanItem[] {
  const groups = new Map<string, RepoFinding[]>();
  for (const f of findings) {
    if (f.severity === "info") continue;
    const key = `${f.ruleId}\u0000${sizeKey(f.title)}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }

  return [...groups.values()]
    .map((items): PlanItem => {
      const worst = items.reduce((a, b) => (SEVERITY_RANK[b.severity] < SEVERITY_RANK[a.severity] ? b : a));
      return {
        ruleId: worst.ruleId,
        severity: worst.severity,
        title: groupTitle(items),
        count: items.length,
        where: items.slice(0, 3).map((f) => `${f.file}:${f.line}`),
        fix: worst.suggestion,
        standard: standardFor(worst),
      };
    })
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.count - a.count);
}

/** What to say when nothing needs fixing now. Info findings still matter for the inventory, so never call them "none". */
export function emptyPlanMessage(infoCount: number): string {
  return infoCount === 0
    ? "No quantum-vulnerable or weak cryptography found in the files scanned."
    : `Nothing needs fixing now. ${infoCount} info finding${infoCount === 1 ? "" : "s"} to inventory: cryptography that is acceptable today but should be tracked for the post-quantum migration, plus any test fixtures and test code.`;
}

export function countBySeverity(findings: RepoFinding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, info: 0 };
  for (const f of findings) if (f.ruleId !== "code-pq-present") counts[f.severity]++;
  return counts;
}

const escapeCell = (value: string) => value.replace(/\|/g, "\\|").replace(/\n/g, " ");

export function toRepoMarkdown(scan: RepoScan, entries: ScanEntry[] = []): string {
  const counts = countBySeverity(scan.findings);
  const plan = buildPlan(scan.findings);
  const pqFiles = scan.findings.filter((f) => f.ruleId === "code-pq-present");

  const lines: string[] = [
    "# QuantumGuard PQC migration report",
    "",
    `Scanned ${scan.filesScanned} files · policy ${POLICY_VERSION}${scan.truncated ? " · file limit reached, results are partial" : ""}`,
    "",
    `**${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.info} info**`,
    "",
  ];

  if (plan.length === 0) {
    lines.push(emptyPlanMessage(counts.info), "");
  } else {
    lines.push("## Fix this first", "");
    plan.slice(0, 10).forEach((item, i) => {
      lines.push(
        `${i + 1}. **${item.severity}** ${item.title} (\`${item.ruleId}\`, ${item.count} place${item.count === 1 ? "" : "s"})`,
        `   - Where: ${item.where.map((w) => `\`${w}\``).join(", ")}`,
        `   - Fix: ${item.fix}`,
        `   - ${item.standard.area}: ${item.standard.guidance}`,
      );
    });
    lines.push("");
  }

  if (pqFiles.length > 0) {
    lines.push("## Post-quantum algorithms already in use", "");
    for (const f of pqFiles.slice(0, 20)) lines.push(`- \`${f.file}:${f.line}\``);
    lines.push("");
  }

  const actionable = scan.findings.filter((f) => f.ruleId !== "code-pq-present");
  if (actionable.length > 0) {
    lines.push("## All findings", "", "| Severity | Location | Finding | Rule |", "| --- | --- | --- | --- |");
    for (const f of actionable.slice(0, 300)) {
      lines.push(`| ${f.severity} | \`${f.file}:${f.line}\` | ${escapeCell(f.title)} | \`${f.ruleId}\` |`);
    }
    if (actionable.length > 300) lines.push("", `_${actionable.length - 300} more findings omitted. See the JSON output._`);
    lines.push("");
  }

  if (entries.length > 0) lines.push("---", "", toMarkdownReport(entries).replace(/^# /, "## Live endpoints: "));
  return lines.join("\n");
}
