'import { appendFileSync, mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { toCycloneDxCbom } from "../src/lib/export";
import { buildPlan, countBySeverity, toRepoMarkdown } from "../src/lib/plan";
import { toRepoCbom } from "../src/lib/repo-cbom";
import { SEVERITY_RANK, scanRepo } from "../src/lib/repo-scan";
import { scanHosts } from "../src/lib/scan";
import type { Severity } from "../src/lib/types";

const USAGE = `Usage: quantum-guard [path] [options]

  --hosts a.com,b.com   Also probe live TLS endpoints
  --out <dir>           Report directory (default: quantum-guard-report)
  --fail-on <level>     critical | high | medium | none (default: high)
  --exclude <text>      Skip paths containing this text (repeatable)
`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    hosts: { type: "string" },
    out: { type: "string", default: "quantum-guard-report" },
    "fail-on": { type: "string", default: "high" },
    exclude: { type: "string", multiple: true, default: [] },
    help: { type: "boolean", short: "h" },
  },
});

const failOn = values["fail-on"] as string;
if (values.help || !["critical", "high", "medium", "none"].includes(failOn)) {
  console.log(USAGE);
  process.exit(values.help ? 0 : 2);
}

const root = path.resolve(positionals[0] ?? ".");
const outDir = path.resolve(values.out as string);
const hosts = (values.hosts ?? "").split(",").map((h) => h.trim()).filter(Boolean);

const escapeData = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escapeProp = (s: string) => escapeData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

async function main() {
  const scan = await scanRepo(root, { exclude: values.exclude as string[] });
  const entries = hosts.length > 0 ? await scanHosts(hosts) : [];

  mkdirSync(outDir, { recursive: true });
  const report = toRepoMarkdown(scan, entries);
  writeFileSync(path.join(outDir, "report.md"), report);
  writeFileSync(path.join(outDir, "cbom.json"), JSON.stringify(toRepoCbom(scan), null, 2));
  writeFileSync(
    path.join(outDir, "findings.json"),
    JSON.stringify({ filesScanned: scan.filesScanned, plan: buildPlan(scan.findings), findings: scan.findings }, null, 2),
  );
  if (entries.length > 0) {
    writeFileSync(path.join(outDir, "endpoints.cbom.json"), JSON.stringify(toCycloneDxCbom(entries), null, 2));
  }

  const counts = countBySeverity(scan.findings);
  const endpointSeverities = entries.flatMap((e) => e.findings.map((f) => f.severity));
  for (const s of endpointSeverities) counts[s]++;

  console.log(`Scanned ${scan.filesScanned} files${hosts.length ? ` and ${hosts.length} endpoint(s)` : ""}.`);
  console.log(`${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.info} info`);
  const plan = buildPlan(scan.findings);
  if (plan.length > 0) {
    console.log("\nFix this first:");
    plan.slice(0, 5).forEach((p, i) => console.log(`  ${i + 1}. [${p.severity}] ${p.title} x${p.count} (${p.where[0]})`));
  }
  const shown = path.relative(process.cwd(), outDir);
  console.log(`\nReport written to ${shown.startsWith("..") ? outDir : shown || "."}/`);

  if (process.env.GITHUB_ACTIONS === "true") {
    const annotated = scan.findings.filter((f) => f.severity !== "info" && f.ruleId !== "code-pq-present").slice(0, 50);
    for (const f of annotated) {
      const level = f.severity === "medium" ? "warning" : "error";
      console.log(`::${level} file=${escapeProp(f.file)},line=${f.line},title=${escapeProp(f.title)}::${escapeData(f.detail)}`);
    }
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, report.slice(0, 900_000));
    if (process.env.GITHUB_OUTPUT) {
      const worst = (["critical", "high", "medium", "info"] as Severity[]).find((s) => counts[s] > 0) ?? "none";
      appendFileSync(process.env.GITHUB_OUTPUT, `critical=${counts.critical}\nhigh=${counts.high}\nworst=${worst}\n`);
    }
  }

  if (failOn !== "none") {
    const threshold = SEVERITY_RANK[failOn as Severity];
    const failing = (Object.keys(counts) as Severity[]).some((s) => SEVERITY_RANK[s] <= threshold && counts[s] > 0);
    if (failing) {
      console.error(`Failing: findings at or above "${failOn}" severity.`);
      process.exit(1);
    }
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exit(2);
});
