import type { CertAsset } from "./cert-scan";
import type { Category } from "./code-scan";
import type { Severity } from "./types";

export type RepoFinding = {
  source: "code" | "config" | "cert";
  file: string;
  line: number;
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  suggestion: string;
  text: string;
  /** Inventory id, when the finding is about one algorithm. */
  algorithm?: string;
  category?: Category;
};

export type RepoScan = {
  root: string;
  filesScanned: number;
  truncated: boolean;
  findings: RepoFinding[];
  assets: (CertAsset & { file: string })[];
};

export const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, info: 3 };
