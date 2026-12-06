import { detectKind, scanConfig, type ConfigEdit, type ConfigFinding, type ConfigKind } from "../config-scan";
import { inSampleDir, isConfigFile, pathRole } from "../file-kinds";

/** v1 edits web-server configs only. sshd (lockout risk) and Terraform (key replacement) stay in the checklist. */
const FIXABLE_KINDS: ConfigKind[] = ["nginx", "apache", "haproxy"];

export type FileFix = {
  path: string;
  kind: ConfigKind;
  /** New file content, with the original line endings. */
  content: string;
  changes: {
    line: number;
    before: string;
    /** The line and any inserted lines, newline-separated (kept for callers that only need the text). */
    after: string;
    /** Whether the line itself changed. False when QuantaBot only inserted lines after it. */
    lineChanged: boolean;
    /** Lines inserted after this one. */
    inserted: string[];
    /** A trailing comment kept on a changed line: it may no longer describe the new setting. */
    comment?: string;
    ruleIds: string[];
    titles: string[];
  }[];
};

export type SkippedFix = { path: string; reason: string };

export type FixPlan = { fixes: FileFix[]; skipped: SkippedFix[] };

/** True when QuantaBot may edit this file: a web-server config in the project's own code. */
export function isFixableFile(path: string, content: string): ConfigKind | null {
  const name = path.split("/").pop() ?? path;
  if (pathRole(path) !== null || inSampleDir(path) || !isConfigFile(name)) return null;
  const kind = detectKind(name, content);
  return kind && FIXABLE_KINDS.includes(kind) ? kind : null;
}

/** Findings QuantaBot can fix in a file it may edit. */
export function fixableFindings(path: string, content: string): ConfigFinding[] {
  const kind = isFixableFile(path, content);
  return kind ? scanConfig(content, kind).filter((f) => f.autofix?.length) : [];
}

const indentOf = (raw: string) => raw.match(/^\s*/)?.[0] ?? "";

/**
 * Split a config line into its directive and a trailing # comment, so edits never touch the comment. The
 * whitespace before the comment is kept as written, so alignment survives the edit.
 */
function splitComment(raw: string): { code: string; gap: string; comment: string } {
  const hash = raw.indexOf("#");
  if (hash === -1) return { code: raw.trimEnd(), gap: "", comment: "" };
  const code = raw.slice(0, hash).trimEnd();
  return { code, gap: raw.slice(code.length, hash) || " ", comment: raw.slice(hash) };
}

/** Applies one finding's edits to a line. Returns the new line and any lines to insert after it. */
function applyEdits(raw: string, edits: ConfigEdit[]): { line: string; insertAfter: string[] } {
  const indent = indentOf(raw);
  const split = splitComment(raw);
  const { gap, comment } = split;
  let { code } = split;
  const insertAfter: string[] = [];
  for (const edit of edits) {
    switch (edit.op) {
      case "replace-line":
        code = indent + edit.text;
        break;
      case "sub":
        code = code.replace(new RegExp(edit.pattern, edit.flags), edit.with);
        break;
      case "append":
        if (!edit.unless || !new RegExp(edit.unless, "i").test(code)) code = code.replace(/;\s*$/, "") + edit.text + (/;\s*$/.test(code) ? ";" : "");
        break;
      case "insert-after":
        insertAfter.push(indent + edit.text);
        break;
    }
  }
  return { line: comment ? `${code}${gap}${comment}` : code, insertAfter };
}

/** Findings that identify the same problem across a re-scan (line numbers can shift after an insert). */
const signature = (f: ConfigFinding) => `${f.ruleId}\u0000${f.title}`;

/**
 * Plans the fixes for one file. Each edited line must still read exactly as the scanner saw it, and the
 * patched file is re-scanned: every fixed finding must be gone and no new finding may appear. Otherwise the
 * file is left alone and reported as skipped.
 */
export function planFileFix(path: string, content: string): FileFix | SkippedFix | null {
  const kind = isFixableFile(path, content);
  if (!kind) return null;
  const before = scanConfig(content, kind);
  const targets = before.filter((f) => f.autofix?.length);
  if (targets.length === 0) return null;

  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const lines = content.split(/\r?\n/);
  const byLine = new Map<number, ConfigFinding[]>();
  for (const f of targets) byLine.set(f.line, [...(byLine.get(f.line) ?? []), f]);

  const changes: FileFix["changes"] = [];
  const inserts = new Map<number, string[]>();
  for (const [lineNo, findings] of byLine) {
    const raw = lines[lineNo - 1];
    if (raw === undefined || raw.trim() !== findings[0].text) {
      return { path, reason: `line ${lineNo} no longer matches what the scanner read` };
    }
    // Several findings on one line often share an edit (legacy TLS and TLS 1.3 missing): apply each distinct one once.
    const seen = new Set<string>();
    const edits = findings.flatMap((f) => f.autofix ?? []).filter((e) => {
      const key = JSON.stringify(e);
      return seen.has(key) ? false : (seen.add(key), true);
    });
    const { line, insertAfter } = applyEdits(raw, edits);
    if (line !== raw) lines[lineNo - 1] = line;
    if (insertAfter.length) inserts.set(lineNo, insertAfter);
    const lineChanged = line !== raw;
    const comment = lineChanged ? splitComment(raw).comment.trim() : "";
    changes.push({
      line: lineNo,
      before: raw.trim(),
      after: [line.trim(), ...insertAfter.map((l) => l.trim())].join("\n"),
      lineChanged,
      inserted: insertAfter.map((l) => l.trim()),
      ...(comment ? { comment } : {}),
      ruleIds: [...new Set(findings.map((f) => f.ruleId))],
      titles: [...new Set(findings.map((f) => f.title))],
    });
  }

  // Insert from the bottom up so earlier line numbers stay valid.
  for (const lineNo of [...inserts.keys()].sort((a, b) => b - a)) lines.splice(lineNo, 0, ...inserts.get(lineNo)!);
  const patched = lines.join(eol);
  if (patched === content) return null;

  const after = scanConfig(patched, kind);
  const fixed = new Set(targets.map(signature));
  const beforeOthers = new Map<string, number>();
  for (const f of before) if (!fixed.has(signature(f))) beforeOthers.set(signature(f), (beforeOthers.get(signature(f)) ?? 0) + 1);
  for (const f of after) {
    if (fixed.has(signature(f))) return { path, reason: `"${f.title}" is still reported after the change` };
    const left = beforeOthers.get(signature(f)) ?? 0;
    if (left === 0) return { path, reason: `the change would introduce "${f.title}"` };
    beforeOthers.set(signature(f), left - 1);
  }
  return { path, kind, content: patched, changes: changes.sort((a, b) => a.line - b.line) };
}

/** Plans fixes for every file QuantaBot may edit. */
export function planFixes(files: { path: string; data: Buffer }[]): FixPlan {
  const plan: FixPlan = { fixes: [], skipped: [] };
  for (const { path, data } of files) {
    const text = data.toString("utf8");
    // Writing the file back re-encodes it. A file that is not valid UTF-8 would be corrupted by that.
    if (!Buffer.from(text, "utf8").equals(data)) {
      if (fixableFindings(path, text).length > 0) plan.skipped.push({ path, reason: "the file is not valid UTF-8, so editing it could corrupt it" });
      continue;
    }
    const result = planFileFix(path, text);
    if (!result) continue;
    if ("reason" in result) plan.skipped.push(result);
    else plan.fixes.push(result);
  }
  return plan;
}
