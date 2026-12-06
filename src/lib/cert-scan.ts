import { X509Certificate, createPrivateKey } from "node:crypto";
import { describeKeyObject } from "./probe";
import type { Severity } from "./types";

export type CertAsset = {
  kind: "certificate" | "private-key";
  name: string;
  issuer?: string;
  /** Inventory id, e.g. "rsa-2048", "ec-p256". */
  algorithm: string;
  keyLabel: string;
  notAfter?: string;
  ca?: boolean;
};

export type CertFinding = {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  suggestion: string;
  line: number;
  /** Never key material: only the PEM header or the certificate subject. */
  text: string;
  algorithm: string;
  /** Set on findings about a private key or key store, so callers can treat test fixtures differently. */
  privateKey?: true;
};

/**
 * Per-file limits. Root bundles such as certifi's cacert.pem hold well over 100 certificates, and
 * the file-size cap (1 MB) bounds a bundle at roughly 700, so this checks every real bundle whole.
 */
const MAX_CERTS = 1000;
const MAX_KEYS = 100;

/** Signature algorithm OIDs that are broken today. */
const WEAK_SIGNATURE_OIDS: Record<string, string> = {
  "1.2.840.113549.1.1.2": "MD2 with RSA",
  "1.2.840.113549.1.1.4": "MD5 with RSA",
  "1.2.840.113549.1.1.5": "SHA-1 with RSA",
  "1.2.840.10045.4.1": "ECDSA with SHA-1",
  "1.2.840.10040.4.3": "DSA with SHA-1",
};

function readLength(buf: Buffer, at: number): { length: number; next: number } {
  const first = buf[at];
  if (first < 0x80) return { length: first, next: at + 1 };
  const count = first & 0x7f;
  let length = 0;
  for (let i = 0; i < count; i++) length = (length << 8) | buf[at + 1 + i];
  return { length, next: at + 1 + count };
}

/** Walks Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue } and returns the algorithm OID. */
function signatureOid(der: Buffer): string | null {
  try {
    let at = 1;
    at = readLength(der, at).next; // outer SEQUENCE
    const tbs = readLength(der, at + 1);
    at = tbs.next + tbs.length; // skip tbsCertificate
    const alg = readLength(der, at + 1); // signatureAlgorithm SEQUENCE
    const oidLength = readLength(der, alg.next + 1);
    const oid = der.subarray(oidLength.next, oidLength.next + oidLength.length);

    const parts = [Math.floor(oid[0] / 40), oid[0] % 40];
    let value = 0;
    for (const byte of oid.subarray(1)) {
      value = (value << 7) | (byte & 0x7f);
      if (!(byte & 0x80)) {
        parts.push(value);
        value = 0;
      }
    }
    return parts.join(".");
  } catch {
    return null;
  }
}

function keyFindings(algorithm: string, keyLabel: string, ca: boolean, base: Pick<CertFinding, "line" | "text">): CertFinding[] {
  const make = (ruleId: string, severity: Severity, title: string, detail: string, suggestion: string): CertFinding => ({
    ...base,
    ruleId,
    severity,
    title,
    detail,
    suggestion,
    algorithm,
  });

  if (algorithm.startsWith("rsa-")) {
    const bits = Number(algorithm.slice(4));
    if (bits < 2048) {
      return [make("cert-rsa-weak", "critical", `${keyLabel} key`, "Below the 2048-bit minimum and weak even against classical attackers.", "Reissue with at least RSA-3072, or ECDSA P-384.")];
    }
    if (bits < 3072) {
      return [make("cert-rsa-below-3072", "medium", `${keyLabel} key`, "Below the 3072-bit CNSA minimum, and all RSA is quantum-vulnerable.", "Reissue with RSA-3072 or ECDSA P-384 as a bridge, and plan for ML-DSA.")];
    }
    return [make("cert-quantum-vulnerable", "info", `${keyLabel} key`, "Fine today, but RSA is broken by a large quantum computer.", "Inventory it and plan for ML-DSA when your CA and clients support it.")];
  }
  if (algorithm === "ec-p256") {
    const findings = [
      make("cert-non-cnsa-key", "medium", `${keyLabel} key`, "P-256 is below the P-384 minimum in CNSA, and is quantum-vulnerable.", "Reissue with ECDSA P-384 as a bridge, and plan for ML-DSA."),
    ];
    if (ca) {
      findings.push(
        make(
          "chrome-p256-ca",
          "medium",
          "CA certificate with an ECDSA P-256 key",
          "Chrome and Edge distrust TLS chains containing an ECDSA P-256 CA key from 2027-03-15. This matters if the CA is part of a publicly trusted chain, not for a private CA.",
          "If this CA issues public TLS certificates, ask for a chain that avoids P-256 CA keys.",
        ),
      );
    }
    return findings;
  }
  if (algorithm === "ec-secp256k1") {
    return [make("cert-non-cnsa-key", "medium", "ECDSA secp256k1 key", "secp256k1 is outside the curves the NSA advisory accepts, and is quantum-vulnerable.", "Inventory where this key is used, and plan for ML-DSA.")];
  }
  if (algorithm === "ec-p384" || algorithm === "ec-p521" || algorithm === "ed25519" || algorithm === "ed448") {
    return [make("cert-quantum-vulnerable", "info", `${keyLabel} key`, "Fine today, but elliptic-curve keys are broken by a large quantum computer.", "Inventory it and plan for ML-DSA when your CA and clients support it.")];
  }
  return [];
}

const PEM_CERT = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
const PEM_KEY = /-----BEGIN ([A-Z ]*PRIVATE KEY)-----([\s\S]*?)-----END \1-----/g;
/** base64 of "-----BEGIN", as in Kubernetes Secret data and other encoded config values. */
const B64_PEM = /LS0tLS1CRUdJTi[A-Za-z0-9+/=]{20,}/g;
/** Real key bodies are long; code that only mentions the markers (e.g. pem.replace(...)) has none. */
const MIN_KEY_BODY = 64;

/** Line number lookup for many offsets in one file, without rescanning the text each time. */
function lineIndex(content: string): (offset: number) => number {
  const starts = [0];
  for (let i = content.indexOf("\n"); i !== -1; i = content.indexOf("\n", i + 1)) starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

const PRIVATE_KEY_FINDING = {
  ruleId: "cert-private-key-in-repo",
  severity: "high",
  title: "Private key stored in the repository",
  detail: "Anyone with read access to this repository can impersonate the service this key belongs to.",
  suggestion: "Rotate the key, remove it from history, and load it from a secrets manager instead.",
  algorithm: "unknown",
} as const;

/** Undo the quoting a PEM picks up inside source files: escaped newlines, quotes and indentation. */
function normalizePem(block: string): string {
  return block
    .replace(/\\r/g, "")
    .replace(/\\n/g, "\n")
    .split("\n")
    // Strip quotes and concatenation, never base64 characters: "+" is only removed after a quote or space.
    .map((l) => l.trim().replace(/^["'`]/, "").replace(/(?:["'`]\s*[+,;]?|\s+\+)\s*$/, ""))
    .filter((l) => l.length > 0)
    .join("\n");
}

/** Parse the key as written first; fall back to undoing source-code quoting. */
function parsePrivateKey(pem: string) {
  try {
    return createPrivateKey(pem);
  } catch {
    return createPrivateKey(normalizePem(pem));
  }
}

/**
 * Finds private keys in any text: PEM blocks (also escaped or indented inside code, YAML and JSON)
 * and base64-encoded PEM. Findings carry only the PEM header, never key material.
 */
export function scanPrivateKeys(content: string): { findings: CertFinding[]; assets: CertAsset[] } {
  const findings: CertFinding[] = [];
  const assets: CertAsset[] = [];

  const report = (pem: string, label: string, line: number) => {
    const base = { line, text: label, privateKey: true } as const;
    findings.push({ ...base, ...PRIVATE_KEY_FINDING });
    try {
      const { algorithm, keyLabel } = describeKeyObject(parsePrivateKey(pem));
      assets.push({ kind: "private-key", name: label, algorithm, keyLabel });
      findings.push(...keyFindings(algorithm, keyLabel, false, base));
    } catch {
      // Encrypted, OpenSSH or otherwise unsupported format: the key size is unknown.
    }
  };

  const lineOf = lineIndex(content);
  if (content.includes("-----BEGIN")) {
    for (const match of [...content.matchAll(PEM_KEY)].slice(0, MAX_KEYS)) {
      if (match[2].replace(/[^A-Za-z0-9+/]/g, "").length < MIN_KEY_BODY) continue;
      report(match[0], `-----BEGIN ${match[1]}-----`, lineOf(match.index ?? 0));
    }
  }
  if (content.includes("LS0tLS1CRUdJTi")) {
    for (const match of [...content.matchAll(B64_PEM)].slice(0, MAX_KEYS)) {
      const decoded = Buffer.from(match[0], "base64").toString("latin1");
      const header = decoded.match(/^-----BEGIN ([A-Z ]*PRIVATE KEY)-----/);
      if (!header) continue;
      report(decoded, `base64-encoded -----BEGIN ${header[1]}-----`, lineOf(match.index ?? 0));
    }
  }
  return { findings, assets };
}

/** A binary key store committed to the repository. Its contents need a password, so only its presence is reported. */
export function keystoreFinding(): CertFinding {
  return {
    ...PRIVATE_KEY_FINDING,
    ruleId: "cert-keystore-in-repo",
    title: "Key store file in the repository",
    detail: "PKCS#12 and Java key stores usually hold a private key. Their passwords are often weak or committed nearby.",
    line: 1,
    text: "(binary key store)",
    privateKey: true,
  };
}

export function scanCertFile(buffer: Buffer): { findings: CertFinding[]; assets: CertAsset[] } {
  const findings: CertFinding[] = [];
  const assets: CertAsset[] = [];
  const content = buffer.toString("latin1");

  const certs: { cert: X509Certificate; line: number }[] = [];
  const hasPem = content.includes("-----BEGIN");
  if (hasPem) {
    const lineOf = lineIndex(content);
    const blocks = [...content.matchAll(PEM_CERT)];
    for (const match of blocks.slice(0, MAX_CERTS)) {
      try {
        certs.push({ cert: new X509Certificate(match[0]), line: lineOf(match.index ?? 0) });
      } catch {
        // Not a parseable certificate: skip it.
      }
    }
    if (blocks.length > MAX_CERTS) {
      const first = blocks[MAX_CERTS];
      findings.push({
        ruleId: "cert-scan-limit",
        severity: "info",
        title: `Only the first ${MAX_CERTS} of ${blocks.length} certificates were checked`,
        detail: "The rest of this file was not analyzed.",
        suggestion: "Split the bundle, or inventory it with a dedicated certificate tool.",
        line: lineOf(first.index ?? 0),
        text: "-----BEGIN CERTIFICATE-----",
        algorithm: "unknown",
      });
    }
  } else {
    try {
      certs.push({ cert: new X509Certificate(buffer), line: 1 });
    } catch {
      // Binary file that is not a DER certificate.
    }
  }

  for (const { cert, line } of certs) {
    const { algorithm, keyLabel } = describeKeyObject(cert.publicKey);
    const subject = cert.subject.replace(/\n/g, ", ");
    const base = { line, text: subject };
    assets.push({
      kind: "certificate",
      name: cert.subject.match(/CN=([^\n,]+)/)?.[1] ?? subject,
      issuer: cert.issuer.replace(/\n/g, ", "),
      algorithm,
      keyLabel,
      notAfter: new Date(cert.validTo).toISOString(),
      ca: cert.ca,
    });
    findings.push(...keyFindings(algorithm, keyLabel, cert.ca, base));

    const oid = signatureOid(cert.raw);
    if (oid && WEAK_SIGNATURE_OIDS[oid]) {
      findings.push({
        ...base,
        ruleId: "cert-weak-signature",
        severity: "high",
        title: `Certificate signed with ${WEAK_SIGNATURE_OIDS[oid]}`,
        detail: "This signature algorithm is broken, and modern clients reject it.",
        suggestion: "Reissue the certificate with a SHA-256 or stronger signature (SHA-384 for CNSA).",
        algorithm: oid === "1.2.840.113549.1.1.4" || oid === "1.2.840.113549.1.1.2" ? "md5" : "sha1",
      });
    }
    if (new Date(cert.validTo).getTime() < Date.now()) {
      findings.push({
        ...base,
        ruleId: "cert-expired",
        severity: "medium",
        title: "Expired certificate",
        detail: `Expired on ${new Date(cert.validTo).toISOString().slice(0, 10)}.`,
        suggestion: "Remove it, or renew it with a stronger key.",
        algorithm,
      });
    }
  }

  const keys = scanPrivateKeys(content);
  findings.push(...keys.findings);
  assets.push(...keys.assets);
  return { findings, assets };
}
