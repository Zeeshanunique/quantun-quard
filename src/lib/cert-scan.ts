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
};

const MAX_BLOCKS = 20;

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
  if (algorithm === "ec-p384" || algorithm === "ec-p521" || algorithm === "ed25519" || algorithm === "ed448") {
    return [make("cert-quantum-vulnerable", "info", `${keyLabel} key`, "Fine today, but elliptic-curve keys are broken by a large quantum computer.", "Inventory it and plan for ML-DSA when your CA and clients support it.")];
  }
  return [];
}

const PEM_CERT = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
const PEM_KEY = /-----BEGIN ([A-Z ]*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g;

const lineOf = (content: string, offset: number) => content.slice(0, offset).split("\n").length;

export function scanCertFile(buffer: Buffer): { findings: CertFinding[]; assets: CertAsset[] } {
  const findings: CertFinding[] = [];
  const assets: CertAsset[] = [];
  const content = buffer.toString("latin1");

  const certs: { cert: X509Certificate; line: number }[] = [];
  const hasPem = content.includes("-----BEGIN");
  if (hasPem) {
    for (const match of [...content.matchAll(PEM_CERT)].slice(0, MAX_BLOCKS)) {
      try {
        certs.push({ cert: new X509Certificate(match[0]), line: lineOf(content, match.index ?? 0) });
      } catch {
        // Not a parseable certificate: skip it.
      }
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

  if (hasPem) {
    for (const match of [...content.matchAll(PEM_KEY)].slice(0, MAX_BLOCKS)) {
      const line = lineOf(content, match.index ?? 0);
      const header = `-----BEGIN ${match[1]}-----`;
      const base = { line, text: header };
      findings.push({
        ...base,
        ruleId: "cert-private-key-in-repo",
        severity: "high",
        title: "Private key stored in the repository",
        detail: "Anyone with read access to this repository can impersonate the service this key belongs to.",
        suggestion: "Rotate the key, remove it from history, and load it from a secrets manager instead.",
        algorithm: "unknown",
      });
      try {
        const { algorithm, keyLabel } = describeKeyObject(createPrivateKey(match[0]));
        assets.push({ kind: "private-key", name: header, algorithm, keyLabel });
        findings.push(...keyFindings(algorithm, keyLabel, false, base));
      } catch {
        // Encrypted or unsupported format: the key size is unknown.
      }
    }
  }

  return { findings, assets };
}
