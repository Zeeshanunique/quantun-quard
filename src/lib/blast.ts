import type { AlgorithmUse, ProbeOk, ProbeResult } from "./types";

/** Every place a probed host relies on a cryptographic algorithm. */
export function usesOf(probe: ProbeOk): AlgorithmUse[] {
  const uses: AlgorithmUse[] = probe.chain.map((cert) => ({
    algorithm: cert.algorithm,
    where: `${cert.role} certificate signature key (${shortName(cert.subject)})`,
  }));

  const group = probe.negotiatedGroup;
  if (group) {
    const lower = group.toLowerCase();
    if (lower.includes("mlkem")) {
      uses.push({
        algorithm: "x25519",
        where: `key exchange (${group})`,
        mitigated: "hybrid group, still protected by the ML-KEM component",
      });
      uses.push({ algorithm: "mlkem768", where: `key exchange (${group})` });
    } else if (lower === "x25519") {
      uses.push({ algorithm: "x25519", where: "key exchange (X25519)" });
    } else if (lower === "prime256v1" || lower === "secp256r1") {
      uses.push({ algorithm: "ec-p256", where: "key exchange (ECDHE P-256)" });
    } else if (lower === "secp384r1") {
      uses.push({ algorithm: "ec-p384", where: "key exchange (ECDHE P-384)" });
    } else if (lower === "secp521r1") {
      uses.push({ algorithm: "ec-p521", where: "key exchange (ECDHE P-521)" });
    }
  }
  return uses;
}

function shortName(subject: string): string {
  return subject.match(/CN=([^,]+)/)?.[1] ?? subject;
}

const LABELS: Record<string, string> = {
  "ec-p256": "ECDSA / ECDH P-256 (secp256r1)",
  "ec-secp256k1": "ECDSA / Schnorr secp256k1",
  rsa: "RSA (key size not known)",
  "ec-bn254": "Pairing curve BN254 (alt_bn128)",
  "ec-bls12-381": "Pairing curve BLS12-381 (BLS signatures, KZG)",
  "ec-bls12-377": "Pairing curve BLS12-377",
  "ec-p384": "ECDSA / ECDH P-384",
  "ec-p521": "ECDSA / ECDH P-521",
  x25519: "X25519 key exchange",
  ed25519: "Ed25519 signatures",
  ed448: "Ed448 signatures",
  mlkem768: "ML-KEM-768",
};

export function algorithmLabel(id: string): string {
  if (LABELS[id]) return LABELS[id];
  if (id.startsWith("rsa-")) return `RSA-${id.slice(4)}`;
  return id;
}

/** Accept friendly names ("P-256", "secp256r1", "rsa 2048") and return an algorithm id. */
export function normalizeAlgorithm(input: string): string | null {
  const s = input.toLowerCase().replace(/[\s_]/g, "");
  // Before P-256: "secp256k1" contains "p256".
  if (s.includes("secp256k1")) return "ec-secp256k1";
  if (/bn254|bn256|altbn128|bn128/.test(s)) return "ec-bn254";
  if (/bls12-?377/.test(s)) return "ec-bls12-377";
  if (/bls12-?381|kzg|^bls$/.test(s)) return "ec-bls12-381";
  if (/(^|[^0-9])(p-?256|secp256r1|prime256v1)/.test(s)) return "ec-p256";
  if (/(p-?384|secp384r1)/.test(s)) return "ec-p384";
  if (/(p-?521|secp521r1)/.test(s)) return "ec-p521";
  if (s.includes("ed25519")) return "ed25519";
  if (s.includes("ed448")) return "ed448";
  if (s.includes("x25519") && !s.includes("mlkem")) return "x25519";
  if (s.includes("mlkem")) return "mlkem768";
  const rsa = s.match(/rsa-?(\d{3,5})/);
  if (rsa) return `rsa-${rsa[1]}`;
  if (/^ec-p(256|384|521)$/.test(s) || /^rsa-\d+$/.test(s)) return s;
  return null;
}

export type ObservedAlgorithm = { id: string; label: string; hosts: number };

export function observedAlgorithms(results: ProbeResult[]): ObservedAlgorithm[] {
  const counts = new Map<string, Set<string>>();
  for (const result of results) {
    if (!result.ok) continue;
    for (const use of usesOf(result)) {
      if (!counts.has(use.algorithm)) counts.set(use.algorithm, new Set());
      counts.get(use.algorithm)!.add(result.host);
    }
  }
  return [...counts.entries()]
    .map(([id, hosts]) => ({ id, label: algorithmLabel(id), hosts: hosts.size }))
    .sort((a, b) => b.hosts - a.hosts || a.label.localeCompare(b.label));
}

export type BlastEntry = { host: string; uses: AlgorithmUse[] };

/** If `algorithm` fell tomorrow, which hosts and which parts of them would be exposed? */
export function blastRadius(results: ProbeResult[], algorithm: string): BlastEntry[] {
  const out: BlastEntry[] = [];
  for (const result of results) {
    if (!result.ok) continue;
    const uses = usesOf(result).filter((u) => u.algorithm === algorithm);
    if (uses.length > 0) out.push({ host: result.host, uses });
  }
  return out;
}
