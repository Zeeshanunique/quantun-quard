import { algorithmLabel } from "./blast";
import { APP_NAME, APP_VERSION, algorithmProperties } from "./export";
import { POLICY_VERSION } from "./policy";
import type { RepoScan } from "./repo-types";

const EXTRA_LABELS: Record<string, string> = {
  dh: "Finite-field Diffie-Hellman",
  md5: "MD5",
  sha1: "SHA-1",
  des: "DES / 3DES",
  rc4: "RC4",
  "aes-128": "AES-128",
  mlkem: "ML-KEM / ML-DSA (post-quantum)",
};

const label = (id: string) => (id.startsWith("dh-") ? `Finite-field DH ${id.slice(3)}-bit` : EXTRA_LABELS[id] ?? algorithmLabel(id));

function propertiesFor(id: string) {
  if (id === "dh" || id.startsWith("dh-")) {
    const bits = id.slice(3);
    return { primitive: "key-agree", ...(bits ? { parameterSetIdentifier: bits } : {}), nistQuantumSecurityLevel: 0 };
  }
  if (id === "md5" || id === "sha1") return { primitive: "hash" };
  if (id === "des" || id === "aes-128") return { primitive: "block-cipher", ...(id === "aes-128" ? { parameterSetIdentifier: "128" } : {}) };
  if (id === "rc4") return { primitive: "stream-cipher" };
  if (id === "mlkem") return { primitive: "kem" };
  if (id === "ec-p224") return { primitive: "signature", curve: "secp224r1", nistQuantumSecurityLevel: 0 };
  return algorithmProperties(id);
}

type Occurrence = { location: string; line: number };

/** CycloneDX 1.6 CBOM for a repository scan: algorithms with their source locations, plus certificates and keys found on disk. */
export function toRepoCbom(scan: RepoScan) {
  const occurrences = new Map<string, Occurrence[]>();
  const note = (id: string, location: string, line: number) => {
    const list = occurrences.get(id) ?? [];
    if (list.length < 50) list.push({ location, line });
    occurrences.set(id, list);
  };

  for (const f of scan.findings) {
    if (f.algorithm && f.algorithm !== "unknown" && f.algorithm !== "tls-legacy") note(f.algorithm, f.file, f.line);
  }
  for (const a of scan.assets) {
    if (a.algorithm !== "unknown") note(a.algorithm, a.file, 1);
  }

  const algorithmComponents = [...occurrences].map(([id, list]) => ({
    type: "cryptographic-asset",
    "bom-ref": `alg:${id}`,
    name: label(id),
    cryptoProperties: { assetType: "algorithm", algorithmProperties: propertiesFor(id) },
    evidence: { occurrences: list },
  }));

  const assetComponents = scan.assets.map((a, index) => {
    const ref = `asset:${index}`;
    const algorithmRef = occurrences.has(a.algorithm) ? `alg:${a.algorithm}` : undefined;
    const evidence = { occurrences: [{ location: a.file }] };
    if (a.kind === "certificate") {
      return {
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: a.name,
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            ...(a.issuer ? { issuerName: a.issuer } : {}),
            ...(a.notAfter ? { notValidAfter: a.notAfter } : {}),
            ...(algorithmRef ? { subjectPublicKeyRef: algorithmRef } : {}),
          },
        },
        evidence,
      };
    }
    return {
      type: "cryptographic-asset",
      "bom-ref": ref,
      name: `${a.keyLabel} private key`,
      cryptoProperties: {
        assetType: "related-crypto-material",
        relatedCryptoMaterialProperties: { type: "private-key", ...(algorithmRef ? { algorithmRef } : {}) },
      },
      evidence,
    };
  });

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: "application", name: APP_NAME, version: APP_VERSION }] },
      properties: [{ name: `${APP_NAME}:policyVersion`, value: POLICY_VERSION }],
    },
    components: [...algorithmComponents, ...assetComponents],
  };
}
