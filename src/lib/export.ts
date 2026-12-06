import { algorithmLabel } from "./blast";
import { POLICY_VERSION, worstSeverity } from "./policy";
import type { ProbeOk, ScanEntry } from "./types";

export const APP_NAME = "QuantumGuard";
export const APP_VERSION = "0.1.0";

type AlgorithmProperties = {
  primitive: string;
  curve?: string;
  parameterSetIdentifier?: string;
  classicalSecurityLevel: number;
  nistQuantumSecurityLevel: number;
};

const RSA_CLASSICAL_LEVEL: Record<number, number> = { 2048: 112, 3072: 128, 4096: 152 };

export function algorithmProperties(id: string): AlgorithmProperties {
  switch (id) {
    case "ec-p256":
      return { primitive: "signature", curve: "secp256r1", classicalSecurityLevel: 128, nistQuantumSecurityLevel: 0 };
    case "ec-bn254":
      return { primitive: "other", curve: "bn254", classicalSecurityLevel: 100, nistQuantumSecurityLevel: 0 };
    case "ec-bls12-381":
      return { primitive: "other", curve: "bls12-381", classicalSecurityLevel: 120, nistQuantumSecurityLevel: 0 };
    case "ec-bls12-377":
      return { primitive: "other", curve: "bls12-377", classicalSecurityLevel: 120, nistQuantumSecurityLevel: 0 };
    case "ec-secp256k1":
      return { primitive: "signature", curve: "secp256k1", classicalSecurityLevel: 128, nistQuantumSecurityLevel: 0 };
    case "ec-p384":
      return { primitive: "signature", curve: "secp384r1", classicalSecurityLevel: 192, nistQuantumSecurityLevel: 0 };
    case "ec-p521":
      return { primitive: "signature", curve: "secp521r1", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 0 };
    case "ed25519":
      return { primitive: "signature", curve: "ed25519", classicalSecurityLevel: 128, nistQuantumSecurityLevel: 0 };
    case "ed448":
      return { primitive: "signature", curve: "ed448", classicalSecurityLevel: 224, nistQuantumSecurityLevel: 0 };
    case "x25519":
      return { primitive: "key-agree", curve: "curve25519", classicalSecurityLevel: 128, nistQuantumSecurityLevel: 0 };
    case "mlkem768":
      return { primitive: "kem", parameterSetIdentifier: "768", classicalSecurityLevel: 192, nistQuantumSecurityLevel: 3 };
    default: {
      const bits = id.startsWith("rsa-") ? Number(id.slice(4)) : 0;
      return {
        primitive: "signature",
        ...(bits ? { parameterSetIdentifier: String(bits) } : {}),
        classicalSecurityLevel: RSA_CLASSICAL_LEVEL[bits] ?? 0,
        nistQuantumSecurityLevel: 0,
      };
    }
  }
}

function commonName(subject: string): string {
  return subject.match(/CN=([^,]+)/)?.[1] ?? subject;
}

function keyExchangeAlgorithms(probe: ProbeOk): string[] {
  const group = probe.negotiatedGroup?.toLowerCase() ?? "";
  if (group.includes("mlkem")) return ["x25519", "mlkem768"];
  if (group === "x25519") return ["x25519"];
  if (group === "prime256v1" || group === "secp256r1") return ["ec-p256"];
  if (group === "secp384r1") return ["ec-p384"];
  if (group === "secp521r1") return ["ec-p521"];
  return [];
}

/** CycloneDX 1.6 Cryptography Bill of Materials, interoperable with CBOMkit and similar tools. */
export function toCycloneDxCbom(entries: ScanEntry[]) {
  const algorithms = new Map<string, object>();
  const algorithmRef = (id: string) => {
    const ref = `alg:${id}`;
    if (!algorithms.has(id)) {
      algorithms.set(id, {
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: algorithmLabel(id),
        cryptoProperties: { assetType: "algorithm", algorithmProperties: algorithmProperties(id) },
      });
    }
    return ref;
  };

  const hostComponents: object[] = [];
  const dependencies: object[] = [];

  for (const { probe, findings } of entries) {
    if (!probe.ok) continue;

    const certRefs = probe.chain.map((cert, index) => {
      const ref = `cert:${probe.host}:${index}`;
      hostComponents.push({
        type: "cryptographic-asset",
        "bom-ref": ref,
        name: commonName(cert.subject),
        cryptoProperties: {
          assetType: "certificate",
          certificateProperties: {
            subjectName: cert.subject,
            issuerName: cert.issuer,
            notValidAfter: cert.notAfter,
            subjectPublicKeyRef: algorithmRef(cert.algorithm),
          },
        },
        properties: [{ name: `${APP_NAME}:role`, value: cert.role }],
      });
      return ref;
    });

    const protocolRef = `proto:${probe.host}`;
    hostComponents.push({
      type: "cryptographic-asset",
      "bom-ref": protocolRef,
      name: `${probe.tlsVersion} ${probe.host}`,
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: {
          type: "tls",
          version: probe.tlsVersion.replace(/^TLSv/, ""),
          cryptoRefArray: keyExchangeAlgorithms(probe).map(algorithmRef),
        },
      },
      properties: [
        { name: `${APP_NAME}:host`, value: probe.host },
        { name: `${APP_NAME}:negotiatedGroup`, value: probe.negotiatedGroup ?? "unknown" },
        { name: `${APP_NAME}:hybridKeyExchange`, value: String(probe.supportsHybridKex) },
        ...findings.map((f) => ({ name: `${APP_NAME}:finding`, value: `${f.severity}:${f.ruleId}` })),
      ],
    });
    dependencies.push({ ref: protocolRef, dependsOn: certRefs });
  }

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
    components: [...algorithms.values(), ...hostComponents],
    dependencies,
  };
}

export function toMarkdownReport(entries: ScanEntry[]): string {
  const lines: string[] = [
    `# ${APP_NAME} report`,
    "",
    `Generated ${new Date().toISOString()} · policy ${POLICY_VERSION}`,
    "",
    "| Host | Status | TLS | Hybrid PQ key exchange | Findings |",
    "| --- | --- | --- | --- | --- |",
  ];

  for (const { probe, findings } of entries) {
    if (!probe.ok) {
      lines.push(`| ${probe.host} | unreachable | - | - | ${probe.error.replace(/\|/g, "\\|")} |`);
      continue;
    }
    lines.push(
      `| ${probe.host} | ${worstSeverity(findings) ?? "clear"} | ${probe.tlsVersion} | ${probe.supportsHybridKex ? "yes" : "no"} | ${findings.length} |`,
    );
  }

  for (const { probe, findings } of entries) {
    if (!probe.ok || findings.length === 0) continue;
    lines.push("", `## ${probe.host}`, "");
    for (const f of findings) {
      lines.push(`- **${f.severity}** ${f.title} (\`${f.ruleId}\`)`);
      lines.push(`  - ${f.detail}`);
      lines.push(`  - Fix: ${f.fix}`);
      lines.push(`  - Source: [${f.source.label}](${f.source.url})`);
    }
  }

  lines.push(
    "",
    "_Certificate chains are evaluated as served by each host. Browsers build their own path, so results can differ._",
    "",
  );
  return lines.join("\n");
}

export function download(filename: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function exportName(extension: string): string {
  return `quantumguard-${new Date().toISOString().slice(0, 10)}.${extension}`;
}
