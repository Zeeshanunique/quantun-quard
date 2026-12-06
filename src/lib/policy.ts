import { snippetsFor } from "./fixes";
import type { Finding, ProbeOk, ProbeResult, Severity } from "./types";

/**
 * Policy as data: every rule has an id, a source, and a fix. When guidance changes
 * (NIST's revised timeline, a new Chrome date, a confirmed break), edit or add rules here
 * and every scan is re-evaluated.
 */
export const POLICY_VERSION = "2026-12-06";

export const CHROME_P256_CUTOFF = "2027-03-15";

export const POLICY_SOURCES = {
  chrome: {
    label: "Chrome Root Program, Dec 3 2026",
    url: "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o",
  },
  nsa: {
    label: "NSA advisory: Immediate Actions to Push Toward Post-Quantum",
    url: "https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/",
  },
  nist: {
    label: "NIST IR 8547 (final)",
    url: "https://csrc.nist.gov/pubs/ir/8547/final",
  },
} as const;

type Rule = {
  id: string;
  evaluate: (probe: ProbeOk) => Pick<Finding, "severity" | "title" | "detail" | "fix"> | null;
  source: Finding["source"];
};

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "info"];

export function worstSeverity(findings: Finding[]): Severity | null {
  for (const severity of SEVERITY_ORDER) {
    if (findings.some((f) => f.severity === severity)) return severity;
  }
  return null;
}

const RULES: Rule[] = [
  {
    id: "chain-untrusted",
    source: POLICY_SOURCES.nist,
    evaluate: (probe) =>
      probe.untrustedChain
        ? {
            severity: "info",
            title: "Certificate chain does not end in a publicly trusted root",
            detail: `Verification failed with ${probe.untrustedChain}. If this server is public and you are scanning from a network that inspects TLS (many corporate networks do), you are looking at the proxy's certificate and key exchange, not the site's, so the other results may describe the proxy. If it is a private or self-signed server, this is expected, and the Chrome P-256 CA rule does not apply to it.`,
            fix: "Re-run the scan from a network without TLS inspection, such as a public cloud runner, to see what internet clients see.",
          }
        : null,
  },
  {
    id: "chrome-p256-ca",
    source: POLICY_SOURCES.chrome,
    evaluate: (probe) => {
      // The Chrome root program only governs publicly trusted chains.
      if (probe.untrustedChain) return null;
      const bad = probe.chain.filter((c) => c.role !== "leaf" && c.algorithm === "ec-p256");
      if (bad.length === 0) return null;
      const leaf = probe.chain[0];
      const cutoff = new Date(`${CHROME_P256_CUTOFF}T00:00:00Z`).getTime();
      const leafExpires = new Date(leaf.notAfter).getTime();
      const timing =
        leafExpires < cutoff
          ? `The leaf certificate expires ${leaf.notAfter.slice(0, 10)}, before the cutoff, so a renewal from a non-P-256 chain fixes it.`
          : `The leaf certificate is valid until ${leaf.notAfter.slice(0, 10)}, past the cutoff, so it must be replaced early.`;
      return {
        severity: "critical",
        title: `P-256 CA key in chain (Chrome and Edge distrust from ${CHROME_P256_CUTOFF})`,
        detail: `${bad.map((c) => `${c.role} "${shortName(c.subject)}"`).join(", ")} use ECDSA P-256. ${timing} Evaluated on the chain as served; browsers build their own path.`,
        fix: "Reissue from a CA whose chain has no P-256 CA key (P-384 or RSA 3072+ per CNSA 1.0). Pin a non-P-256 chain or profile in your ACME client, or change it in your CDN settings if the CDN terminates TLS.",
      };
    },
  },
  {
    id: "pq-kex-missing",
    source: POLICY_SOURCES.nsa,
    evaluate: (probe) =>
      probe.supportsHybridKex
        ? null
        : {
            severity: "high",
            title: "No hybrid post-quantum key exchange",
            detail:
              "The server negotiated none of the hybrid groups (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768), so recorded traffic is exposed to harvest-now-decrypt-later attacks. The NSA advisory asks for hybrid key exchange on internet-facing servers first.",
            fix: "Enable TLS 1.3 and the X25519MLKEM768 group (OpenSSL 3.5+); add SecP384r1MLKEM1024 for CNSA 2.0 clients. nginx: ssl_ecdh_curve X25519MLKEM768:X25519; Behind a CDN, enable it at the CDN and on the origin leg.",
          },
  },
  {
    id: "tls13-missing",
    source: POLICY_SOURCES.nsa,
    evaluate: (probe) =>
      probe.supportsTls13
        ? null
        : {
            severity: "high",
            title: `TLS 1.3 not negotiated (got ${probe.tlsVersion})`,
            detail:
              "Post-quantum key exchange only exists in TLS 1.3, so this server cannot adopt it until TLS 1.3 is on.",
            fix: "Enable TLS 1.3 on the server or load balancer and remove weaker protocol fallbacks.",
          },
  },
  {
    id: "rsa-below-3072",
    source: POLICY_SOURCES.nsa,
    evaluate: (probe) => {
      const weak = probe.chain.filter((c) => c.algorithm.startsWith("rsa-") && rsaBits(c.algorithm) < 3072);
      if (weak.length === 0) return null;
      const smallest = Math.min(...weak.map((c) => rsaBits(c.algorithm)));
      return {
        severity: smallest < 2048 ? "critical" : "medium",
        title: `RSA key under 3072 bits (${weak.map((c) => `${c.role} ${c.keyLabel}`).join(", ")})`,
        detail:
          "The NSA advisory asks organizations to flag RSA keys under 3072 bits. 2048 is tolerated only for legacy support.",
        fix: "Plan reissue with RSA 3072+ or ECDSA P-384 at the next renewal.",
      };
    },
  },
  {
    id: "non-cnsa-leaf-key",
    source: POLICY_SOURCES.nsa,
    evaluate: (probe) => {
      const leaf = probe.chain[0];
      if (!leaf) return null;
      const flagged = leaf.algorithm === "ec-p256" || leaf.algorithm === "ed25519" || leaf.algorithm === "ed448";
      if (!flagged) return null;
      return {
        severity: "medium",
        title: `Leaf key is ${leaf.keyLabel}, outside the NSA-approved set`,
        detail:
          "The NSA advisory flags elliptic curves other than P-384 or P-521, and EdDSA. Chrome also strongly encourages moving leaf keys off P-256, though it is not part of the March 2027 distrust.",
        fix: "Switch the server certificate key to ECDSA P-384 or RSA 3072+ at the next renewal.",
      };
    },
  },
];

function hostname(probe: ProbeOk): string {
  const suffix = `:${probe.port}`;
  return probe.port !== 443 && probe.host.endsWith(suffix)
    ? probe.host.slice(0, -suffix.length)
    : probe.host;
}

function rsaBits(algorithm: string): number {
  return Number(algorithm.slice(4)) || 0;
}

function shortName(subject: string): string {
  return subject.match(/CN=([^,]+)/)?.[1] ?? subject;
}

export function evaluate(probe: ProbeResult): Finding[] {
  if (!probe.ok) return [];
  const findings: Finding[] = [];
  for (const rule of RULES) {
    const result = rule.evaluate(probe);
    if (result) {
      findings.push({
        ruleId: rule.id,
        source: rule.source,
        snippets: snippetsFor(rule.id, hostname(probe), probe.port),
        ...result,
      });
    }
  }
  return findings;
}
