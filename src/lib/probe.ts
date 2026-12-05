import tls from "node:tls";
import { X509Certificate, type KeyObject } from "node:crypto";
import { GuardError, resolveTarget, type Target } from "./net-guard";
import type { CertRole, ChainCert, ProbeOk, ProbeResult } from "./types";

const TIMEOUT_MS = 8000;

type Handshake = {
  protocol: string;
  cipher: string;
  group: string | null;
  certs: X509Certificate[];
  trustError: string | null;
};

/** Verification failures that mean "this chain does not lead to a public root". Hostname and expiry errors are different problems. */
const UNTRUSTED_CODES = new Set([
  "SELF_SIGNED_CERT_IN_CHAIN",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);

function untrustedCode(error: unknown): string | null {
  const code = typeof error === "string" ? error : (error as { code?: string } | null)?.code;
  return code && UNTRUSTED_CODES.has(code) ? code : null;
}

function handshake(target: Target, options: tls.ConnectionOptions): Promise<Handshake> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: target.address,
      port: target.port,
      ...(target.servername ? { servername: target.servername } : {}),
      // We inspect certificates, we don't trust the connection with any data.
      rejectUnauthorized: false,
      ...options,
    });

    const fail = (error: Error) => {
      socket.destroy();
      reject(error);
    };

    socket.setTimeout(TIMEOUT_MS, () => fail(new Error("Connection timed out")));
    socket.once("error", fail);
    socket.once("secureConnect", () => {
      try {
        const certs: X509Certificate[] = [];
        const seen = new Set<string>();
        let current: tls.DetailedPeerCertificate | undefined =
          socket.getPeerCertificate(true);
        while (current?.raw && !seen.has(current.fingerprint256)) {
          seen.add(current.fingerprint256);
          certs.push(new X509Certificate(current.raw));
          current = current.issuerCertificate;
        }
        const ephemeral = socket.getEphemeralKeyInfo() as { name?: string };
        resolve({
          protocol: socket.getProtocol() ?? "unknown",
          cipher: socket.getCipher().name,
          group: ephemeral?.name ?? null,
          certs,
          trustError: untrustedCode(socket.authorizationError),
        });
        socket.destroy();
      } catch (error) {
        fail(error instanceof Error ? error : new Error("Failed to read certificates"));
      }
    });
  });
}

const CURVE_NAMES: Record<string, string> = {
  prime256v1: "P-256",
  secp256r1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521",
};

export function describeKey(cert: X509Certificate): { algorithm: string; keyLabel: string } {
  return describeKeyObject(cert.publicKey);
}

/** Works for public and private KeyObjects. */
export function describeKeyObject(key: KeyObject): { algorithm: string; keyLabel: string } {
  const type = key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails;

  if (type === "ec") {
    const raw = details?.namedCurve ?? "unknown";
    const curve = CURVE_NAMES[raw] ?? raw;
    return {
      algorithm: `ec-${curve.toLowerCase().replace("-", "")}`,
      keyLabel: `ECDSA ${curve}`,
    };
  }
  if (type === "rsa" || type === "rsa-pss") {
    const bits = details?.modulusLength ?? 0;
    return { algorithm: `rsa-${bits}`, keyLabel: `RSA-${bits}` };
  }
  if (type === "ed25519") return { algorithm: "ed25519", keyLabel: "Ed25519" };
  if (type === "ed448") return { algorithm: "ed448", keyLabel: "Ed448" };
  return { algorithm: String(type ?? "unknown"), keyLabel: String(type ?? "unknown") };
}

let rootStore: Map<string, X509Certificate> | null = null;
function rootBySubject(subject: string): X509Certificate | undefined {
  if (!rootStore) {
    rootStore = new Map();
    for (const pem of tls.rootCertificates) {
      const cert = new X509Certificate(pem);
      rootStore.set(cert.subject, cert);
    }
  }
  return rootStore.get(subject);
}

function toChain(certs: X509Certificate[]): { chain: ChainCert[]; rootFound: boolean } {
  const entries: { cert: X509Certificate; source: ChainCert["source"] }[] = certs.map(
    (cert) => ({ cert, source: "server" }),
  );

  const last = entries[entries.length - 1]?.cert;
  let rootFound = !!last && last.subject === last.issuer;
  if (last && !rootFound) {
    const root = rootBySubject(last.issuer);
    if (root) {
      entries.push({ cert: root, source: "root-store" });
      rootFound = true;
    }
  }

  const chain = entries.map(({ cert, source }, index): ChainCert => {
    const selfSigned = cert.subject === cert.issuer;
    const isLast = index === entries.length - 1;
    const role: CertRole =
      index === 0 ? "leaf" : selfSigned || (isLast && rootFound) ? "root" : "intermediate";
    return {
      role,
      subject: cert.subject.replace(/\n/g, ", "),
      issuer: cert.issuer.replace(/\n/g, ", "),
      ...describeKey(cert),
      notAfter: new Date(cert.validTo).toISOString(),
      source,
    };
  });
  return { chain, rootFound };
}

/**
 * Every hybrid TLS group in the ECDHE-MLKEM spec. Servers aiming at CNSA 2.0 may offer only
 * SecP384r1MLKEM1024, so probing X25519MLKEM768 alone would wrongly report them as non-hybrid.
 */
const HYBRID_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768";

/** Node built on OpenSSL older than 3.5 cannot offer ML-KEM, which would make every host look non-hybrid. */
const CAN_OFFER_HYBRID = (() => {
  try {
    tls.createSecureContext({ ecdhCurve: HYBRID_GROUPS });
    return true;
  } catch {
    return false;
  }
})();

export async function probeHost(input: string): Promise<ProbeResult> {
  if (!CAN_OFFER_HYBRID) {
    return {
      ok: false,
      host: input.trim(),
      error: "This server's Node.js lacks ML-KEM support (needs Node 24 or newer), so results would be wrong.",
    };
  }
  let target: Target;
  try {
    target = await resolveTarget(input);
  } catch (error) {
    return {
      ok: false,
      host: input.trim(),
      error: error instanceof GuardError ? error.message : "Could not resolve host",
    };
  }

  try {
    const base = await handshake(target, {});
    const negotiatedHybrid = !!base.group?.includes("MLKEM");

    let supportsHybridKex = negotiatedHybrid;
    if (!supportsHybridKex) {
      // The server may support a hybrid group but prefer X25519, so offer only the hybrids.
      try {
        const hybridOnly = await handshake(target, {
          ecdhCurve: HYBRID_GROUPS,
          minVersion: "TLSv1.3",
        });
        supportsHybridKex = !!hybridOnly.group?.includes("MLKEM");
      } catch {
        supportsHybridKex = false;
      }
    }

    const { chain, rootFound } = toChain(base.certs);
    const result: ProbeOk = {
      ok: true,
      host: target.port === 443 ? target.host : `${target.host}:${target.port}`,
      port: target.port,
      address: target.address,
      tlsVersion: base.protocol,
      cipher: base.cipher,
      negotiatedGroup: base.group,
      supportsTls13: base.protocol === "TLSv1.3",
      supportsHybridKex,
      chain,
      rootFound,
      untrustedChain: base.trustError,
      probedAt: new Date().toISOString(),
    };
    return result;
  } catch (error) {
    return {
      ok: false,
      host: target.host,
      error: error instanceof Error ? error.message : "TLS handshake failed",
    };
  }
}
