export type Severity = "critical" | "high" | "medium" | "info";

export type CertRole = "leaf" | "intermediate" | "root";

export type ChainCert = {
  role: CertRole;
  subject: string;
  issuer: string;
  /** Algorithm id, e.g. "ec-p256", "rsa-2048", "ed25519". */
  algorithm: string;
  /** Human label, e.g. "ECDSA P-256". */
  keyLabel: string;
  notAfter: string;
  /** "server" = sent by the server, "root-store" = looked up in Node's root store. */
  source: "server" | "root-store";
};

export type ProbeOk = {
  ok: true;
  host: string;
  port: number;
  address: string;
  tlsVersion: string;
  cipher: string;
  /** Group negotiated by a default client hello, e.g. "X25519MLKEM768". */
  negotiatedGroup: string | null;
  supportsTls13: boolean;
  supportsHybridKex: boolean;
  chain: ChainCert[];
  rootFound: boolean;
  /** Verification error when the chain does not end in a publicly trusted root, e.g. "SELF_SIGNED_CERT_IN_CHAIN". */
  untrustedChain: string | null;
  probedAt: string;
};

export type ProbeError = {
  ok: false;
  host: string;
  error: string;
};

export type ProbeResult = ProbeOk | ProbeError;

/** A ready-to-paste fix for one platform. */
export type Snippet = {
  label: string;
  language: string;
  code: string;
};

export type Finding = {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  fix: string;
  snippets: Snippet[];
  source: { label: string; url: string };
};

export type ScanEntry = {
  probe: ProbeResult;
  findings: Finding[];
};

/** One place where an algorithm is used by a host. */
export type AlgorithmUse = {
  algorithm: string;
  where: string;
  /** Set when the use stays protected even if the algorithm falls. */
  mitigated?: string;
};
