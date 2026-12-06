import type { Severity } from "./types";

export type ConfigKind = "nginx" | "apache" | "haproxy" | "sshd" | "terraform";

export const CONFIG_KINDS: { id: ConfigKind; label: string }[] = [
  { id: "nginx", label: "nginx" },
  { id: "apache", label: "Apache httpd" },
  { id: "haproxy", label: "HAProxy" },
  { id: "sshd", label: "OpenSSH sshd_config" },
  { id: "terraform", label: "Terraform (AWS)" },
];

/**
 * A machine-applicable fix, used by QuantaBot. Only set where the change is mechanical and safe to apply
 * without knowing the server: replacing a TLS directive, or adding hybrid groups. Edits apply to the
 * finding's line, in order.
 */
export type ConfigEdit =
  /** Replace the directive on the line, keeping its indentation and any trailing comment. */
  | { op: "replace-line"; text: string }
  /** Regex substitution within the line (pattern and flags as strings, so findings stay serializable). */
  | { op: "sub"; pattern: string; flags: string; with: string }
  /** Append to the end of the line's directive, unless the line already matches `unless`. */
  | { op: "append"; text: string; unless?: string }
  /** Insert a new line after this one, with the same indentation. */
  | { op: "insert-after"; text: string };

export type ConfigFinding = {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  /** Suggested replacement or addition, ready to paste. */
  suggestion: string;
  line: number;
  text: string;
  autofix?: ConfigEdit[];
};

const HYBRID_GROUPS = "X25519MLKEM768:X25519:secp384r1";
const LEGACY_TLS = ["sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"];

type Line = { n: number; text: string; code: string };

function toLines(content: string, commentChar = "#"): Line[] {
  return content.split(/\r?\n/).map((raw, i) => {
    const hash = raw.indexOf(commentChar);
    const code = (hash === -1 ? raw : raw.slice(0, hash)).trim();
    return { n: i + 1, text: raw.trim(), code };
  });
}

export function detectKind(filename: string, content: string): ConfigKind | null {
  const name = filename.toLowerCase();
  if (name.endsWith(".tf")) return "terraform";
  if (name.includes("sshd")) return "sshd";
  if (name.includes("haproxy")) return "haproxy";
  if (name.includes("nginx")) return "nginx";
  if (name.includes("httpd") || name.includes("apache") || name.includes("ssl.conf")) return "apache";
  if (/^\s*resource\s+"/m.test(content)) return "terraform";
  if (/^\s*(KexAlgorithms|HostKey|PermitRootLogin)\b/m.test(content)) return "sshd";
  if (/^\s*(SSLProtocol|SSLCertificateFile|<VirtualHost)/im.test(content)) return "apache";
  // nginx before HAProxy: both have `listen`, but only nginx uses ssl_* directives and server { } blocks
  // (conf.d/default.conf is the usual name for an nginx server).
  if (/^\s*(ssl_protocols|ssl_certificate|ssl_ecdh_curve|server\s*\{)/m.test(content)) return "nginx";
  if (/^\s*(frontend|backend|listen)\s/m.test(content) || /ssl-default-bind/.test(content)) return "haproxy";
  return null;
}

export function scanConfig(content: string, kind: ConfigKind): ConfigFinding[] {
  switch (kind) {
    case "nginx":
      return scanNginx(content);
    case "apache":
      return scanApache(content);
    case "haproxy":
      return scanHaproxy(content);
    case "sshd":
      return scanSshd(content);
    case "terraform":
      return scanTerraform(content);
  }
}

const hasHybrid = (value: string) => /mlkem/i.test(value);
/** Classical P-256 only: the hybrid SecP256r1MLKEM768 group contains "secp256r1" but is post-quantum. */
const hasP256 = (value: string) =>
  /(prime256v1|secp256r1|p-?256)/i.test(value.replace(/secp256r1mlkem768/gi, ""));

function protocolFindings(
  line: Line,
  tokens: string[],
  { treatAllAsModern }: { treatAllAsModern: boolean },
  fixLine: string,
): ConfigFinding[] {
  const autofix: ConfigEdit[] = [{ op: "replace-line", text: fixLine }];
  const out: ConfigFinding[] = [];
  const lower = tokens.map((t) => t.toLowerCase().replace(/^[+]/, ""));
  const enabled = lower.filter((t) => !t.startsWith("-"));
  const legacy = enabled.filter((t) => LEGACY_TLS.includes(t));
  if (legacy.length > 0) {
    out.push({
      ruleId: "cfg-legacy-tls",
      severity: "high",
      title: `Legacy protocol enabled (${legacy.join(", ")})`,
      detail: "TLS 1.0 and 1.1 are deprecated, and downgrade paths undermine post-quantum key exchange.",
      suggestion: fixLine,
      line: line.n,
      text: line.text,
      autofix,
    });
  }
  const modern = enabled.includes("tlsv1.3") || (treatAllAsModern && enabled.includes("all"));
  if (!modern) {
    out.push({
      ruleId: "cfg-tls13-missing",
      severity: "high",
      title: "TLS 1.3 is not enabled",
      detail: "Post-quantum key exchange only exists in TLS 1.3.",
      suggestion: fixLine,
      line: line.n,
      text: line.text,
      autofix,
    });
  }
  return out;
}

function groupFindings(line: Line, value: string, suggestion: string, autofix: ConfigEdit[]): ConfigFinding[] {
  const out: ConfigFinding[] = [];
  if (!hasHybrid(value)) {
    out.push({
      ruleId: "cfg-pq-groups-missing",
      severity: "high",
      title: "No hybrid post-quantum group in the key exchange list",
      detail: "Without X25519MLKEM768 offered, recorded traffic is exposed to harvest-now-decrypt-later attacks.",
      suggestion,
      line: line.n,
      text: line.text,
      autofix,
    });
  }
  if (hasP256(value)) {
    out.push({
      ruleId: "cfg-p256-group",
      severity: "medium",
      title: "P-256 listed as a key exchange group",
      detail: "The NSA advisory flags elliptic curves other than P-384 and P-521. Use P-384 as the classical fallback.",
      suggestion,
      line: line.n,
      text: line.text,
      autofix,
    });
  }
  return out;
}

function scanNginx(content: string): ConfigFinding[] {
  const lines = toLines(content);
  const out: ConfigFinding[] = [];
  let sawGroups = false;
  let firstCert: Line | null = null;

  for (const line of lines) {
    const m = line.code.match(/^(\w+)\s+(.+?);?$/);
    if (!m) continue;
    const [, directive, value] = m;
    if (directive === "ssl_certificate" && !firstCert) firstCert = line;
    if (directive === "ssl_protocols") {
      out.push(
        ...protocolFindings(line, value.replace(/;$/, "").split(/\s+/), { treatAllAsModern: false }, "ssl_protocols TLSv1.2 TLSv1.3;"),
      );
    }
    if (directive === "ssl_ecdh_curve") {
      sawGroups = true;
      const fix = `ssl_ecdh_curve ${HYBRID_GROUPS};`;
      out.push(...groupFindings(line, value, fix, [{ op: "replace-line", text: fix }]));
    }
  }
  if (!sawGroups && firstCert) {
    out.push({
      ruleId: "cfg-pq-groups-default",
      severity: "info",
      title: "ssl_ecdh_curve is not set",
      detail: "nginx falls back to the OpenSSL defaults. Hybrid post-quantum key exchange is on only if nginx is built against OpenSSL 3.5+. Set it explicitly to be sure.",
      suggestion: `ssl_ecdh_curve ${HYBRID_GROUPS};`,
      line: firstCert.n,
      text: firstCert.text,
      autofix: [{ op: "insert-after", text: `ssl_ecdh_curve ${HYBRID_GROUPS};` }],
    });
  }
  return out;
}

function scanApache(content: string): ConfigFinding[] {
  const lines = toLines(content);
  const out: ConfigFinding[] = [];
  let sawGroups = false;
  let firstCert: Line | null = null;

  for (const line of lines) {
    const m = line.code.match(/^(\w+)\s+(.+)$/);
    if (!m) continue;
    const [, directive, value] = m;
    if (/^SSLCertificateFile$/i.test(directive) && !firstCert) firstCert = line;
    if (/^SSLProtocol$/i.test(directive)) {
      out.push(
        ...protocolFindings(line, value.split(/\s+/), { treatAllAsModern: true }, "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
      );
    }
    const conf = value.match(/^(Groups|Curves)\s+(.+)$/i);
    if (/^SSLOpenSSLConfCmd$/i.test(directive) && conf) {
      sawGroups = true;
      const fix = `SSLOpenSSLConfCmd Groups ${HYBRID_GROUPS}`;
      out.push(...groupFindings(line, conf[2], fix, [{ op: "replace-line", text: fix }]));
    }
  }
  if (!sawGroups && firstCert) {
    out.push({
      ruleId: "cfg-pq-groups-default",
      severity: "info",
      title: "No SSLOpenSSLConfCmd Groups directive",
      detail: "Apache uses the OpenSSL defaults. Hybrid post-quantum key exchange is on only if httpd is built against OpenSSL 3.5+. Set it explicitly to be sure.",
      suggestion: `SSLOpenSSLConfCmd Groups ${HYBRID_GROUPS}`,
      line: firstCert.n,
      text: firstCert.text,
      autofix: [{ op: "insert-after", text: `SSLOpenSSLConfCmd Groups ${HYBRID_GROUPS}` }],
    });
  }
  return out;
}

function scanHaproxy(content: string): ConfigFinding[] {
  const lines = toLines(content);
  const out: ConfigFinding[] = [];
  let sawGroups = false;
  let firstSslBind: Line | null = null;

  for (const line of lines) {
    if (!line.code) continue;
    if (/^bind\b.*\bssl\b/.test(line.code) && !firstSslBind) firstSslBind = line;

    const minVer = line.code.match(/\bssl-min-ver\s+(\S+)/i);
    if (minVer && ["sslv3", "tlsv1.0", "tlsv1.1"].includes(minVer[1].toLowerCase())) {
      out.push({
        ruleId: "cfg-legacy-tls",
        severity: "high",
        title: `ssl-min-ver allows ${minVer[1]}`,
        detail: "TLS 1.0 and 1.1 are deprecated.",
        suggestion: "ssl-min-ver TLSv1.2",
        line: line.n,
        text: line.text,
        autofix: [{ op: "sub", pattern: "\\bssl-min-ver\\s+\\S+", flags: "i", with: "ssl-min-ver TLSv1.2" }],
      });
    }
    if (/\b(no-tlsv13|force-tlsv1[012])\b/i.test(line.code)) {
      out.push({
        ruleId: "cfg-tls13-missing",
        severity: "high",
        title: "TLS 1.3 is disabled or forced off",
        detail: "Post-quantum key exchange only exists in TLS 1.3.",
        suggestion: "Remove no-tlsv13 / force-tlsv1x and set ssl-min-ver TLSv1.2",
        line: line.n,
        text: line.text,
        autofix: [
          { op: "sub", pattern: "\\s+(no-tlsv13|force-tlsv1[0-2])\\b", flags: "gi", with: "" },
          { op: "append", text: " ssl-min-ver TLSv1.2", unless: "\\bssl-min-ver\\b" },
        ],
      });
    }
    const curves = line.code.match(/\b(?:ssl-default-bind-curves|curves)\s+(\S+)/i);
    if (curves) {
      sawGroups = true;
      out.push(
        ...groupFindings(line, curves[1], "ssl-default-bind-curves X25519MLKEM768:X25519:P-384", [
          { op: "sub", pattern: "(\\b(?:ssl-default-bind-curves|curves)\\s+)\\S+", flags: "i", with: "$1X25519MLKEM768:X25519:P-384" },
        ]),
      );
    }
  }
  if (!sawGroups && firstSslBind) {
    out.push({
      ruleId: "cfg-pq-groups-default",
      severity: "info",
      title: "No curves setting on TLS binds",
      detail: "HAProxy uses the OpenSSL defaults. Hybrid post-quantum key exchange is on only if built against OpenSSL 3.5+. Set it explicitly to be sure.",
      suggestion: "ssl-default-bind-curves X25519MLKEM768:X25519:P-384",
      line: firstSslBind.n,
      text: firstSslBind.text,
      // On the bind line itself: a global ssl-default-bind-curves inserted here would land in the wrong section.
      autofix: [{ op: "append", text: " curves X25519MLKEM768:X25519:P-384", unless: "\\bcurves\\b" }],
    });
  }
  return out;
}

const PQ_SSH_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512"];
const WEAK_SSH_KEX = [
  "diffie-hellman-group1-sha1",
  "diffie-hellman-group14-sha1",
  "diffie-hellman-group-exchange-sha1",
];

function scanSshd(content: string): ConfigFinding[] {
  const out: ConfigFinding[] = [];
  for (const line of toLines(content)) {
    const m = line.code.match(/^(\w+)\s+(.+)$/);
    if (!m) continue;
    const [, directive, value] = m;

    if (/^KexAlgorithms$/i.test(directive)) {
      const op = value[0];
      const tokens = value.replace(/^[+\-^]/, "").split(",").map((t) => t.trim().toLowerCase());
      const isPq = (t: string) => PQ_SSH_KEX.some((p) => t.startsWith(p));

      const explicitList = !["+", "-", "^"].includes(op);
      if (explicitList && !tokens.some(isPq)) {
        out.push({
          ruleId: "cfg-ssh-pq-kex-missing",
          severity: "high",
          title: "No post-quantum key exchange in KexAlgorithms",
          detail: "This explicit list overrides the OpenSSH defaults and leaves out the hybrid ML-KEM and sntrup761 methods.",
          suggestion: "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
          line: line.n,
          text: line.text,
        });
      }
      if (op === "-" && tokens.some(isPq)) {
        out.push({
          ruleId: "cfg-ssh-pq-kex-missing",
          severity: "high",
          title: "Post-quantum key exchange is removed from the defaults",
          detail: "The leading '-' deletes the hybrid methods that OpenSSH enables by default.",
          suggestion: "Remove the post-quantum entries from this '-' list.",
          line: line.n,
          text: line.text,
        });
      }
      const weak = op === "-" ? [] : tokens.filter((t) => WEAK_SSH_KEX.includes(t));
      if (weak.length > 0) {
        out.push({
          ruleId: "cfg-ssh-weak-kex",
          severity: "high",
          title: `Weak SHA-1 key exchange enabled (${weak.join(", ")})`,
          detail: "SHA-1 based Diffie-Hellman groups are deprecated.",
          suggestion: `Remove ${weak.join(", ")} from KexAlgorithms.`,
          line: line.n,
          text: line.text,
        });
      }
      if (op !== "-" && tokens.includes("ecdh-sha2-nistp256")) {
        out.push({
          ruleId: "cfg-ssh-p256-kex",
          severity: "medium",
          title: "P-256 key exchange enabled (ecdh-sha2-nistp256)",
          detail: "The NSA advisory flags elliptic curves other than P-384 and P-521.",
          suggestion: "Prefer the hybrid methods, with ecdh-sha2-nistp384 as the classical fallback.",
          line: line.n,
          text: line.text,
        });
      }
    }

    if (/^HostKey$/i.test(directive) && /ed25519/i.test(value)) {
      out.push({
        ruleId: "cfg-ssh-eddsa-hostkey",
        severity: "info",
        title: "Ed25519 host key",
        detail: "The NSA advisory lists EdDSA among algorithms to inventory. Plan a move to hybrid post-quantum authentication when your OpenSSH version supports it.",
        suggestion: "Track OpenSSH release notes for hybrid public-key authentication; keep this key until clients support it.",
        line: line.n,
        text: line.text,
      });
    }
  }
  return out;
}

type TfBlock = {
  type: string;
  line: Line;
  attrs: Map<string, { value: string; line: Line }>;
};

function scanTerraform(content: string): ConfigFinding[] {
  const blocks: TfBlock[] = [];
  let current: TfBlock | null = null;

  for (const line of toLines(content)) {
    const start = line.code.match(/^resource\s+"([^"]+)"\s+"([^"]+)"/);
    if (start) {
      current = { type: start[1], line, attrs: new Map() };
      blocks.push(current);
      continue;
    }
    if (/^(data|module|provider|variable|output|locals)\b/.test(line.code)) {
      current = null;
      continue;
    }
    const attr = line.code.match(/^(\w+)\s*=\s*"?([^"\s]+)"?/);
    if (current && attr && !current.attrs.has(attr[1])) {
      current.attrs.set(attr[1], { value: attr[2], line });
    }
  }

  const out: ConfigFinding[] = [];
  for (const block of blocks) {
    const get = (key: string) => block.attrs.get(key);

    if (block.type === "aws_lb_listener" || block.type === "aws_alb_listener") {
      const policy = get("ssl_policy");
      if (policy && /(2015-05|2016-08|TLS-1-0|TLS-1-1|FS-2018-06)/.test(policy.value)) {
        out.push({
          ruleId: "cfg-tf-legacy-tls-policy",
          severity: "high",
          title: `Load balancer policy ${policy.value} allows legacy TLS`,
          detail: "This policy still accepts TLS 1.0 or 1.1.",
          suggestion: 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"',
          line: policy.line.n,
          text: policy.line.text,
        });
      } else if (policy && !/PQ/i.test(policy.value)) {
        out.push({
          ruleId: "cfg-tf-pq-policy",
          severity: "info",
          title: `Listener policy ${policy.value} has no post-quantum marker`,
          detail: "Check whether AWS offers a post-quantum variant of this policy in your region and switch to it.",
          suggestion: "Review the current list of ELB security policies for a post-quantum TLS 1.3 variant.",
          line: policy.line.n,
          text: policy.line.text,
        });
      }
    }

    if (block.type === "tls_private_key") {
      const algorithm = get("algorithm")?.value.toUpperCase();
      if (algorithm === "RSA") {
        const bits = Number(get("rsa_bits")?.value ?? 2048);
        if (bits < 3072) {
          const at = get("rsa_bits") ?? get("algorithm")!;
          out.push({
            ruleId: "cfg-tf-rsa-bits",
            severity: bits < 2048 ? "critical" : "medium",
            title: `RSA key of ${bits} bits${get("rsa_bits") ? "" : " (provider default)"}`,
            detail: "The NSA advisory flags RSA keys under 3072 bits.",
            suggestion: "rsa_bits = 3072",
            line: at.line.n,
            text: at.line.text,
          });
        }
      } else if (algorithm === "ECDSA") {
        const curve = (get("ecdsa_curve")?.value ?? "P224").toUpperCase();
        if (curve === "P224" || curve === "P256") {
          const at = get("ecdsa_curve") ?? get("algorithm")!;
          out.push({
            ruleId: "cfg-tf-ecdsa-curve",
            severity: curve === "P224" ? "high" : "medium",
            title: `ECDSA curve ${curve}${get("ecdsa_curve") ? "" : " (provider default)"}`,
            detail: "The NSA advisory flags elliptic curves other than P-384 and P-521, and Chrome distrusts P-256 CA keys from 2027-03-15.",
            suggestion: 'ecdsa_curve = "P384"',
            line: at.line.n,
            text: at.line.text,
          });
        }
      } else if (algorithm === "ED25519") {
        const at = get("algorithm")!;
        out.push({
          ruleId: "cfg-tf-eddsa",
          severity: "medium",
          title: "Ed25519 key",
          detail: "The NSA advisory lists EdDSA among algorithms to inventory and replace.",
          suggestion: 'algorithm = "ECDSA" with ecdsa_curve = "P384", or RSA with rsa_bits = 3072',
          line: at.line.n,
          text: at.line.text,
        });
      }
    }

    if (block.type === "aws_acm_certificate") {
      const key = get("key_algorithm");
      if (!key) {
        out.push({
          ruleId: "cfg-tf-acm-key",
          severity: "medium",
          title: "key_algorithm not set (ACM defaults to RSA_2048)",
          detail: "RSA keys under 3072 bits are flagged by the NSA advisory.",
          suggestion: 'key_algorithm = "EC_secp384r1"',
          line: block.line.n,
          text: block.line.text,
        });
      } else if (["RSA_2048", "EC_prime256v1"].includes(key.value)) {
        out.push({
          ruleId: "cfg-tf-acm-key",
          severity: "medium",
          title: `ACM key algorithm ${key.value}`,
          detail: "RSA-2048 and P-256 are outside the NSA-approved set.",
          suggestion: 'key_algorithm = "EC_secp384r1"',
          line: key.line.n,
          text: key.line.text,
        });
      }
    }

    if (block.type === "aws_cloudfront_distribution") {
      const min = get("minimum_protocol_version");
      if (min && /^(SSLv3|TLSv1|TLSv1_2016|TLSv1\.1_2016)$/.test(min.value)) {
        out.push({
          ruleId: "cfg-tf-cloudfront-tls",
          severity: "high",
          title: `CloudFront minimum_protocol_version ${min.value}`,
          detail: "Allows TLS 1.0 or 1.1 viewers.",
          suggestion: 'minimum_protocol_version = "TLSv1.2_2021"',
          line: min.line.n,
          text: min.line.text,
        });
      }
    }
  }
  return out;
}
