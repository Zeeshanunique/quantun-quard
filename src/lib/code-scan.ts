import { CODE_NAMES } from "./file-kinds";
import type { Severity } from "./types";

export type Category = "key-exchange" | "signature" | "symmetric" | "hash" | "protocol" | "post-quantum";

export type CodeFinding = {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  suggestion: string;
  line: number;
  text: string;
  /** Inventory id: "rsa-2048", "ec-p256", "dh-2048", "md5", "sha1", "aes-128", "des", "rc4", "tls-legacy", "mlkem". */
  algorithm: string;
  category: Category;
};

type Hit = Omit<CodeFinding, "line" | "text">;
type Context = { rsa: boolean; dh: boolean };

const HASH_COMMENT = new Set([".py", ".sh", ".bash", ".rb", ".yml", ".yaml", ".ps1"]);

const KNOWN_SIZES = /\b(512|768|1024|1536|2048|3072|4096|7680|8192|15360)\b/;
const bitsIn = (line: string, pattern = KNOWN_SIZES) => Number(line.match(pattern)?.[1]) || 0;
const RSA_SIZES = new Set([512, 768, 1024, 1536, 2048, 3072, 4096, 7680, 8192, 15360]);
/**
 * JWT / JOSE algorithm names (RFC 7518), only as quoted string literals so identifiers that happen to
 * contain the letters do not match. HS256/384/512 are HMAC and not at risk, so they are not listed.
 */
const JWT_ALG = {
  RSA: /['"`](RS|PS)(256|384|512)['"`]/,
  ES256: /['"`]ES256['"`]/,
  ES256K: /['"`]ES256K['"`]/,
  ES384_512: /['"`]ES(384|512)['"`]/,
};

/** Hybrid post-quantum group names that contain "x25519" but are not classical X25519. */
const HYBRID_GROUP_NAMES = /x25519[-_]?(mlkem|kyber)\d*|mlkem\d*[-_]?x25519|x25519kyber\d*draft\d*/gi;

function rsaHit(bits: number): Hit {
  const base = { algorithm: `rsa-${bits}`, category: "signature" as const };
  if (bits < 2048) {
    return {
      ...base,
      ruleId: "code-rsa-weak",
      severity: "critical",
      title: `RSA-${bits} key generation`,
      detail: `RSA-${bits} is below the 2048-bit minimum and is weak even against classical attackers.`,
      suggestion: "Use at least RSA-3072 today, and plan a move to ML-DSA (signatures) or ML-KEM (key establishment).",
    };
  }
  if (bits < 3072) {
    return {
      ...base,
      ruleId: "code-rsa-below-3072",
      severity: "medium",
      title: `RSA-${bits} key generation`,
      detail: "RSA below 3072 bits does not meet CNSA guidance, and all RSA is quantum-vulnerable.",
      suggestion: "Use RSA-3072 or larger as a bridge, and plan a move to ML-DSA (signatures) or ML-KEM (key establishment).",
    };
  }
  return {
    ...base,
    ruleId: "code-rsa-quantum",
    severity: "info",
    title: `RSA-${bits} key generation`,
    detail: "Key size is fine today, but RSA of any size is broken by a large quantum computer.",
    suggestion: "Inventory this key and plan its replacement with ML-DSA (signatures) or ML-KEM (key establishment).",
  };
}

type Rule = (line: string, ctx: Context) => Hit | null;

const RULES: Rule[] = [
  // RSA key generation: inline size, or a size on its own line (Node, Python, Java builders).
  (line) => {
    if (!/rsa/i.test(line) || !/(generate|genrsa|newkey|keypair|keygen|GenerateKey)/i.test(line)) return null;
    const bits = bitsIn(line);
    return bits ? rsaHit(bits) : null;
  },
  (line, ctx) => {
    // modulusLength is RSA/DSA only. The other names are shared with DH, so skip them when the file also uses DH.
    const modulus = Number(line.match(/modulusLength\s*[:=]\s*(\d{3,5})/)?.[1]);
    // Standalone names (or RSA_KEY_SIZE), so constants like _MLDSA44_PUBLIC_KEY_LENGTH = 1312 are not read as RSA sizes.
    const shared = Number(
      line
        .match(/(?<![A-Za-z0-9_])(?:rsa_?)?(?:key_size|keysize|key_length)\s*[:=]\s*(\d{3,5})|\.initialize\(\s*(\d{3,5})/i)
        ?.slice(1)
        .find(Boolean),
    );
    // The shared names also size EC keys (initialize(256)), and no real RSA key is under 512 bits.
    // Shared names also size EC keys (initialize(256)) and other lengths, so only accept real RSA sizes.
    const bits = modulus || (ctx.dh || !RSA_SIZES.has(shared) ? 0 : shared);
    return bits && ctx.rsa ? rsaHit(bits) : null;
  },

  // Elliptic curves.
  (line) =>
    /\b(secp256r1|prime256v1|P-?256|nistp256|elliptic\.P256)\b/i.test(line) || JWT_ALG.ES256.test(line)
      ? {
          ruleId: "code-p256",
          severity: "medium",
          title: "NIST P-256 curve",
          detail: "P-256 is below the P-384 minimum in CNSA, is quantum-vulnerable, and Chrome distrusts P-256 CA keys in chains from 2027-03-15.",
          suggestion: "Use P-384 as a bridge (the NSA advisory also flags EdDSA), and plan hybrid or ML-KEM / ML-DSA.",
          algorithm: "ec-p256",
          category: "signature",
        }
      : null,
  // JWT / JOSE RSA signatures (RS256, PS256, ...). The key size is set where the key is made, not here.
  (line) =>
    JWT_ALG.RSA.test(line)
      ? {
          ruleId: "code-jwt-rsa",
          severity: "medium",
          title: "RSA signatures (JWT RS/PS algorithms)",
          detail:
            "RS256, PS256 and the other RS/PS algorithms sign tokens with RSA, which is broken by a large quantum computer. The key size is set where the key is generated.",
          suggestion:
            "Use RSA-3072 or larger keys for now, and track post-quantum JOSE algorithms (ML-DSA for JWT is being standardized at the IETF).",
          algorithm: "rsa",
          category: "signature",
        }
      : null,
  // Curve25519 key agreement (X25519): Signal, WireGuard, TLS, libsodium crypto_box. Hybrid group
  // names such as X25519MLKEM768 are post-quantum key exchange, not X25519 on its own.
  (line) =>
    /x25519|curve25519|crypto_box|crypto_kx|crypto_scalarmult/i.test(line.replace(HYBRID_GROUP_NAMES, ""))
      ? {
          ruleId: "code-x25519",
          severity: "medium",
          title: "X25519 key exchange",
          detail:
            "X25519 (Curve25519 Diffie-Hellman) is broken by a large quantum computer, so traffic or messages recorded today can be decrypted later.",
          suggestion:
            "Combine it with ML-KEM in a hybrid (X25519MLKEM768 in TLS, PQXDH-style handshakes in messaging) so the result stays secret if either part holds.",
          algorithm: "x25519",
          category: "key-exchange",
        }
      : null,
  // EdDSA signatures (Ed25519, Ed448, XEdDSA): SSH keys, Signal, libsodium crypto_sign, Go crypto/ed25519.
  (line) => {
    if (!/ed25519|ed448|eddsa|crypto_sign/i.test(line)) return null;
    const ed448 = /ed448/i.test(line) && !/ed25519/i.test(line);
    return {
      ruleId: "code-eddsa",
      severity: "medium",
      title: ed448 ? "Ed448 signatures" : "Ed25519 signatures",
      detail:
        "EdDSA is broken by a large quantum computer, and the NSA advisory flags it alongside elliptic curves other than P-384 and P-521.",
      suggestion: "Inventory where these signatures authenticate identities or software, and plan for ML-DSA (or hybrid signatures where available).",
      algorithm: ed448 ? "ed448" : "ed25519",
      category: "signature",
    };
  },
  // secp256k1: Bitcoin, Ethereum and most blockchains (ECDSA and BIP-340 Schnorr).
  (line) =>
    /secp256k1|\bbtcec\b|\bcoincurve\b|\bk256::/i.test(line) || JWT_ALG.ES256K.test(line)
      ? {
          ruleId: "code-secp256k1",
          severity: "medium",
          title: "secp256k1 curve",
          detail:
            "secp256k1 (ECDSA and Schnorr signatures in Bitcoin, Ethereum and most blockchains) is broken by a large quantum computer, like every elliptic curve, and is outside the curves the NSA advisory accepts.",
          suggestion:
            "Inventory where these keys protect funds or identities, and track the post-quantum signature proposals for your chain (ML-DSA, SLH-DSA or hash-based schemes).",
          algorithm: "ec-secp256k1",
          category: "signature",
        }
      : null,
  // Pairing-friendly curves: BLS signatures, KZG commitments (EIP-4844) and most zk-SNARKs.
  (line) => {
    // A whole word, or a camelCase part (buildBn128, newBls12381G1): never inside words like "abn128" or "blstring".
    const bnHit = /\b(?:alt_?)?bn(?:254|256|128)(?![0-9])/i.test(line) || /[a-z](?:Bn|BN)(?:254|256|128)(?![0-9])/.test(line);
    const blsWord = line.match(/\b(bls12[-_]?3(?:81|77)|kzg|blst(?![a-z]))/i) ?? line.match(/[a-z]((?:Bls|BLS)12[-_]?3(?:81|77))/);
    if (!bnHit && !blsWord) return null;
    const bn = bnHit;
    const curve = bn ? "BN254" : /377/.test(blsWord?.[1] ?? "") ? "BLS12-377" : "BLS12-381";
    return {
      ruleId: "code-pairing-curve",
      severity: "medium",
      title: `Pairing-friendly curve (${curve})`,
      detail: `Pairing-based cryptography (BLS signatures, KZG commitments, most zk-SNARKs) is broken by a large quantum computer.${
        bn ? " BN254 also offers only about 100-bit classical security since improved number field sieve attacks." : ""
      }`,
      suggestion:
        "Inventory where it secures consensus, proofs or data commitments, and track post-quantum alternatives such as hash-based signatures and hash-based (STARK-style) proofs and commitments.",
      algorithm: bn ? "ec-bn254" : curve === "BLS12-377" ? "ec-bls12-377" : "ec-bls12-381",
      category: "signature",
    };
  },
  (line) =>
    /\b(secp192r1|secp224r1|P-?192|P-?224|prime192v1)\b/i.test(line)
      ? {
          ruleId: "code-weak-curve",
          severity: "high",
          title: "Elliptic curve below 256 bits",
          detail: "Curves under 256 bits do not provide modern classical security.",
          suggestion: "Use P-384 (the NSA advisory also flags EdDSA), and plan hybrid or ML-KEM / ML-DSA.",
          algorithm: "ec-p224",
          category: "signature",
        }
      : null,
  (line) =>
    /\b(secp384r1|secp521r1|P-?384|P-?521|elliptic\.P(384|521))\b/i.test(line) || JWT_ALG.ES384_512.test(line)
      ? {
          ruleId: "code-ec-quantum",
          severity: "info",
          title: "NIST P-384 / P-521 curve",
          detail: "Approved for CNSA today, but elliptic-curve cryptography is broken by a large quantum computer.",
          suggestion: "Inventory this use and plan a hybrid or ML-KEM / ML-DSA replacement.",
          algorithm: /384|ES384/.test(line) ? "ec-p384" : "ec-p521",
          category: "signature",
        }
      : null,

  // Classic Diffie-Hellman.
  (line) => {
    if (!/(DH_generate_parameters|DH_new|createDiffieHellman|DiffieHellman|dh\.generate_parameters|DHParameterSpec|\bmodp\d*\b|\bgroup14\b|(?<![A-Za-z])dhparam)/i.test(line)) {
      return null;
    }
    const bits = bitsIn(line);
    const weak = bits > 0 && bits < 2048;
    return {
      ruleId: weak ? "code-dh-weak" : "code-dh-quantum",
      severity: weak ? "high" : "medium",
      title: bits ? `Finite-field Diffie-Hellman (${bits}-bit)` : "Finite-field Diffie-Hellman",
      detail: weak
        ? "DH groups under 2048 bits can be broken today (see Logjam)."
        : "Finite-field DH is broken by a large quantum computer.",
      suggestion: "Move to a hybrid X25519MLKEM768 or ML-KEM key exchange where supported, with ECDH on P-384 as a bridge.",
      algorithm: bits ? `dh-${bits}` : "dh",
      category: "key-exchange",
    };
  },

  // Weak hashes, ciphers and protocol versions.
  (line) =>
    /(hashlib\.md5|createHash\(\s*['"]md5|getInstance\(\s*["']MD5|md5\.(New|Sum)|MD5_Init|EVP_md5|openssl\s+md5)/i.test(line)
      ? {
          ruleId: "code-weak-hash",
          severity: "medium",
          title: "MD5 hash",
          detail: "MD5 is broken for any security use. Ignore this if it is a non-security checksum.",
          suggestion: "Use SHA-384 or SHA-512 for security-relevant hashing.",
          algorithm: "md5",
          category: "hash",
        }
      : null,
  (line) =>
    /(hashlib\.sha1|createHash\(\s*['"]sha-?1['"]|getInstance\(\s*["']SHA-?1["']|sha1\.(New|Sum)|SHA1_Init|EVP_sha1|openssl\s+sha1)/i.test(line)
      ? {
          ruleId: "code-weak-hash",
          severity: "medium",
          title: "SHA-1 hash",
          detail: "SHA-1 is collision-broken, and CNSA requires SHA-384 or stronger. Ignore this if it is a non-security checksum.",
          suggestion: "Use SHA-384 or SHA-512 for security-relevant hashing.",
          algorithm: "sha1",
          category: "hash",
        }
      : null,
  (line) => {
    // Includes Go's crypto/des and crypto/rc4 (des.NewTripleDESCipher, rc4.NewCipher).
    const m = line.match(/(DESede|des-ede3|TripleDES|\b3DES\b|\bDES3\b|\bRC4\b|ARCFOUR|\bDES\.new\b|\bdes\.NewCipher\b|\brc4\.NewCipher\b|createCipher(?:iv)?\(\s*['"](?:des|rc4))/i);
    if (!m) return null;
    const rc4 = /rc4|arcfour/i.test(m[0]);
    return {
      ruleId: "code-weak-cipher",
      severity: "high",
      title: rc4 ? "RC4 cipher" : "DES / 3DES cipher",
      detail: rc4 ? "RC4 is broken." : "DES and 3DES are deprecated and vulnerable to practical attacks.",
      suggestion: "Use AES-256-GCM or ChaCha20-Poly1305.",
      algorithm: rc4 ? "rc4" : "des",
      category: "symmetric",
    };
  },
  (line) =>
    /(aes[-_]?128|AES_128)/i.test(line)
      ? {
          ruleId: "code-aes128",
          severity: "info",
          title: "AES-128",
          detail: "CNSA 2.0 requires AES-256 because Grover's algorithm halves symmetric key strength.",
          suggestion: "Use AES-256 for data that must stay confidential for many years.",
          algorithm: "aes-128",
          category: "symmetric",
        }
      : null,
  (line) =>
    /(PROTOCOL_(SSLv2|SSLv3|TLSv1|TLSv1_1)\b|ssl\.TLSVersion\.(TLSv1|TLSv1_1)\b|TLSv1_method|SSLv23_method|tls\.VersionTLS1[01]\b|VersionSSL30|minVersion\s*[:=]\s*['"]TLSv1(\.1)?['"]|\bTLSv1\.[01]\b)/.test(line)
      ? {
          ruleId: "code-legacy-tls",
          severity: "high",
          title: "Legacy TLS version allowed",
          detail: "SSLv3, TLS 1.0 and TLS 1.1 are deprecated, and TLS 1.3 is required for post-quantum key exchange.",
          suggestion: "Set the minimum version to TLS 1.2 and prefer TLS 1.3.",
          algorithm: "tls-legacy",
          category: "protocol",
        }
      : null,
];

/**
 * Post-quantum algorithms and liboqs APIs. Not the bare token "oqs", which matches the project name in
 * every liboqs file. Not checked in YAML, where it is CI configuration rather than crypto in use.
 */
const PQ_PATTERN = /(ml[-_]?kem|ml[-_]?dsa|mlkem|mldsa|kyber|dilithium|sphincs|slh[-_]?dsa|sntrup761|falcon[-_]?(512|1024)|fn[-_]?dsa|\bOQS_(KEM|SIG)|oqs\.(KeyEncapsulation|Signature)|liboqs)/i;
const NO_PQ_CHECK = new Set([".yml", ".yaml"]);

/** Findings reported once per file, with a line count, because one use is spread over many lines. */
const ONCE_PER_FILE = new Set(["code-aes128", "code-secp256k1", "code-pairing-curve", "code-x25519", "code-eddsa", "code-jwt-rsa"]);

function isComment(trimmed: string, hashComments: boolean): boolean {
  return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*") || (hashComments && trimmed.startsWith("#"));
}

export function scanCode(filename: string, content: string): CodeFinding[] {
  const dot = filename.lastIndexOf(".");
  const hashComments = HASH_COMMENT.has(dot === -1 ? "" : filename.slice(dot).toLowerCase()) || CODE_NAMES.has(filename.toLowerCase());
  // "rsa" as a token (RSA, rsa.GenerateKey, RSA_new, "RSA"), not inside words like "conversation".
  const ctx: Context = { rsa: /\b(RSA|Rsa)|\brsa(?![a-z])/.test(content), dh: /diffie|\bdh\b|(?<![A-Za-z])dhparam/i.test(content) };

  const out: CodeFinding[] = [];
  const seen = new Set<string>();
  const ext = dot === -1 ? "" : filename.slice(dot).toLowerCase();
  let sawPq = NO_PQ_CHECK.has(ext);
  const perFile = new Map<string, { finding: CodeFinding; lines: number }>();

  // Multi-line comments and Python docstrings are prose ("TLS support for 3DES"), not code. A block only
  // starts when the comment opens a line, so a string such as "src/**/*.ts" never switches scanning off.
  const python = ext === ".py";
  let blockEnd: string | null = null;

  content.split(/\r?\n/).forEach((raw, index) => {
    const text = raw.trim();
    if (blockEnd) {
      if (text.includes(blockEnd)) blockEnd = null;
      return;
    }
    if (!hashComments && text.startsWith("/*")) {
      if (!text.slice(2).includes("*/")) blockEnd = "*/";
      return;
    }
    if (python && (text.startsWith('"""') || text.startsWith("'''"))) {
      const quote = text.slice(0, 3);
      if (!text.slice(3).includes(quote)) blockEnd = quote;
      return;
    }
    if (!text || text.length > 400 || isComment(text, hashComments)) return;

    const hits: Hit[] = [];
    for (const rule of RULES) {
      const hit = rule(text, ctx);
      if (hit) hits.push(hit);
    }
    if (!sawPq && PQ_PATTERN.test(text)) {
      sawPq = true;
      hits.push({
        ruleId: "code-pq-present",
        severity: "info",
        title: "Post-quantum algorithm in use",
        detail: "This file references ML-KEM, ML-DSA or a similar post-quantum algorithm.",
        suggestion: "Make sure it runs hybrid with a classical algorithm until your compliance regime allows pure PQC.",
        algorithm: "mlkem",
        category: "post-quantum",
      });
    }

    for (const hit of hits) {
      const key = `${hit.ruleId}:${index}`;
      if (seen.has(key)) continue;
      seen.add(key);
      // Keyed by algorithm too, so a file using both BN254 and BLS12-381 reports each once.
      const onceKey = `${hit.ruleId}:${hit.algorithm}`;
      const once = ONCE_PER_FILE.has(hit.ruleId) ? perFile.get(onceKey) : undefined;
      if (once) {
        once.lines++;
        continue;
      }
      const finding = { ...hit, line: index + 1, text };
      if (ONCE_PER_FILE.has(hit.ruleId)) perFile.set(onceKey, { finding, lines: 1 });
      out.push(finding);
    }
  });
  // X25519 next to a post-quantum KEM in the same file is a hybrid, the recommended setup, so it is inventory.
  const x25519 = perFile.get("code-x25519:x25519")?.finding;
  if (x25519 && PQ_PATTERN.test(content)) {
    x25519.severity = "info";
    x25519.title = "X25519 key exchange (hybrid with post-quantum)";
    x25519.detail = `${x25519.detail} This file also uses a post-quantum algorithm, so it is likely a hybrid, which is the recommended setup.`;
  }
  for (const { finding, lines } of perFile.values()) {
    if (lines > 1) finding.detail = `${finding.detail} Found on ${lines} lines in this file; the first is shown.`;
  }
  return out;
}
