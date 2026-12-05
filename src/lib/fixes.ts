import type { Snippet } from "./types";

const HYBRID_GROUPS = "X25519MLKEM768:X25519:secp384r1";

function verifyHybrid(host: string, port: number): Snippet {
  return {
    label: "Verify",
    language: "bash",
    code: `# Needs OpenSSL 3.5+ locally. Look for "Negotiated TLS1.3 group: X25519MLKEM768".
openssl s_client -connect ${host}:${port} -servername ${host} -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -i "negotiated tls1.3 group"`,
  };
}

function showChain(host: string, port: number): Snippet {
  return {
    label: "Verify",
    language: "bash",
    code: `# Print the key of every certificate the server sends. Ignore the first (leaf) entry for the Chrome rule.
openssl s_client -connect ${host}:${port} -servername ${host} -showcerts </dev/null 2>/dev/null |
  awk '/BEGIN CERT/{c++} {print > "/tmp/chain-" c ".pem"}'
for f in /tmp/chain-*.pem; do
  openssl x509 -in "$f" -noout -subject -text 2>/dev/null | grep -E "subject=|Public Key Algorithm|ASN1 OID|Public-Key"
done`,
  };
}

const KEY_SNIPPETS: Snippet[] = [
  {
    label: "certbot",
    language: "bash",
    code: `# ECDSA P-384 (smaller and faster) ...
certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.com
# ... or RSA 3072
certbot certonly --key-type rsa --rsa-key-size 3072 -d example.com`,
  },
  {
    label: "openssl",
    language: "bash",
    code: `# New ECDSA P-384 key and CSR
openssl ecparam -name secp384r1 -genkey -noout -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=example.com"

# Or RSA 3072
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out server.key`,
  },
];

/** Ready-to-paste fixes for a rule. `host` is only used to personalize verify commands. */
export function snippetsFor(ruleId: string, host: string, port = 443): Snippet[] {
  switch (ruleId) {
    case "pq-kex-missing":
      return [
        {
          label: "nginx",
          language: "nginx",
          code: `# Needs nginx built against OpenSSL 3.5+
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve ${HYBRID_GROUPS};`,
        },
        {
          label: "Apache",
          language: "apache",
          code: `# Needs httpd built against OpenSSL 3.5+
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups ${HYBRID_GROUPS}`,
        },
        {
          label: "HAProxy",
          language: "haproxy",
          code: `# Needs a recent HAProxy built against OpenSSL 3.5+
global
    ssl-default-bind-options ssl-min-ver TLSv1.2
    ssl-default-bind-curves X25519MLKEM768:X25519:P-384`,
        },
        {
          label: "Caddy",
          language: "caddy",
          code: `# Caddy built with Go 1.24+ already offers X25519MLKEM768 by default. To pin it:
example.com {
    tls {
        curves x25519mlkem768 x25519 secp384r1
    }
}`,
        },
        {
          label: "CDN",
          language: "text",
          code: `If a CDN terminates TLS (Cloudflare, Akamai, Azure Front Door), hybrid key exchange is usually on by default for the visitor side.
Fix the origin leg separately: enable TLS 1.3 and the groups above on your origin server.`,
        },
        verifyHybrid(host, port),
      ];

    case "tls13-missing":
      return [
        { label: "nginx", language: "nginx", code: "ssl_protocols TLSv1.2 TLSv1.3;" },
        { label: "Apache", language: "apache", code: "SSLProtocol -all +TLSv1.2 +TLSv1.3" },
        {
          label: "HAProxy",
          language: "haproxy",
          code: `global
    ssl-default-bind-options ssl-min-ver TLSv1.2
    # make sure no bind line carries "no-tlsv13"`,
        },
        {
          label: "Verify",
          language: "bash",
          code: `openssl s_client -connect ${host}:${port} -servername ${host} -tls1_3 </dev/null 2>&1 | grep -E "Protocol|Cipher"`,
        },
      ];

    case "chrome-p256-ca":
      return [
        {
          label: "certbot / ACME",
          language: "bash",
          code: `# Ask your CA for a chain with no P-256 CA key. For ACME clients that support chain selection:
certbot renew --force-renewal --preferred-chain "<ROOT COMMON NAME OF A NON-P-256 CHAIN>"
# acme.sh equivalent
acme.sh --issue -d example.com --preferred-chain "<ROOT COMMON NAME>"

# Check what chain your CA offers before switching, then confirm with the Verify tab.`,
        },
        {
          label: "CDN",
          language: "text",
          code: `If a CDN or managed platform terminates TLS, the certificate chain is controlled there.
Change the certificate or CA setting in the CDN dashboard, then re-scan this host.`,
        },
        showChain(host, port),
      ];

    case "rsa-below-3072":
    case "non-cnsa-leaf-key":
      return [...KEY_SNIPPETS, showChain(host, port)];

    default:
      return [];
  }
}
