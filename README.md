# QuantumGuard

[![CI](https://github.com/Zeeshanunique/quantun-quard/actions/workflows/ci.yml/badge.svg)](https://github.com/Zeeshanunique/quantun-quard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Post-quantum cryptography (PQC) readiness scanner. It finds quantum-vulnerable and weak cryptography in live TLS endpoints, server configs, source code and certificates, and gives you a prioritized "fix this first" list plus a CycloneDX 1.6 CBOM (cryptographic bill of materials).

It is built around the guidance published in late 2026: the NSA advisory on immediate PQC actions, NIST IR 8547 (RSA and ECC deprecated after 2030, disallowed after 2035), and the Chrome and Edge distrust of ECDSA P-256 CA keys in TLS chains from 2027-03-15.

## What it scans

| Surface | What it checks |
| --- | --- |
| **Live endpoints** | TLS version, hybrid key exchange (`X25519MLKEM768`), certificate chain, RSA and curve strength, P-256 CA keys in the chain |
| **Config files** | nginx, Apache, HAProxy, `sshd_config`, Terraform (AWS): legacy TLS, missing TLS 1.3, missing PQ groups, weak or P-256 key exchange |
| **Source code** | RSA key sizes, P-256 and weak curves, finite-field DH, MD5 and SHA-1, DES and RC4, AES-128, legacy TLS versions, and existing ML-KEM or ML-DSA usage (Python, JS/TS, Go, Java, C/C++, Rust, shell and more) |
| **Certificates and keys** | PEM and DER certificates, weak signatures, expired certificates, and private keys committed to a repo: key files, SSH keys (`id_rsa`), key stores (`.p12`, `.pfx`, `.jks`), and PEM or base64-encoded keys inside code, YAML, JSON and `.env` files |

Every finding includes the exact location, why it matters, and a suggested fix. Endpoint findings also include ready-to-paste snippets for nginx, Apache, HAProxy and Caddy.

## Web app

```bash
npm install
cp .env.example .env.local   # then fill in the values you need
npm run dev
```

Open http://localhost:3000. Requires Node.js 24 or newer, because the hybrid key exchange check needs OpenSSL 3.5+.

Tabs:

- **Endpoints**: scan up to 25 hosts, see the chain, get fixes, ask "what breaks if X is broken" (blast radius), export results, copy a share link.
- **Config files**: upload or paste a config. Analyzed in your browser.
- **Repository**: scan a public GitHub repository by name, or upload a folder (up to 400 files and 4 MB). Private repositories work with a fine-grained read-only token, used for one download and never stored.
- **Monitoring**: watch hosts on a schedule and get a webhook (Slack, Discord or any https endpoint) when something changes.
- **Assistant**: a chat panel backed by Gemini that can run scans and explain findings.

## CLI

```bash
npx tsx cli/scan.ts <path> [options]
# or: npm run scan -- <path> [options]
```

| Option | Meaning |
| --- | --- |
| `--hosts a.com,b.com` | Also probe live TLS endpoints |
| `--out <dir>` | Report directory (default `quantum-guard-report`) |
| `--fail-on <level>` | `critical`, `high` (default), `medium` or `none`. Exits 1 on findings at or above the level |
| `--exclude <text>` | Skip paths containing this text (repeatable) |

It writes `report.md`, `cbom.json` and `findings.json` (plus `endpoints.cbom.json` with `--hosts`). The `samples/` folder contains intentionally insecure files to try it on.

## GitHub Action

```yaml
name: PQC scan
on: [pull_request]

jobs:
  quantum-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Zeeshanunique/quantun-quard@main
        with:
          fail-on: high
          # hosts: example.com,api.example.com
          # exclude: test/,fixtures/
```

Findings appear as inline annotations on the pull request, the report goes to the job summary, and the full report is uploaded as an artifact. Outputs: `critical`, `high`, `worst`.

## Configuration

| Variable | Purpose |
| --- | --- |
| `GEMINI_API_KEY` | Chat assistant. Optional `AI_MODEL` overrides the default `gemini-3.5-flash-lite` |
| `GITHUB_TOKEN` | Optional. Public-repository scans use it instead of GitHub's 60 requests/hour anonymous limit. Use a fine-grained token with public read-only access; it is never used for private repositories |
| `MONITOR_TOKEN` | Turns on monitoring and is the token you enter in the Monitoring tab |
| `CRON_SECRET` | Authenticates the scheduled run (`vercel.json` runs it daily at 06:00 UTC) |
| `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` | Monitoring storage on Vercel. Locally a file under `.data/` is used |

## Deploying to Vercel

1. Import the repository.
2. Add the Upstash Redis integration from the Vercel Marketplace if you want monitoring.
3. Set the environment variables above.

Rate limits are kept in memory, so they apply per server instance. If the deployment is public, add Vercel firewall rate limiting and a spending cap on your Gemini key.

## Notes and limits

- **Policy is data.** Rules live in `src/lib/policy.ts` and the config, code and certificate scanners. When guidance changes, edit the rules.
- **The P-256 break is unconfirmed.** Reports that P-256 is broken have no published attack behind them. QuantumGuard treats P-256 as one rule among many and never states a break as fact.
- **Code scanning is pattern-based, not code-aware.** Strings and comments that mention an algorithm can match, and MD5 or SHA-1 findings include harmless checksums. Use `--exclude` for noisy paths.
- **TLS-inspecting networks.** If your network re-signs HTTPS, an endpoint scan sees the proxy's certificate. QuantumGuard flags chains that do not end in a publicly trusted root, but for accurate results scan from a network without inspection.
- **Chains are evaluated as served.** Browsers build their own path, so results can differ.
- **Endpoint scanning is guarded against SSRF.** Only public hosts on ports 443 and 8443 are probed.

## License

[MIT](LICENSE)
