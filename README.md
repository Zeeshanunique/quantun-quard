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

## QuantaBot

QuantaBot is a GitHub App that fixes what is safe to fix and opens a pull request. Nobody pastes a token: people sign in with GitHub, and QuantaBot also runs by itself.

- **What it changes:** TLS versions and key exchange groups in nginx, Apache and HAProxy configs: legacy TLS 1.0/1.1 off, TLS 1.3 on, and the hybrid group `X25519MLKEM768` first. Each edit keeps the file's indentation, line endings and trailing comments.
- **What it leaves to a person:** everything else, including `sshd_config`, Terraform, certificates and source code. The pull request lists these, plus a "Before merging" checklist (OpenSSL 3.5 or newer, run `nginx -t`, the cost of dropping TLS 1.0/1.1).
- **How it stays safe:** it re-scans each patched file and keeps a change only if it removes its findings and adds none. It ignores test, example and third-party folders. It writes one commit to its own branch `quantaguard/pqc-fixes`, never to your default branch, and refuses to overwrite that branch if someone else has committed to it. Its token covers one repository and expires within an hour.

### How people use it

1. **Sign in with GitHub** (Repository tab). The App's own login, so there is no token to paste. The session is one encrypted, HttpOnly cookie that lasts 7 hours.
2. **Pick a repository** from the list of repositories where QuantaBot is installed and you can push, private ones included. Scans of those use the App's read-only access, not a pasted token.
3. **Press "Fix with QuantaBot"**, or do nothing: QuantaBot checks a repository by itself when the App is installed on it (or the repository is added), and when someone pushes a web-server config change to its default branch. It opens a pull request, or updates the one it already has.

Only a person with push access to a repository can trigger a run from the site, and webhooks are accepted only with GitHub's signature.

### Set up the GitHub App

[Create the App](https://github.com/settings/apps/new?name=QuantumGuard%20Bot&description=Opens%20pull%20requests%20with%20safe%20post-quantum%20TLS%20config%20fixes&url=https%3A%2F%2Fsec.quanta.co.in&public=true&callback_urls%5B%5D=https%3A%2F%2Fsec.quanta.co.in%2Fapi%2Fauth%2Fgithub%2Fcallback&webhook_active=true&webhook_url=https%3A%2F%2Fsec.quanta.co.in%2Fapi%2Fquantabot%2Fwebhook&events%5B%5D=push&contents=write&pull_requests=write&metadata=read) (the link fills in the settings), or check an existing App's settings page against this list:

| Setting | Value |
| --- | --- |
| Callback URL | `https://<your site>/api/auth/github/callback` |
| Expire user authorization tokens | On |
| Webhook | Active, URL `https://<your site>/api/quantabot/webhook`, and a secret you generate |
| Repository permissions | Contents: read and write, Pull requests: read and write, Metadata: read |
| Subscribe to events | Push (installation events are always sent) |
| Where can this App be installed | Any account, for use by others (only your account while testing) |

Then generate a **client secret** and a **private key** (a `.pem`), and set the variables in the table below. QuantaBot turns on once `QUANTABOT_APP_ID`, `QUANTABOT_PRIVATE_KEY_FILE` and the sign-in variables are set; the webhook also needs `QUANTABOT_WEBHOOK_SECRET`.

## Tests

```bash
npm test
```

Covers the fix planner and a full QuantaBot run against a stubbed GitHub API.

## Configuration

| Variable | Purpose |
| --- | --- |
| `GEMINI_API_KEY` | Chat assistant. Optional `AI_MODEL` overrides the default `gemini-3.5-flash-lite` |
| `GITHUB_TOKEN` | Optional. Public-repository scans use it instead of GitHub's 60 requests/hour anonymous limit. Use a fine-grained token with public read-only access; it is never used for private repositories |
| `MONITOR_TOKEN` | Turns on monitoring and is the token you enter in the Monitoring tab |
| `CRON_SECRET` | Authenticates the scheduled run (`vercel.json` runs it daily at 06:00 UTC) |
| `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` | Monitoring storage on Vercel. Locally a file under `.data/` is used |
| `QUANTABOT_APP_ID`, `QUANTABOT_PRIVATE_KEY_FILE` | QuantaBot's GitHub App: its ID and the path to its private key (`.pem`) |
| `QUANTABOT_CLIENT_ID`, `QUANTABOT_CLIENT_SECRET` | The App's OAuth credentials, for Sign in with GitHub |
| `QUANTABOT_SESSION_SECRET` | At least 32 random characters that encrypt the login cookie (`openssl rand -hex 32`). Changing it signs everyone out |
| `QUANTABOT_WEBHOOK_SECRET` | The webhook secret from the App's settings. Without it, QuantaBot only runs from the button |
| `QUANTABOT_SITE_URL` | This site's public URL (default `https://sec.quanta.co.in`). Used for the sign-in redirect and in pull request descriptions. Set it to `http://localhost:3000` when developing |



## Notes and limits

- **Policy is data.** Rules live in `src/lib/policy.ts` and the config, code and certificate scanners. When guidance changes, edit the rules.
- **The P-256 break is unconfirmed.** Reports that P-256 is broken have no published attack behind them. QuantumGuard treats P-256 as one rule among many and never states a break as fact.
- **Code scanning is pattern-based, not code-aware.** Strings and comments that mention an algorithm can match, and MD5 or SHA-1 findings include harmless checksums. Use `--exclude` for noisy paths.
- **TLS-inspecting networks.** If your network re-signs HTTPS, an endpoint scan sees the proxy's certificate. QuantumGuard flags chains that do not end in a publicly trusted root, but for accurate results scan from a network without inspection.
- **Chains are evaluated as served.** Browsers build their own path, so results can differ.
- **Endpoint scanning is guarded against SSRF.** Only public hosts on ports 443 and 8443 are probed.

## License

[MIT](LICENSE)
