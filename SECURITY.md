# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems.

Report privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**, or go directly to <https://github.com/Zeeshanunique/quantun-quard/security/advisories/new>.

Include what you found, how to reproduce it, and the impact you expect. This is a small project maintained on a best-effort basis, so there is no guaranteed response time, but reports are read and taken seriously.

## Supported versions

Only the latest commit on `main` is supported.

## What is in scope

- **The server-side scanners**: the endpoint probe, the GitHub repository download and the upload endpoint. Examples: bypassing the SSRF guard to reach private addresses, reading files outside an upload, or exhausting the server with a crafted archive.
- **The monitoring feature**: authentication bypass, token leakage, or the webhook being used to reach internal addresses.
- **Secrets handling**: anything that causes an API key, monitoring token, GitHub token or private key material to be logged, stored or returned.

## What is out of scope

- The files under `samples/`, which are intentionally insecure test fixtures.
- Findings that the scanner does or does not report about someone else's systems. Detection quality issues are welcome as normal issues.
- Missing rate limiting on a public deployment. Limits are per server instance by design, and the README explains how to add platform-level limits.
- Denial of service that needs a large volume of requests.

## How the app handles sensitive data

- Uploaded files and downloaded repositories are scanned in memory and not stored.
- Reports never include private key bytes, only the PEM header line.
- A GitHub token supplied for a private repository is used for that single download and is never stored or logged.
- Monitoring is off unless `MONITOR_TOKEN` is set, and the token is compared in constant time.
