# Deploying to an Azure VM

Runs QuantumGuard on one Ubuntu 24.04 VM: Next.js under systemd, Caddy in front for HTTPS, and a systemd
timer in place of Vercel Cron. The server's own TLS uses what the app recommends: TLS 1.3 with the hybrid
`X25519MLKEM768` key exchange and a P-384 certificate, so scanning the site reports no findings.

| File | Purpose |
| --- | --- |
| `release.sh` | Installed root-owned as `/usr/local/sbin/quantum-guard-release`: builds a source tarball as the app user, switches the release, rolls back if it does not answer, and updates Caddy |
| `deploy.sh` | Manual deploy from your machine: installs the units and `release.sh`, then runs it on the working tree (never gitignored files such as `.env.local`) |
| `quantum-guard.service` | Runs `next start` on `127.0.0.1:3000` as the `quantumguard` user |
| `quantum-guard-monitor.service` / `.timer` | Calls `/api/cron/monitor` with `CRON_SECRET` daily at 06:00 UTC |
| `Caddyfile` | HTTPS for `sec.quanta.co.in` with automatic Let's Encrypt certificates; the Azure hostname redirects to it. Installed and reloaded by `deploy.sh` when it changes |

## Continuous deployment

Every push to `main` deploys once the CI checks pass: the `deploy` job in `.github/workflows/ci.yml`
runs on a GitHub Actions self-hosted runner on the VM (user `ghrunner`, label `quantum-guard`). The
runner only connects out to GitHub, so no inbound port is opened for it, and its only root permission is
`sudo /usr/local/sbin/quantum-guard-release`.

CD does not install the systemd units or `release.sh` itself, since those run as root. When either
changes, the deploy job warns, and you install them with a manual deploy:

```bash
deploy/azure-vm/deploy.sh azureuser@<vm-ip>
```

Releases live in `/opt/quantum-guard/releases/`, the newest three are kept, and `/opt/quantum-guard/app`
points at the live one. To roll back, point that link at an older release and restart `quantum-guard`.

## One-time setup on a new VM

1. Install Node.js 24 (NodeSource) and Caddy (official apt repository), and create the app user:
   `sudo useradd --system --create-home --home-dir /opt/quantum-guard --shell /usr/sbin/nologin quantumguard`
2. Create `/etc/quantum-guard/env` (owner `root:quantumguard`, mode `640`) with `GEMINI_API_KEY`,
   `GITHUB_TOKEN` (optional), `MONITOR_TOKEN`, `CRON_SECRET`, `NODE_ENV=production` and
   `MONITOR_DATA_FILE=/var/lib/quantum-guard/monitor.json`.
   For QuantaBot, also copy the GitHub App's private key to `/etc/quantum-guard/quantabot.pem` (same owner and
   mode) and add `QUANTABOT_APP_ID`, `QUANTABOT_PRIVATE_KEY_FILE=/etc/quantum-guard/quantabot.pem`,
   `QUANTABOT_CLIENT_ID`, `QUANTABOT_CLIENT_SECRET`, `QUANTABOT_SESSION_SECRET` and `QUANTABOT_WEBHOOK_SECRET`
   to the env file (see the README's QuantaBot section). The site must be reachable on HTTPS for GitHub's webhook. Before relying on its pull requests, run `nginx -t`, `apachectl configtest`
   or `haproxy -c -f <file>` on a patched copy of a real config.
3. Point the domain's DNS at the VM (an `A` record to its public IP). `deploy.sh` installs the `Caddyfile`.
4. Allow inbound 80 and 443 (TCP and UDP for HTTP/3), and SSH only from your own address.
5. Run `deploy.sh`.

## Operations

- Logs: `journalctl -u quantum-guard -f`, `journalctl -u caddy -f`
- Runner: `sudo systemctl status 'actions.runner.*'`. To remove it, run `./config.sh remove` in
  `/home/ghrunner/runner` with a removal token, or delete it under the repository's Settings → Actions → Runners.
- Monitoring token for the Monitoring tab: `sudo grep MONITOR_TOKEN /etc/quantum-guard/env`
- Monitoring data: `/var/lib/quantum-guard/monitor.json`. Back it up, since it is the only copy.
- After editing the env file: `sudo systemctl restart quantum-guard`
