# Deploying to an Azure VM

Runs QuantumGuard on one Ubuntu 24.04 VM: Next.js under systemd, Caddy in front for HTTPS, and a systemd
timer in place of Vercel Cron. The server's own TLS uses what the app recommends: TLS 1.3 with the hybrid
`X25519MLKEM768` key exchange and a P-384 certificate, so scanning the site reports no findings.

| File | Purpose |
| --- | --- |
| `deploy.sh` | Ships the working tree (never gitignored files such as `.env.local`), builds on the VM, switches the release and restarts |
| `quantum-guard.service` | Runs `next start` on `127.0.0.1:3000` as the `quantumguard` user |
| `quantum-guard-monitor.service` / `.timer` | Calls `/api/cron/monitor` with `CRON_SECRET` daily at 06:00 UTC |
| `Caddyfile` | HTTPS with automatic Let's Encrypt certificates; replace `{$QG_DOMAIN}` with your domain |

## Redeploy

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
3. Copy `Caddyfile` to `/etc/caddy/Caddyfile` with your domain filled in, then `sudo systemctl reload caddy`.
4. Allow inbound 80 and 443 (TCP and UDP for HTTP/3), and SSH only from your own address.
5. Run `deploy.sh`.

## Operations

- Logs: `journalctl -u quantum-guard -f`, `journalctl -u caddy -f`
- Monitoring token for the Monitoring tab: `sudo grep MONITOR_TOKEN /etc/quantum-guard/env`
- Monitoring data: `/var/lib/quantum-guard/monitor.json`. Back it up, since it is the only copy.
- After editing the env file: `sudo systemctl restart quantum-guard`
