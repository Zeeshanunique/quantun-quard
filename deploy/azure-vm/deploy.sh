#!/usr/bin/env bash
# Ship the working tree (tracked and new files, never gitignored ones such as .env.local)
# to the VM, build it there, switch the release symlink and restart the service.
# Usage: deploy/azure-vm/deploy.sh <user@host> [ssh key]
set -euo pipefail
HOST=${1:?usage: deploy.sh user@host [ssh-key]}
KEY=${2:-$HOME/.ssh/quantum_guard_azure}
SSH=(ssh -i "$KEY" "$HOST")
cd "$(git rev-parse --show-toplevel)"

REV=$(git rev-parse --short HEAD)$([ -z "$(git status --porcelain)" ] || echo "-dirty")

git ls-files -z --cached --others --exclude-standard -- . ':!.claude' |
  COPYFILE_DISABLE=1 tar --no-xattrs --no-mac-metadata --null -T - -czf - | "${SSH[@]}" "cat > /tmp/qg.tgz"
"${SSH[@]}" "REV=$REV bash -s" <<'REMOTE'
set -euo pipefail
NEW=/opt/quantum-guard/releases/$REV-$(date +%s)
sudo install -d -o quantumguard -g quantumguard /opt/quantum-guard/releases "$NEW"
sudo -u quantumguard tar -xzf /tmp/qg.tgz -C "$NEW" && rm /tmp/qg.tgz
# The app's home is private to its user, so build as that user.
sudo -u quantumguard -H bash -c "cd '$NEW' && npm ci --no-audit --no-fund --loglevel=error && npx next build"
sudo ln -sfn "$NEW" /opt/quantum-guard/app
# Globs run under sudo: this login cannot list the app user's folders.
sudo sh -c "install -m 644 '$NEW'/deploy/azure-vm/quantum-guard*.service '$NEW'/deploy/azure-vm/quantum-guard-monitor.timer /etc/systemd/system/"
sudo systemctl daemon-reload
sudo systemctl enable --now quantum-guard-monitor.timer >/dev/null
sudo systemctl restart quantum-guard
# Keep the three newest releases.
sudo sh -c "ls -1dt /opt/quantum-guard/releases/* | tail -n +4 | xargs -r rm -rf"
sleep 3 && curl -fsS -o /dev/null -w "app responded %{http_code}\n" http://127.0.0.1:3000/
REMOTE
