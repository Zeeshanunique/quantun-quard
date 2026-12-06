#!/usr/bin/env bash
# Manual deploy from your machine. Pushes to main deploy automatically (see README); use this for the
# first install, and whenever the systemd units or release.sh change, since CD does not install those.
# Ships the working tree (tracked and new files, never gitignored ones such as .env.local).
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
STAGE=$(mktemp -d)
tar -xzf /tmp/qg.tgz -C "$STAGE" deploy/azure-vm
sudo install -o root -g root -m 755 "$STAGE/deploy/azure-vm/release.sh" /usr/local/sbin/quantum-guard-release
sudo install -m 644 "$STAGE"/deploy/azure-vm/quantum-guard*.service "$STAGE/deploy/azure-vm/quantum-guard-monitor.timer" /etc/systemd/system/
rm -rf "$STAGE"
sudo systemctl daemon-reload
sudo systemctl enable --now quantum-guard-monitor.timer >/dev/null
sudo /usr/local/sbin/quantum-guard-release /tmp/qg.tgz "$REV"
rm -f /tmp/qg.tgz
REMOTE
