#!/usr/bin/env bash
# Installed root-owned at /usr/local/sbin/quantum-guard-release. The CD runner may run only this
# script with sudo, so it takes a source tarball and nothing else: it builds as the app user,
# switches the live release, and rolls back if the new release does not answer.
# Usage: quantum-guard-release <source.tar.gz> <revision>
set -euo pipefail

TGZ=${1:?usage: quantum-guard-release <source.tar.gz> <revision>}
REV=${2:?revision required}
[[ $REV =~ ^[A-Za-z0-9._-]{1,40}$ ]] || { echo "Invalid revision: $REV" >&2; exit 2; }
[[ -f $TGZ ]] || { echo "No such file: $TGZ" >&2; exit 2; }

APP_USER=quantumguard
RELEASES=/opt/quantum-guard/releases
LIVE=/opt/quantum-guard/app
NEW=$RELEASES/$REV-$(date +%s)
PREVIOUS=$(readlink -f "$LIVE" || true)

install -d -o "$APP_USER" -g "$APP_USER" "$RELEASES" "$NEW"
tar -xzf "$TGZ" -C "$NEW" --no-same-owner --no-same-permissions
chown -R "$APP_USER:$APP_USER" "$NEW"

echo "Building $REV"
sudo -u "$APP_USER" -H bash -c "cd '$NEW' && npm ci --no-audit --no-fund --loglevel=error && npx next build" \
  > "$NEW/.build.log" 2>&1 || { tail -40 "$NEW/.build.log" >&2; rm -rf "$NEW"; exit 1; }

ln -sfn "$NEW" "$LIVE"
systemctl restart quantum-guard

healthy() {
  for _ in $(seq 1 30); do
    curl -fs -o /dev/null --max-time 5 http://127.0.0.1:3000/ && return 0
    sleep 2
  done
  return 1
}
if ! healthy; then
  echo "Release $REV did not respond; rolling back to ${PREVIOUS:-nothing}" >&2
  journalctl -u quantum-guard -n 30 --no-pager >&2 || true
  if [[ -n $PREVIOUS && -d $PREVIOUS ]]; then
    ln -sfn "$PREVIOUS" "$LIVE"
    systemctl restart quantum-guard
  fi
  exit 1
fi
echo "Release $REV is live"

# Caddy config ships with the app. Validate first so a bad edit never takes the site down.
SRC=$NEW/deploy/azure-vm
if ! cmp -s "$SRC/Caddyfile" /etc/caddy/Caddyfile; then
  caddy validate --adapter caddyfile --config "$SRC/Caddyfile" >/dev/null 2>&1 ||
    { echo "Caddyfile is invalid; keeping the current one" >&2; exit 1; }
  install -m 644 "$SRC/Caddyfile" /etc/caddy/Caddyfile
  systemctl reload caddy
  echo "Caddy config updated"
fi

# Units and this script run as root, so changes to them are installed by hand (deploy.sh), not by CD.
for f in quantum-guard.service quantum-guard-monitor.service quantum-guard-monitor.timer; do
  cmp -s "$SRC/$f" "/etc/systemd/system/$f" || echo "::warning::$f changed; run deploy/azure-vm/deploy.sh to install it"
done
cmp -s "$SRC/release.sh" /usr/local/sbin/quantum-guard-release ||
  echo "::warning::release.sh changed; run deploy/azure-vm/deploy.sh to install it"

ls -1dt "$RELEASES"/* | tail -n +4 | xargs -r rm -rf
