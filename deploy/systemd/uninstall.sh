#!/usr/bin/env bash
# PlaneFS Bare-Metal Uninstaller (systemd & Alpine OpenRC)
# Preserves /var/lib/planefs and /etc/planefs by default; pass --purge to wipe data & secrets!

set -euo pipefail

PURGE=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -h|--help)
      echo "Usage: sudo $0 [--purge]"
      echo "  Stops and removes PlaneFS systemd/OpenRC services and binaries."
      echo "  Pass --purge to also delete /var/lib/planefs and /etc/planefs (DESTRUCTIVE!)."
      exit 0
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl disable --now \
    planefs-smb-sync.service \
    planefs-gateway.service \
    planefs.service \
    planefs-engine.service \
    planefs-local-bot-api.service \
    planefs-local-bot-api-gc.timer \
    planefs-local-bot-api-gc.service \
    planefs-fullstack.target 2>/dev/null || true
  rm -f /etc/systemd/system/planefs.service \
        /etc/systemd/system/planefs-engine.service \
        /etc/systemd/system/planefs-gateway.service \
        /etc/systemd/system/planefs-smb-sync.service \
        /etc/systemd/system/planefs-local-bot-api.service \
        /etc/systemd/system/planefs-local-bot-api-gc.service \
        /etc/systemd/system/planefs-local-bot-api-gc.timer \
        /etc/systemd/system/planefs-fullstack.target
  systemctl daemon-reload
elif command -v rc-service >/dev/null 2>&1; then
  for svc in planefs-smb-sync planefs-gateway planefs planefs-engine planefs-local-bot-api; do
    rc-service "$svc" stop 2>/dev/null || true
    rc-update del "$svc" default 2>/dev/null || true
    rm -f "/etc/init.d/${svc}"
  done
fi

if [[ -f /opt/planefs/LOCAL_BOT_API_MANAGED ]]; then
  rm -f /usr/local/bin/telegram-bot-api
fi

rm -f /usr/local/bin/planefs-server \
      /usr/local/bin/planefs \
      /usr/local/bin/planefs-engine \
      /usr/local/bin/planefs-gateway \
      /usr/local/bin/planefs-mount \
      /usr/local/bin/planefs-sync-smb
rm -rf /opt/planefs

if [[ "$PURGE" -eq 1 ]]; then
  echo "[planefs-uninstall] Purging /var/lib/planefs, /etc/planefs, and /var/log/planefs..."
  rm -rf /var/lib/planefs /etc/planefs /var/log/planefs /var/cache/planefs-smb
else
  echo "[planefs-uninstall] Preserved /var/lib/planefs and /etc/planefs (re-run with --purge to remove)."
fi

echo "[planefs-uninstall] Done."
