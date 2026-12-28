#!/usr/bin/env bash
# Usuwa CastGate. Dane i konfiguracja zostają, chyba że podasz --purge.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Uruchom przez sudo." >&2; exit 1; }

systemctl disable --now castgate 2>/dev/null || true
nft delete table ip castgate 2>/dev/null || true
sysctl -q -w net.ipv4.ip_forward=0
rm -rf /opt/castgate /usr/local/bin/castgate /etc/systemd/system/castgate.service
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then
    rm -rf /etc/castgate /var/lib/castgate
    userdel castgate 2>/dev/null || true
fi
echo "Usunięto. Wirtualne adresy na interfejsie gości znikną po restarcie serwera."
