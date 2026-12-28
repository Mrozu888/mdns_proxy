#!/usr/bin/env bash
# Instalacja i aktualizacja CastGate na Debianie 12 i 13.
# Bez pytań: GUEST_IF=ens18 CAST_IF=ens19 VIP_POOL=10.0.10.200-10.0.10.239 ./install.sh
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG=/etc/castgate/config.toml

die() { echo "BŁĄD: $*" >&2; exit 1; }
say() { echo; echo "==> $*"; }

[ "$(id -u)" -eq 0 ] || die "uruchom przez sudo albo jako root: sudo ./install.sh"
command -v apt-get >/dev/null || die "instalator obsługuje tylko Debiana"

ask() { # ask ZMIENNA "pytanie" "wartość domyślna"
    local current="${!1:-}" answer=""
    if [ -z "$current" ]; then
        [ -t 0 ] || die "brak terminala, ustaw zmienną $1"
        read -r -p "$2${3:+ [$3]}: " answer
        current="${answer:-${3:-}}"
    fi
    [ -n "$current" ] || die "wartość jest wymagana: $2"
    printf -v "$1" '%s' "$current"
}

ssh_client_ip() { # sudo usuwa SSH_CLIENT, więc szukamy go w procesach nadrzędnych
    local pid=$$ value
    while [ "${pid:-0}" -gt 1 ]; do
        value="$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | sed -n 's/^SSH_CLIENT=\([0-9.]*\) .*/\1/p')"
        [ -z "$value" ] || { echo "$value"; return; }
        pid="$(awk '/^PPid:/ {print $2}' "/proc/$pid/status")"
    done
}

say "Instaluję pakiety"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3 python3-aiohttp python3-jinja2 \
    python3-dnslib python3-segno nftables iproute2 iputils-arping >/dev/null

python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "potrzebny jest Debian 12 lub nowszy"

if [ ! -f "$CONFIG" ]; then
    say "Konfiguracja sieci. Interfejsy tego serwera:"
    ip -br -4 addr | grep -v '^lo ' || true
    echo
    ask GUEST_IF "Interfejs w VLAN-ie gości (telefony)"
    ask CAST_IF "Interfejs w VLAN-ie Chromecastów"
    for i in "$GUEST_IF" "$CAST_IF"; do
        ip -4 -o addr show dev "$i" 2>/dev/null | grep -q inet || die "interfejs $i nie istnieje lub nie ma adresu IPv4"
    done
    DEFAULT_POOL="$(ip -4 -o addr show dev "$GUEST_IF" | awk '{print $4; exit}' | python3 -c '
import ipaddress, sys
net = ipaddress.ip_interface(sys.stdin.read().strip()).network
end = int(net.broadcast_address)
print(f"{ipaddress.ip_address(end - 55)}-{ipaddress.ip_address(end - 16)}" if net.num_addresses >= 128 else "")')"
    echo
    echo "Podaj wolny zakres adresów w sieci gości, po jednym na Chromecast."
    echo "Zakres musi być wyłączony z puli DHCP na routerze."
    ask VIP_POOL "Zakres" "$DEFAULT_POOL"

    # Bez tego osoba instalująca z sieci gości nie weszłaby do panelu.
    ADMIN_IP="$(ssh_client_ip)"
    ALLOW="${ADMIN_IP:+\"$ADMIN_IP/32\"}"

    install -d -m 755 /etc/castgate
    sed -e "s|^guest_interface = .*|guest_interface = \"$GUEST_IF\"|" \
        -e "s|^cast_interface = .*|cast_interface = \"$CAST_IF\"|" \
        -e "s|^vip_pool = .*|vip_pool = \"$VIP_POOL\"|" \
        -e "s|^allow = .*|allow = [$ALLOW]|" \
        "$SRC/config.example.toml" > "$CONFIG.new"
    (cd "$SRC" && python3 -B -c 'import sys; from castgate import config; config.load(sys.argv[1])' "$CONFIG.new") \
        || { rm -f "$CONFIG.new"; die "konfiguracja jest niepoprawna"; }
    mv "$CONFIG.new" "$CONFIG"
else
    say "Zostawiam istniejącą konfigurację $CONFIG"
fi

say "Instaluję usługę"
id castgate >/dev/null 2>&1 || useradd --system --user-group --no-create-home \
    --home-dir /var/lib/castgate --shell /usr/sbin/nologin castgate
install -d -o castgate -g castgate -m 750 /var/lib/castgate
rm -rf /opt/castgate
install -d -m 755 /opt/castgate
cp -r "$SRC/castgate" /opt/castgate/
rm -rf /opt/castgate/castgate/__pycache__
chown -R root:root /opt/castgate
chmod -R u=rwX,go=rX /opt/castgate
python3 -m compileall -q /opt/castgate/castgate
printf '#!/bin/sh\nPYTHONPATH=/opt/castgate exec /usr/bin/python3 -B -m castgate "$@"\n' > /usr/local/bin/castgate
chmod 755 /usr/local/bin/castgate
install -m 644 "$SRC/castgate.service" /etc/systemd/system/castgate.service

PASSWORD=""
if [ ! -f /var/lib/castgate/admin.hash ]; then
    PASSWORD="${ADMIN_PASSWORD:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(12))')}"
    printf '%s\n' "$PASSWORD" | castgate passwd >/dev/null
fi

systemctl daemon-reload
systemctl enable -q castgate
systemctl restart castgate

say "Czekam na wykrycie Chromecastów"
for _ in $(seq 10); do
    sleep 1
    castgate doctor >/dev/null 2>&1 && break
done
castgate doctor || true

IP="$(ip -4 -o addr show dev "$(sed -n 's/^guest_interface = "\(.*\)"/\1/p' "$CONFIG")" | awk '{sub("/.*", "", $4); print $4; exit}')"
say "Gotowe"
echo "Portal dla gości: http://$IP"
echo "Panel admina:     http://$IP:$(sed -n '/^\[admin\]/,/^\[sessions\]/s/^port = //p' "$CONFIG")"
[ -z "$PASSWORD" ] || [ -n "${ADMIN_PASSWORD:-}" ] || echo "Hasło do panelu:  $PASSWORD   (zapisz je, nie pokaże się ponownie)"
