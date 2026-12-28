#!/usr/bin/env bash
# Test całości w Dockerze: ./tests/e2e/run.sh [12|13]
# Instaluje CastGate na czystym Debianie i symuluje dwa VLAN-y z telefonami i Chromecastami.
set -euo pipefail
cd "$(dirname "$0")/../.."
V="${1:-13}"
NAME="castgate-e2e-$V-$$"
docker build -q --build-arg DEBIAN="$V" -t "castgate-e2e:$V" tests/e2e >/dev/null
trap 'docker rm -f "$NAME" >/dev/null 2>&1' EXIT
docker run -d --name "$NAME" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp \
    -v "$PWD":/src:ro "castgate-e2e:$V" >/dev/null
sleep 2
docker exec "$NAME" bash /src/tests/e2e/network.sh
docker exec -e GUEST_IF=guest0 -e CAST_IF=cast0 -e VIP_POOL=10.0.10.200-10.0.10.239 \
    -e ADMIN_PASSWORD=test-password -e SSH_CLIENT="10.0.10.52 1 22" "$NAME" \
    sh -c 'env -u SSH_CLIENT /src/install.sh; exit $?'
# Aktualizacja: drugie uruchomienie nie pyta o nic i zachowuje dane
docker exec "$NAME" sh -c 'md5sum /etc/castgate/config.toml /var/lib/castgate/admin.hash > /tmp/before
    /src/install.sh </dev/null >/dev/null && md5sum -c --quiet /tmp/before'
docker exec "$NAME" python3 -B /src/tests/e2e/scenario.py || {
    docker exec "$NAME" journalctl -u castgate --no-pager -n 60; exit 1; }
