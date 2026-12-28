#!/usr/bin/env bash
# VLAN 10: telefony a, b, admin oraz host zajmujący adres z puli. VLAN 20: Chromecasty cc1, cc2.
set -euo pipefail
ip netns add sw
for br in br10 br20; do ip -n sw link add $br type bridge mcast_snooping 0; ip -n sw link set $br up; done
port() { # port <ns|-> <interfejs> <bridge> <adres>
    ip link add "$2" type veth peer name "p-$2" netns sw
    ip -n sw link set "p-$2" master "$3" up
    if [ "$1" = - ]; then ip addr add "$4" dev "$2"; ip link set "$2" up; else
        ip netns add "$1"; ip link set "$2" netns "$1"
        ip -n "$1" addr add "$4" dev "$2"; ip -n "$1" link set "$2" up; ip -n "$1" link set lo up
    fi
}
port - guest0 br10 10.0.10.5/24
port - cast0 br20 10.0.20.5/24
port a pa br10 10.0.10.50/24
port b pb br10 10.0.10.51/24
port admin pc br10 10.0.10.52/24
port squat sq br10 10.0.10.200/24
port cc1 c1 br20 10.0.20.11/24
port cc2 c2 br20 10.0.20.12/24
port cc3 c3 br20 10.0.20.13/24
port cc4 c4 br20 10.0.20.14/24
port cc5 c5 br20 10.0.20.15/24
port gw gw br20 10.0.20.1/24
# Złośliwy telefon próbuje routować przez serwer prosto do Chromecastów
ip -n b route add 10.0.20.0/24 via 10.0.10.5
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/key.pem -out /tmp/cert.pem -days 1 -subj /CN=cast 2>/dev/null
cast() { # Python pojawia się dopiero po uruchomieniu install.sh
    systemd-run -q --unit "$1" bash -c "until python3 -c 'import dnslib' 2>/dev/null; do sleep 0.5; done
        exec ip netns exec $1 python3 -B /src/tests/e2e/chromecast.py $2 $3 $4 $5"
}
cast cc1 one Salon 10.0.20.11 mdns
cast cc2 two Sypialnia 10.0.20.12 mdns
cast cc3 three Taras 10.0.20.13 unicast # multicast do niego nie dociera
cast cc4 four Kuchnia 10.0.20.14 http   # zupełnie bez mDNS
cast cc5 five Garaz 10.0.20.15 silent   # tylko otwarty port 8009
