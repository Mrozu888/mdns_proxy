ARG DEBIAN=13
FROM debian:${DEBIAN}
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    systemd systemd-sysv iproute2 iputils-ping curl openssl procps ca-certificates >/dev/null
# Tylko pobrane, żeby test był szybszy. Instaluje je install.sh.
RUN apt-get install -y -qq --no-install-recommends -d python3 python3-aiohttp python3-jinja2 \
    python3-dnslib python3-segno nftables iputils-arping >/dev/null
RUN systemctl mask systemd-networkd systemd-resolved systemd-logind getty.target console-getty.service
CMD ["/sbin/init"]
