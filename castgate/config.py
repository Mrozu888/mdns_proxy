"""Loads and validates /etc/castgate/config.toml."""

import ipaddress
import tomllib
from dataclasses import dataclass, field

DEFAULT_PATH = "/etc/castgate/config.toml"


class ConfigError(Exception):
    pass


@dataclass
class Config:
    guest_interface: str
    cast_interface: str
    vip_first: ipaddress.IPv4Address
    vip_last: ipaddress.IPv4Address
    portal_url: str = ""
    portal_port: int = 80
    admin_port: int = 8080
    admin_allow: list = field(default_factory=list)
    session_hours: float = 24
    code_length: int = 6
    stop_playback: bool = True
    scan: bool = True
    tcp_ports: list = field(default_factory=lambda: ["8008-8009", "8443"])
    udp_ports: list = field(default_factory=lambda: ["32768-61000"])
    state_dir: str = "/var/lib/castgate"

    def vips(self):
        for n in range(int(self.vip_first), int(self.vip_last) + 1):
            yield str(ipaddress.IPv4Address(n))

    def in_pool(self, ip):
        return self.vip_first <= ipaddress.IPv4Address(ip) <= self.vip_last


def _ports(values, name):
    out = []
    for value in values:
        parts = str(value).split("-")
        if len(parts) > 2 or not all(p.isdigit() and 0 < int(p) < 65536 for p in parts):
            raise ConfigError(f"[cast] {name}: niepoprawny port '{value}'")
        out.append("-".join(parts))
    if not out:
        raise ConfigError(f"[cast] {name}: lista nie może być pusta")
    return out


def _interface(value):
    if not value or len(value) > 15 or not all(c.isalnum() or c in "._-@" for c in value):
        raise ConfigError(f"[network] niepoprawna nazwa interfejsu '{value}'")
    return value


def parse(data):
    net = data.get("network", {})
    portal = data.get("portal", {})
    admin = data.get("admin", {})
    sessions = data.get("sessions", {})
    cast = data.get("cast", {})
    discovery = data.get("discovery", {})
    try:
        first, _, last = net["vip_pool"].partition("-")
        cfg = Config(
            guest_interface=_interface(net["guest_interface"]),
            cast_interface=_interface(net["cast_interface"]),
            vip_first=ipaddress.IPv4Address(first.strip()),
            vip_last=ipaddress.IPv4Address((last or first).strip()),
        )
        cfg.admin_allow = [ipaddress.IPv4Network(n, strict=False) for n in admin.get("allow", [])]
        cfg.portal_url = str(portal.get("url", "")).rstrip("/")
        cfg.portal_port = int(portal.get("port", cfg.portal_port))
        cfg.admin_port = int(admin.get("port", cfg.admin_port))
        cfg.session_hours = float(sessions.get("hours", cfg.session_hours))
        cfg.code_length = int(sessions.get("code_length", cfg.code_length))
        cfg.stop_playback = bool(sessions.get("stop_playback", cfg.stop_playback))
        cfg.scan = bool(discovery.get("scan", cfg.scan))
    except KeyError as e:
        raise ConfigError(f"brakuje ustawienia [network] {e.args[0]}") from None
    except ValueError as e:
        raise ConfigError(str(e)) from None
    cfg.tcp_ports = _ports(cast.get("tcp_ports", cfg.tcp_ports), "tcp_ports")
    cfg.udp_ports = _ports(cast.get("udp_ports", cfg.udp_ports), "udp_ports")
    if cfg.guest_interface == cfg.cast_interface:
        raise ConfigError("guest_interface i cast_interface muszą być różne")
    if cfg.vip_last < cfg.vip_first:
        raise ConfigError("vip_pool: koniec zakresu jest przed początkiem")
    if int(cfg.vip_last) - int(cfg.vip_first) >= 1024:
        raise ConfigError("vip_pool: maksymalnie 1024 adresy")
    if not 4 <= cfg.code_length <= 12:
        raise ConfigError("code_length musi być w zakresie 4-12")
    if cfg.session_hours <= 0:
        raise ConfigError("sessions.hours musi być większe od 0")
    if cfg.portal_port == cfg.admin_port:
        raise ConfigError("portal i panel admina muszą mieć różne porty")
    return cfg


def load(path=DEFAULT_PATH):
    try:
        with open(path, "rb") as f:
            return parse(tomllib.load(f))
    except OSError as e:
        raise ConfigError(f"nie mogę odczytać {path}: {e.strerror}") from None
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"błąd składni w {path}: {e}") from None
