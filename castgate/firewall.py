"""nftables rules. The base ruleset is loaded once; later changes only touch sets,
so running streams are not disturbed.

A packet from the guest VLAN reaches a Chromecast only if its source IP, source MAC and
the virtual address it targets are together in the `sessions` set. The check runs on
every packet, before NAT, so an expired session is cut off at once. Entries also time out
inside the kernel, which keeps the limit even if this service dies.
"""

import json
import math
import time

from .system import run


def base_rules(cfg):
    guest, cast = cfg.guest_interface, cfg.cast_interface
    pool = f"{cfg.vip_first}-{cfg.vip_last}" if cfg.vip_first != cfg.vip_last else str(cfg.vip_first)
    return f"""
table ip castgate {{}}
delete table ip castgate
table ip castgate {{
    map vip_to_cast {{
        type ipv4_addr : ipv4_addr
    }}
    set sessions {{
        type ipv4_addr . ether_addr . ipv4_addr
        flags timeout
    }}
    set to_cast_bytes {{
        type ipv4_addr
        size 4096
        flags dynamic
    }}
    set from_cast_bytes {{
        type ipv4_addr
        size 4096
        flags dynamic
    }}
    set denied {{
        type ipv4_addr . ipv4_addr
        size 4096
        flags dynamic,timeout
        timeout 10m
    }}
    chain guard {{
        type filter hook prerouting priority -150; policy accept;
        ip daddr {pool} jump to_cast
    }}
    chain to_cast {{
        iifname != "{guest}" drop
        ip saddr . ether saddr . ip daddr != @sessions goto refuse
        tcp dport {{ {", ".join(cfg.tcp_ports)} }} accept
        udp dport {{ {", ".join(cfg.udp_ports)} }} accept
        icmp type echo-request accept
        drop
    }}
    chain refuse {{
        update @denied {{ ip saddr . ip daddr counter }}
        drop
    }}
    chain nat_pre {{
        type nat hook prerouting priority -100; policy accept;
        iifname "{guest}" dnat to ip daddr map @vip_to_cast
    }}
    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname "{guest}" oifname "{cast}" ct status dnat update @to_cast_bytes {{ ip daddr counter }}
        iifname "{cast}" oifname "{guest}" ct status dnat update @from_cast_bytes {{ ip saddr counter }}
        iifname "{guest}" oifname "{cast}" ct status dnat accept
        iifname "{cast}" oifname "{guest}" ct status dnat ct state established,related accept
        iifname {{ "{guest}", "{cast}" }} drop
    }}
    chain nat_post {{
        type nat hook postrouting priority 100; policy accept;
        oifname "{cast}" ct status dnat masquerade
    }}
}}
"""


def set_rules(devices, sessions, now=None):
    now = time.time() if now is None else now
    lines = ["flush map ip castgate vip_to_cast", "flush set ip castgate sessions"]
    if devices:
        items = ", ".join(f"{d['vip']} : {d['ip']}" for d in devices)
        lines.append(f"add element ip castgate vip_to_cast {{ {items} }}")
    live = [s for s in sessions if s["expires"] > now]
    if live:
        items = ", ".join(
            f"{s['ip']} . {s['mac']} . {s['vip']} timeout {math.ceil(s['expires'] - now)}s" for s in live
        )
        lines.append(f"add element ip castgate sessions {{ {items} }}")
    return "\n".join(lines) + "\n"


async def load_base(cfg):
    await run("nft", "-f", "-", stdin=base_rules(cfg))


async def update(devices, sessions):
    await run("nft", "-f", "-", stdin=set_rules(devices, sessions))


def parse_counters(output):
    """{key: bytes} from `nft -j list set`. Concatenated keys become tuples."""
    result = {}
    for item in json.loads(output)["nftables"]:
        for entry in item.get("set", {}).get("elem", []):
            entry = entry.get("elem", {}) if isinstance(entry, dict) else {}
            value = entry.get("val")
            if isinstance(value, dict):
                value = tuple(value.get("concat", ()))
            if value and "counter" in entry:
                result[value] = entry["counter"]["bytes"]
    return result


async def counters(name):
    _, out = await run("nft", "-j", "list", "set", "ip", "castgate", name)
    return parse_counters(out)
