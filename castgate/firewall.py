"""nftables rules. The base ruleset is loaded once; later changes only touch sets,
so running streams are not disturbed.

A packet from the guest VLAN reaches a Chromecast only if its source IP, source MAC and
the virtual address it targets are together in the `sessions` set. The check runs on
every packet, before NAT, so an expired session is cut off at once. Entries also time out
inside the kernel, which keeps the limit even if this service dies.
"""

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
    chain guard {{
        type filter hook prerouting priority -150; policy accept;
        ip daddr {pool} jump to_cast
    }}
    chain to_cast {{
        iifname != "{guest}" drop
        ip saddr . ether saddr . ip daddr != @sessions drop
        tcp dport {{ {", ".join(cfg.tcp_ports)} }} accept
        udp dport {{ {", ".join(cfg.udp_ports)} }} accept
        icmp type echo-request accept
        drop
    }}
    chain nat_pre {{
        type nat hook prerouting priority -100; policy accept;
        iifname "{guest}" dnat to ip daddr map @vip_to_cast
    }}
    chain forward {{
        type filter hook forward priority 0; policy accept;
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
