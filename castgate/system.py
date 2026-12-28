"""Thin async wrappers around ip, nft and arping."""

import asyncio
import ipaddress
import json
import os
from dataclasses import dataclass

ENV = {**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class CommandError(Exception):
    pass


async def run(*cmd, stdin=None, check=True):
    proc = await asyncio.create_subprocess_exec(
        *cmd, env=ENV,
        stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate(stdin.encode() if stdin is not None else None)
    if check and proc.returncode:
        raise CommandError(f"{' '.join(cmd)}: {err.decode().strip()}")
    return proc.returncode, out.decode()


@dataclass
class Interface:
    name: str
    mac: str
    ip: str
    network: ipaddress.IPv4Network


async def interface(name, exclude=lambda ip: False):
    """Primary IPv4 address of an interface, ignoring the virtual Chromecast addresses."""
    _, out = await run("ip", "-j", "addr", "show", "dev", name)
    data = next(d for d in json.loads(out) if d)
    for a in data["addr_info"]:
        if a["family"] == "inet" and a["prefixlen"] < 32 and not exclude(a["local"]):
            net = ipaddress.IPv4Network(f"{a['local']}/{a['prefixlen']}", strict=False)
            return Interface(name, data["address"], a["local"], net)
    raise CommandError(f"interfejs {name} nie ma adresu IPv4")


async def sync_vips(iface, wanted, in_pool):
    """Make the /32 pool addresses on the guest interface match `wanted`."""
    _, out = await run("ip", "-j", "addr", "show", "dev", iface)
    present = {
        a["local"] for d in json.loads(out) if d for a in d["addr_info"]
        if a["family"] == "inet" and a["prefixlen"] == 32 and in_pool(a["local"])
    }
    for ip in present - wanted:
        await run("ip", "addr", "del", f"{ip}/32", "dev", iface, check=False)
    for ip in wanted - present:
        await run("ip", "addr", "replace", f"{ip}/32", "dev", iface)


async def address_in_use(iface, ip):
    """ARP duplicate address detection; true if another host answers for `ip`."""
    code, _ = await run("arping", "-D", "-q", "-c", "2", "-w", "2", "-I", iface, ip, check=False)
    return code == 1


async def mac_of(iface, ip):
    """MAC of a directly connected client. None if it reached us through a router."""
    _, out = await run("ip", "-j", "neigh", "show", "to", ip, "dev", iface, check=False)
    for n in json.loads(out or "[]"):
        if n.get("lladdr") and "FAILED" not in n.get("state", []):
            return n["lladdr"].lower()
    return None


def sysctl(key, value):
    with open("/proc/sys/" + key, "w") as f:
        f.write(str(value))
