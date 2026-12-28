"""Active discovery: finds every host on the cast VLAN by ARP, however it got its address,
and recognises Chromecasts by their open Cast port. Works even when an access point or
switch filters multicast and mDNS announcements never arrive.
"""

import asyncio
import json
import logging
import socket
import ssl
import struct

from .mdns import Found, mac_bytes, pack_txt

log = logging.getLogger("castgate.scan")

ETH_P_ARP = 0x0806
MAX_HOSTS = 4096
CAST_PORT = 8009


def arp_request(src_mac, src_ip, dst_ip):
    src = mac_bytes(src_mac)
    return (b"\xff" * 6 + src + struct.pack("!H", ETH_P_ARP) + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
            + src + socket.inet_aton(src_ip) + b"\0" * 6 + socket.inet_aton(dst_ip))


def parse_arp(frame):
    """(ip, mac) of the sender, for requests as well as replies."""
    if len(frame) < 42 or frame[12:20] != b"\x08\x06\x00\x01\x08\x00\x06\x04":
        return None
    return socket.inet_ntoa(frame[28:32]), frame[22:28].hex(":")


async def arp_scan(iface, wait=1.5):
    """{ip: mac} of all hosts answering on the interface's subnet."""
    if iface.network.num_addresses > MAX_HOSTS:
        log.warning("sieć %s jest zbyt duża na skanowanie, zostaje samo mDNS", iface.network)
        return {}
    loop = asyncio.get_running_loop()
    hosts = {}
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)

    def read():
        try:
            while True:
                frame, addr = sock.recvfrom(2048)
                found = parse_arp(frame) if addr[2] != socket.PACKET_OUTGOING else None
                if found and found[0] != iface.ip and socket.inet_aton(found[0]) != b"\0" * 4:
                    hosts[found[0]] = found[1]
        except OSError:
            pass

    try:
        sock.bind((iface.name, ETH_P_ARP))
        sock.setblocking(False)
        loop.add_reader(sock, read)
        for _ in range(2):  # Wi-Fi devices in power save may miss the first request
            for n, ip in enumerate(iface.network.hosts()):
                if str(ip) != iface.ip and str(ip) not in hosts:
                    try:
                        sock.send(arp_request(iface.mac, iface.ip, str(ip)))
                    except OSError:
                        pass
                if n % 64 == 63:
                    await asyncio.sleep(0.03)
            await asyncio.sleep(wait / 2)
    finally:
        loop.remove_reader(sock)
        sock.close()
    allowed = {str(ip) for ip in iface.network.hosts()}
    return {ip: mac for ip, mac in hosts.items() if ip in allowed}


async def port_open(ip, port=CAST_PORT, timeout=2):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        writer.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def _http(ip, port, path):
    ctx = None
    if port == 8443:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.open_connection(ip, port, ssl=ctx)
    try:
        writer.write(f"GET {path} HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        await writer.drain()
        data = b""
        while len(data) < 1 << 18:
            chunk = await reader.read(65536)
            if not chunk:
                break
            data += chunk
    finally:
        writer.close()
    head, _, body = data.partition(b"\r\n\r\n")
    if b" 200 " not in head.split(b"\r\n")[0]:
        raise ValueError("not available")
    return json.loads(body)


async def identify(ip, mac):
    """Describe a Chromecast that was found by its open port rather than by mDNS."""
    info = {}
    for port in (8008, 8443):
        try:
            reply = await asyncio.wait_for(
                _http(ip, port, "/setup/eureka_info?params=name,device_info"), 4)
        except (OSError, ValueError, asyncio.TimeoutError):
            continue
        if isinstance(reply, dict):
            info = reply
            break
    details = info.get("device_info") if isinstance(info.get("device_info"), dict) else {}
    plain = mac.replace(":", "")
    udn = str(details.get("ssdp_udn") or info.get("ssdp_udn") or "").replace("-", "").lower()
    device_id = udn if len(udn) == 32 and udn.isalnum() else f"mac-{plain}"
    name = str(info.get("name") or f"Chromecast {plain[-4:].upper()}")[:64]
    model = str(details.get("model_name") or "Chromecast")[:64]
    # The same fields a Chromecast announces itself. Replaced by the real ones once mDNS arrives.
    txt = [f"id={device_id}", "rm=", "ve=05", f"md={model}", "ic=/setup/icon.png", f"fn={name}",
           "ca=4101", "st=0", "nf=1", "rs="]
    return Found(id=device_id, name=name, model=model, ip=ip, port=CAST_PORT,
                 instance=f"Chromecast-{device_id}".encode(), host=device_id.encode(),
                 txt=pack_txt([t.encode()[:255] for t in txt]), mac=mac)
