"""mDNS on raw Ethernet frames.

Raw frames are what makes per-guest visibility possible: an answer keeps the normal
multicast destination IP (224.0.0.251), but its Ethernet destination is the MAC of a single
phone. The phone handles it as ordinary mDNS and nobody else on the VLAN receives it.
"""

import asyncio
import ctypes
import ipaddress
import logging
import socket
import struct
import time
from dataclasses import dataclass

from dnslib import A, CLASS, DNSHeader, DNSLabel, DNSQuestion, DNSRecord, PTR, QTYPE, RR, SRV, TXT

log = logging.getLogger("castgate.mdns")

GROUP = "224.0.0.251"
GROUP_MAC = "01:00:5e:00:00:fb"
PORT = 5353
SERVICE = (b"_googlecast", b"_tcp", b"local")
SERVICES_ENUM = (b"_services", b"_dns-sd", b"_udp", b"local")
IN = CLASS.IN
FLUSH = 0x8000 | IN

ETH_P_IP = 0x0800
SO_ATTACH_FILTER = 26

# Classic BPF: IPv4, UDP, not a fragment, destination port 5353
BPF = [
    (0x28, 0, 0, 12), (0x15, 0, 8, ETH_P_IP),
    (0x30, 0, 0, 23), (0x15, 0, 6, 17),
    (0x28, 0, 0, 20), (0x45, 4, 0, 0x1FFF),
    (0xB1, 0, 0, 14), (0x48, 0, 0, 16),
    (0x15, 0, 1, PORT), (0x06, 0, 0, 0xFFFF), (0x06, 0, 0, 0),
]


@dataclass
class Packet:
    src_mac: str
    src_ip: str
    src_port: int
    payload: bytes


def mac_bytes(mac):
    return bytes.fromhex(mac.replace(":", ""))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_frame(payload, src_mac, dst_mac, src_ip, dst_ip, dst_port=PORT):
    src, dst = socket.inet_aton(src_ip), socket.inet_aton(dst_ip)
    length = 8 + len(payload)
    udp = struct.pack("!HHHH", PORT, dst_port, length, 0)
    csum = checksum(src + dst + struct.pack("!BBH", 0, 17, length) + udp + payload) or 0xFFFF
    udp = struct.pack("!HHHH", PORT, dst_port, length, csum)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 0, 0, 255, 17, 0, src, dst)
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + struct.pack("!H", ETH_P_IP) + head + udp + payload


def parse_frame(frame):
    if len(frame) < 42 or frame[12:14] != b"\x08\x00":
        return None
    ihl = (frame[14] & 0x0F) * 4
    udp = 14 + ihl
    if ihl < 20 or len(frame) < udp + 8:
        return None
    src_port, dst_port, length, _ = struct.unpack("!HHHH", frame[udp:udp + 8])
    if dst_port != PORT or length < 8:
        return None
    return Packet(frame[6:12].hex(":"), socket.inet_ntoa(frame[26:30]), src_port,
                  frame[udp + 8:udp + length])


class RawMdns:
    """Sends and receives mDNS on exactly one interface."""

    def __init__(self, iface, on_packet):
        self.iface = iface
        self.on_packet = on_packet
        # An ordinary socket joins the group, so the NIC and IGMP-snooping switches pass it on.
        self.member = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.member.setsockopt(
            socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
            struct.pack("4s4si", socket.inet_aton(GROUP), socket.inet_aton(iface.ip),
                        socket.if_nametoindex(iface.name)),
        )
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *i) for i in BPF))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER,
                             struct.pack("HL", len(BPF), ctypes.addressof(code)))
        self.sock.bind((iface.name, ETH_P_IP))
        self.sock.setblocking(False)
        asyncio.get_running_loop().add_reader(self.sock, self._read)

    def _read(self):
        for _ in range(64):
            try:
                frame, addr = self.sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as e:
                log.warning("%s: %s", self.iface.name, e)
                return
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            packet = parse_frame(frame)
            if packet:
                try:
                    self.on_packet(packet)
                except Exception:
                    log.exception("błąd obsługi pakietu mDNS od %s", packet.src_ip)

    def send(self, payload, dst_mac=GROUP_MAC, src_ip=None, dst_ip=GROUP, dst_port=PORT):
        frame = build_frame(payload, self.iface.mac, dst_mac, src_ip or self.iface.ip, dst_ip, dst_port)
        try:
            self.sock.send(frame)
        except OSError as e:
            log.warning("wysyłanie mDNS na %s: %s", self.iface.name, e)

    def close(self):
        asyncio.get_running_loop().remove_reader(self.sock)
        self.sock.close()
        self.member.close()


def key(label):
    """Case-insensitive label key without the optional trailing root."""
    return tuple(part.lower() for part in label.label)


def parse_dns(payload):
    try:
        return DNSRecord.parse(payload)
    except Exception:  # dnslib raises several types on malformed or unusual records
        return None


# Guest side: answers


def pack_txt(parts):
    return b"".join(bytes([len(p)]) + p for p in parts)


def unpack_txt(blob):
    parts, i = [], 0
    while i < len(blob):
        parts.append(blob[i + 1:i + 1 + blob[i]])
        i += 1 + blob[i]
    return parts


def device_records(device):
    instance = DNSLabel((device["instance"],) + SERVICE)
    host = DNSLabel((device["host"], b"local"))
    return (
        instance, host,
        RR(instance, QTYPE.SRV, FLUSH, 120, SRV(0, 0, device["port"], host)),
        RR(instance, QTYPE.TXT, FLUSH, 4500, TXT(unpack_txt(device["txt"]))),
        RR(host, QTYPE.A, FLUSH, 120, A(device["vip"])),
    )


def _is_service(name):
    # Senders also ask for app-specific subtypes: _<APPID>._sub._googlecast._tcp.local
    return name == SERVICE or (len(name) == 5 and name[1] == b"_sub" and name[2:] == SERVICE)


def answer(device, questions):
    """Answer `questions` for one device the guest may use. None if nothing matches."""
    instance, host, srv, txt, a = device_records(device)
    answers, extra = [], []

    def add(target, *records):
        for r in records:
            if r not in answers and r not in extra:
                target.append(r)

    for q in questions:
        name = key(q.qname)

        def wants(*types):
            return q.qtype in types or q.qtype == QTYPE.ANY

        if _is_service(name) and wants(QTYPE.PTR):
            add(answers, RR(q.qname, QTYPE.PTR, IN, 120, PTR(instance)))
            add(extra, txt, srv, a)
        elif name == SERVICES_ENUM and wants(QTYPE.PTR):
            add(answers, RR(q.qname, QTYPE.PTR, IN, 4500, PTR(DNSLabel(SERVICE))))
        elif name == key(instance):
            if wants(QTYPE.SRV):
                add(answers, srv)
                add(extra, a)
            if wants(QTYPE.TXT):
                add(answers, txt)
        elif name == key(host) and wants(QTYPE.A):
            add(answers, a)
    if not answers:
        return None
    reply = DNSRecord(DNSHeader(id=0, qr=1, aa=1, rd=0, ra=0))
    reply.add_answer(*answers)
    reply.add_ar(*[r for r in extra if r not in answers])
    return reply


def announcement(device, goodbye=False):
    """Unsolicited answer: makes the device appear (or disappear) without waiting for a query."""
    reply = answer(device, [DNSQuestion(DNSLabel(SERVICE), QTYPE.PTR)])
    if goodbye:
        for r in reply.rr + reply.ar:
            r.ttl = 0
    return reply.pack()


def legacy(reply, query):
    """RFC 6762 6.7: repeat the ID and question, cap TTLs, no cache-flush bit."""
    out = DNSRecord(DNSHeader(id=query.header.id, qr=1, aa=1, rd=0, ra=0))
    for q in query.questions:
        out.add_question(DNSQuestion(q.qname, q.qtype, q.qclass & 0x7FFF))
    out.add_answer(*[RR(r.rname, r.rtype, IN, min(r.ttl, 10), r.rdata) for r in reply.rr])
    out.add_ar(*[RR(r.rname, r.rtype, IN, min(r.ttl, 10), r.rdata) for r in reply.ar])
    return out.pack()


class GuestResponder:
    """Answers each phone only about the devices it holds a session for."""

    def __init__(self, iface, devices_for, on_client, on_answer):
        self.devices_for = devices_for  # (mac) -> list of device rows
        self.on_client = on_client      # (mac, ip), lets sessions follow a DHCP change
        self.on_answer = on_answer      # (mac, device), for the activity log
        self.raw = RawMdns(iface, self._on_packet)

    def _on_packet(self, pkt):
        devices = self.devices_for(pkt.src_mac)
        if not devices:
            return
        query = parse_dns(pkt.payload)
        if query is None or query.header.qr or not query.questions:
            return
        self.on_client(pkt.src_mac, pkt.src_ip)
        for device in devices:
            reply = answer(device, query.questions)
            if reply is None:
                continue
            if pkt.src_port != PORT:
                self.raw.send(legacy(reply, query), pkt.src_mac, device["vip"], pkt.src_ip, pkt.src_port)
            self.raw.send(reply.pack(), pkt.src_mac, device["vip"])
            self.on_answer(pkt.src_mac, device)

    def announce(self, mac, device, goodbye=False):
        self.raw.send(announcement(device, goodbye), mac, device["vip"])

    def close(self):
        self.raw.close()


# Chromecast side: discovery


@dataclass(frozen=True)
class Found:
    id: str
    name: str
    model: str
    ip: str
    port: int
    instance: bytes
    host: bytes
    txt: bytes
    mac: str = ""


class Discovery:
    """Finds Chromecasts on the cast VLAN. Packets from the guest VLAN never get here."""

    LIMIT = 1000

    def __init__(self, iface, on_found):
        self.iface = iface
        self.on_found = on_found
        self.srv, self.txt, self.addr = {}, {}, {}
        self.asked = {}
        self.raw = RawMdns(iface, self._on_packet)

    def query(self, *questions):
        q = DNSRecord(DNSHeader(id=0, qr=0, rd=0))
        for name, qtype in questions or [(SERVICE, QTYPE.PTR)]:
            q.add_question(DNSQuestion(DNSLabel(name), qtype))
        self.raw.send(q.pack())

    def query_host(self, ip, mac):
        """Ask one host directly, for networks where multicast does not get through."""
        q = DNSRecord(DNSHeader(id=0, qr=0, rd=0))
        q.add_question(DNSQuestion(DNSLabel(SERVICE), QTYPE.PTR, FLUSH))  # top bit: unicast reply, please
        self.raw.send(q.pack(), mac, dst_ip=ip)

    def _on_packet(self, pkt):
        msg = parse_dns(pkt.payload)
        if msg is None or not msg.header.qr or ipaddress.IPv4Address(pkt.src_ip) not in self.iface.network:
            return
        touched = set()
        for r in msg.rr + msg.ar:
            name = key(r.rname)
            if r.ttl == 0:
                continue
            if r.rtype == QTYPE.PTR and name == SERVICE:
                touched.add(tuple(r.rdata.label.label))
            elif r.rtype == QTYPE.SRV and name[1:] == SERVICE:
                self._put(self.srv, name, (r.rdata.port, r.rdata.target.label, pkt.src_ip))
                touched.add(tuple(r.rname.label))
            elif r.rtype == QTYPE.TXT and name[1:] == SERVICE:
                self._put(self.txt, name, [bytes(p) for p in r.rdata.data])
                touched.add(tuple(r.rname.label))
            elif r.rtype == QTYPE.A:
                self._put(self.addr, name, str(r.rdata))
        for instance in touched:
            self._emit(instance, pkt.src_mac)

    def _put(self, table, name, value):
        if name in table or len(table) < self.LIMIT:
            table[name] = value

    def _emit(self, instance, mac):
        name = tuple(p.lower() for p in instance)
        if len(name) != 4 or name[1:] != SERVICE:
            return
        srv, txt = self.srv.get(name), self.txt.get(name)
        if srv is None or txt is None:
            now = time.monotonic()
            if len(self.asked) < self.LIMIT and now - self.asked.get(name, -60) > 10:
                self.asked[name] = now
                self.query((instance, QTYPE.SRV), (instance, QTYPE.TXT))
            return
        port, target, src_ip = srv
        ip = self.addr.get(tuple(p.lower() for p in target), src_ip)
        if ipaddress.IPv4Address(ip) not in self.iface.network:
            ip = src_ip
        info = {}
        for part in txt:
            k, _, v = part.partition(b"=")
            info[k.decode("ascii", "replace").lower()] = v.decode("utf-8", "replace")
        # Speaker groups live on other ports and would reach devices outside the session.
        if port != 8009 or not info.get("id") or len(target) != 2:
            return
        self.on_found(Found(
            id=info["id"][:64], name=info.get("fn", "Chromecast")[:64], model=info.get("md", "")[:64],
            ip=ip, port=port, instance=instance[0], host=target[0], txt=pack_txt(txt), mac=mac,
        ))

    def close(self):
        self.raw.close()
