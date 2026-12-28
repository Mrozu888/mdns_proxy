"""Fake Chromecast: mDNS responder, Cast v2 over TLS on 8009, UDP echo on 40000, TCP 22."""
import asyncio, json, os, socket, ssl, struct, sys

from dnslib import *

sys.path.insert(0, "/src")
from castgate import castv2

ID, NAME, IP = sys.argv[1:]
STATE = f"/tmp/playing-{ID}"
open(STATE, "w").write("yes")


class Mdns(asyncio.DatagramProtocol):
    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        q = DNSRecord.parse(data)
        if q.header.qr or "_googlecast._tcp.local" not in str(q.q.qname):
            return
        r = DNSRecord(DNSHeader(id=0, qr=1, aa=1))
        inst, host = f"Chromecast-{ID}._googlecast._tcp.local", f"host-{ID}.local"
        r.add_answer(RR("_googlecast._tcp.local", QTYPE.PTR, 1, 120, PTR(inst)))
        txt = [f"id={ID}", f"fn={NAME}", "md=Chromecast", "ve=05", "ca=463365"]
        r.add_ar(RR(inst, QTYPE.TXT, 0x8001, 4500, TXT(txt)), RR(inst, QTYPE.SRV, 0x8001, 120, SRV(0, 0, 8009, host)),
                 RR(host, QTYPE.A, 0x8001, 120, A(IP)), RR(host, QTYPE.NSEC, 0x8001, 120, NSEC(host, ["A"])))
        self.t.sendto(r.pack(), ("224.0.0.251", 5353))


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        self.t.sendto(data, addr)


async def cast(reader, writer):
    try:
        while True:
            size = struct.unpack("!I", await reader.readexactly(4))[0]
            ns, msg = castv2.decode(await reader.readexactly(size))
            if msg["type"] == "STOP":
                open(STATE, "w").write("no")
            if msg["type"] in ("GET_STATUS", "STOP"):
                apps = [{"sessionId": "s1", "appId": "X"}] if open(STATE).read() == "yes" else []
                writer.write(castv2.encode(castv2.RECEIVER, {"type": "RECEIVER_STATUS", "status": {"applications": apps}}))
    except (asyncio.IncompleteReadError, ConnectionError):
        writer.close()


async def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", 5353))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton(IP))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(IP))
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(Mdns, sock=s)
    await loop.create_datagram_endpoint(Echo, local_addr=(IP, 40000))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/tmp/cert.pem", "/tmp/key.pem")
    await asyncio.start_server(cast, IP, 8009, ssl=ctx)
    await asyncio.start_server(lambda r, w: w.close(), IP, 22)
    await asyncio.Event().wait()

asyncio.run(main())
