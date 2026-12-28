"""Phone-side probes, run inside a network namespace.
  see <ip> [port]          query for Chromecasts, print "<instance> <ip> ttl" lines
  listen <ip> <seconds>    only listen
  tcp|udp <ip> <port>      print ok or blocked
  hold <ip> <port>         open TLS, print connected, then report if it still works after a line on stdin
"""
import socket, ssl, sys, time

sys.path.insert(0, "/src")
from dnslib import QTYPE, DNSQuestion, DNSRecord, DNSHeader


def mdns(ip, seconds, port=5353, ask=True):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton(ip))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
    if ask:
        q = DNSRecord(DNSHeader(id=7, qr=0, rd=0))
        q.add_question(DNSQuestion("_googlecast._tcp.local", QTYPE.PTR))
        s.sendto(q.pack(), ("224.0.0.251", 5353))
    end, seen = time.time() + seconds, set()
    while (left := end - time.time()) > 0:
        s.settimeout(left)
        try:
            r = DNSRecord.parse(s.recv(9000))
        except socket.timeout:
            break
        if r.header.qr:
            a = [str(x.rdata) for x in r.rr + r.ar if x.rtype == QTYPE.A]
            seen |= {f"{str(x.rdata).split('.')[0]} {a[0] if a else '-'} {'bye' if x.ttl == 0 else 'up'}" for x in r.rr if x.rtype == QTYPE.PTR}
    print("\n".join(sorted(seen)))


cmd, ip, *rest = sys.argv[1:]
if cmd == "see":
    mdns(ip, 1.5, int(rest[0]) if rest else 5353)
elif cmd == "listen":
    mdns(ip, float(rest[0]), ask=False)
elif cmd == "tcp":
    try:
        socket.create_connection((ip, int(rest[0])), 1.5).close()
        print("ok")
    except OSError:
        print("blocked")
elif cmd == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    s.sendto(b"x", (ip, int(rest[0])))
    try:
        s.recv(10)
        print("ok")
    except OSError:
        print("blocked")
elif cmd == "hold":
    from castgate import castv2
    ctx = ssl._create_unverified_context()
    c = ctx.wrap_socket(socket.create_connection((ip, int(rest[0])), 3))
    print("connected", flush=True)
    sys.stdin.readline()
    c.settimeout(2)
    try:
        c.sendall(castv2.encode(castv2.RECEIVER, {"type": "GET_STATUS", "requestId": 1}))
        print("alive" if c.recv(100) else "dead")
    except OSError:
        print("dead")
