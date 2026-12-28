import ipaddress
import json
import socket
import sqlite3
import struct
import time

import pytest
from dnslib import QTYPE, DNSLabel, DNSQuestion, DNSRecord

from castgate import auth, castv2, config, firewall, mdns, scan, web
from castgate.db import DB

DEV = mdns.Found("abc", "Salon", "Chromecast", "10.0.20.5", 8009, b"Chromecast-abc", b"host-abc",
                 mdns.pack_txt([b"id=abc", b"fn=Salon", b"md=Chromecast"]))
BASE = {"network": {"guest_interface": "a", "cast_interface": "b", "vip_pool": "10.0.10.200-10.0.10.201"}}


@pytest.fixture
def db():
    d = DB(":memory:")
    d.add_device(DEV, "10.0.10.200")
    return d


def ask(db, name, qtype="PTR"):
    r = mdns.answer(db.device("abc"), [DNSQuestion(name, getattr(QTYPE, qtype))])
    return r and DNSRecord.parse(r.pack())


def test_answer_exposes_vip_not_real_address(db):
    r = ask(db, "_googlecast._tcp.local")
    assert r.rr[0].rtype == QTYPE.PTR
    kinds = {x.rtype: x for x in r.ar}
    assert str(kinds[QTYPE.A].rdata) == "10.0.10.200"
    assert kinds[QTYPE.SRV].rdata.port == 8009
    assert b"id=abc" in kinds[QTYPE.TXT].rdata.data
    assert b"10.0.20.5" not in r.pack() and socket.inet_aton("10.0.20.5") not in r.pack()


def test_answer_subtype_host_and_unrelated(db):
    assert str(ask(db, "_CC1AD845._sub._googlecast._tcp.local").rr[0].rname).startswith("_CC1AD845")
    assert ask(db, "HOST-abc.local", "A").rr[0].rtype == QTYPE.A
    assert ask(db, "_airplay._tcp.local") is None


def test_goodbye_has_zero_ttl(db):
    r = DNSRecord.parse(mdns.announcement(db.device("abc"), goodbye=True))
    assert {x.ttl for x in r.rr + r.ar} == {0}


def test_frame_roundtrip_and_checksums():
    f = mdns.build_frame(b"hello", "02:00:00:00:00:01", "02:00:00:00:00:02", "10.0.0.1", mdns.GROUP)
    assert f[:6] == bytes.fromhex("020000000002") and f[30:34] == socket.inet_aton(mdns.GROUP)
    assert mdns.checksum(f[14:34]) == 0
    assert mdns.checksum(f[26:34] + struct.pack("!BBH", 0, 17, 13) + f[34:]) == 0
    p = mdns.parse_frame(f)
    assert (p.src_mac, p.src_ip, p.payload) == ("02:00:00:00:00:01", "10.0.0.1", b"hello")


def test_garbage_is_ignored():
    assert mdns.parse_dns(b"\xff" * 40) is None
    assert mdns.parse_frame(b"\0" * 60) is None


def test_castv2_roundtrip():
    ns, data = castv2.decode(castv2.encode(castv2.RECEIVER, {"type": "STOP", "x": "ą" * 200})[4:])
    assert ns == castv2.RECEIVER and data["x"] == "ą" * 200


def test_rotated_code_stops_working(db):
    old = db.device("abc")["code"]
    db.rotate_code("abc")
    assert db.device_by_code(old) is None and db.device("abc")["code"] != old


def test_firewall_skips_expired_sessions(db):
    db.add_session("02:00:00:00:00:01", "10.0.10.50", "abc", time.time() - 1)
    assert "add element ip castgate sessions" not in firewall.set_rules(db.devices(), db.sessions())
    db.add_session("02:00:00:00:00:01", "10.0.10.50", "abc", time.time() + 60)
    assert "10.0.10.50 . 02:00:00:00:00:01 . 10.0.10.200 timeout" in firewall.set_rules(db.devices(), db.sessions())


def test_password(tmp_path):
    auth.set_password(str(tmp_path), "sekretne-haslo")
    assert auth.check_password(str(tmp_path), "sekretne-haslo")
    assert not auth.check_password(str(tmp_path), "inne")


def test_limiter():
    limiter = auth.Limiter(2, 60)
    limiter.hit("a"), limiter.hit("a")
    assert limiter.blocked("a") and not limiter.blocked("b")


@pytest.mark.parametrize("change", [
    {"network": {**BASE["network"], "cast_interface": "a"}},
    {"network": {**BASE["network"], "vip_pool": "10.0.10.9-10.0.10.1"}},
    {"network": {**BASE["network"], "guest_interface": 'x"; drop'}},
    {"cast": {"tcp_ports": ["8009; drop"]}},
    {"sessions": {"code_length": 2}},
])
def test_bad_config(change):
    config.parse(BASE)
    with pytest.raises(config.ConfigError):
        config.parse({**BASE, **change})


def test_real_id_keeps_room_settings(db):
    db.set_label("abc", "Pokój 1")
    db.add_session("02:00:00:00:00:01", "10.0.10.50", "abc", time.time() + 60)
    before = db.device("abc")
    db.rename_device("abc", "real")
    after = db.device("real")
    assert db.device("abc") is None and {**before, "id": "real"} == after
    assert db.sessions()[0]["device_id"] == "real"


def test_old_database_is_upgraded(tmp_path):
    path = str(tmp_path / "old.db")
    DB(path).con.close()
    con = sqlite3.connect(path)
    con.executescript("DROP TABLE events; ALTER TABLE devices DROP COLUMN mac")
    con.close()
    d = DB(path)
    d.add_device(DEV, "10.0.10.200")
    d.add_event("device", "test", d.device("abc"))
    assert d.device("abc")["mac"] == "" and d.events()[0]["text"] == "test"


def test_counters_and_arp():
    out = json.dumps({"nftables": [{"metainfo": {}}, {"set": {"elem": [
        {"elem": {"val": "10.0.20.5", "counter": {"packets": 2, "bytes": 99}}},
        {"elem": {"val": {"concat": ["10.0.10.5", "10.0.10.200"]}, "timeout": 600, "counter": {"packets": 1, "bytes": 60}}}]}}]})
    assert firewall.parse_counters(out) == {"10.0.20.5": 99, ("10.0.10.5", "10.0.10.200"): 60}
    frame = scan.arp_request("02:00:00:00:00:01", "10.0.0.1", "10.0.0.2")
    assert scan.parse_arp(frame) == ("10.0.0.1", "02:00:00:00:00:01")


def test_panel_access():
    guest, cast = ipaddress.ip_network("192.168.10.0/24"), ipaddress.ip_network("192.168.20.0/24")
    # An address with a prefix, as printed by `ip addr`, means the whole network
    allow = config.parse({**BASE, "admin": {"allow": ["192.168.10.5/24"]}}).admin_allow
    assert not web.panel_allowed("192.168.10.77", [], guest, cast)
    assert web.panel_allowed("192.168.10.77", allow, guest, cast)
    assert not web.panel_allowed("192.168.20.9", allow, guest, cast)
    assert web.panel_allowed("192.168.1.2", [], guest, cast)
