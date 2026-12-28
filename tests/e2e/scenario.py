"""Assertions for the simulated two-VLAN network. Runs as root inside the container."""
import re, sqlite3, subprocess, sys, time

IPS = {"a": "10.0.10.50", "b": "10.0.10.51", "admin": "10.0.10.52"}
PORTAL, PANEL = "http://10.0.10.5", "http://10.0.10.5:8080"
failed = 0


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw).stdout.strip()


def phone(ns, *args):
    return sh(f"ip netns exec {ns} python3 -B /src/tests/e2e/phone.py {' '.join(map(str, args))}")


def curl(ns, args):
    return sh(f"ip netns exec {ns} curl -s -m 8 {args}")


def status(ns, args):
    return curl(ns, f"-o /dev/null -w '%{{http_code}}' {args}")


def check(name, got, want):
    global failed
    ok = want(got) if callable(want) else got == want
    failed += not ok
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"\n     got: {got!r}"), flush=True)


def db(sql):
    con = sqlite3.connect("/var/lib/castgate/castgate.db", timeout=5)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute(sql)]
    con.commit()
    con.close()
    return rows


def devices():
    return {d["id"]: d for d in db("SELECT * FROM devices")}


for _ in range(30):
    if len(devices()) == 5:
        break
    time.sleep(1)
d = devices()
UDN = "00112233445566778899aabbccddeeff"
garage = "mac-" + sh("ip netns exec cc5 cat /sys/class/net/c5/address").replace(":", "")
check("all Chromecasts discovered, with and without mDNS", sorted(d), sorted(["one", "two", "three", UDN, garage]))
check("direct mDNS query gives the real identity", d.get("three", {}).get("name"), "Taras")
check("identity read over HTTP", d.get(UDN, {}).get("name"), "Kuchnia")
check("gateway is not treated as a Chromecast", "10.0.20.1" in [x["ip"] for x in d.values()], False)
one, two = d["one"], d["two"]
check("address already used on the network is skipped", "10.0.10.200" in (one["vip"], two["vip"]), False)
check("service runs as an unprivileged user", sh("ps -o user= -C python3 | grep -c castgate"), "1")

check("no session: phone sees nothing", phone("a", "see", IPS["a"]), "")
check("no session: cast port blocked", phone("a", "tcp", one["vip"], 8009), "blocked")
check("portal opens", status("a", PORTAL), "200")
check("wrong code rejected", status("a", f"-d code=000 {PORTAL}/connect"), "400")

listener = subprocess.Popen(f"ip netns exec b python3 -B /src/tests/e2e/phone.py listen {IPS['b']} 6",
                            shell=True, stdout=subprocess.PIPE, text=True)
time.sleep(0.7)
check("right code accepted", status("a", f"-d code={one['code']} {PORTAL}/connect"), "303")
check("phone A sees only its Chromecast", phone("a", "see", IPS["a"]), f"Chromecast-one {one['vip']} up")
check("legacy query from another port works", phone("a", "see", IPS["a"], 40404), f"Chromecast-one {one['vip']} up")
check("phone B hears none of it", listener.communicate()[0].strip(), "")
check("A casts to its device (TCP)", phone("a", "tcp", one["vip"], 8009), "ok")
check("A mirrors to its device (UDP)", phone("a", "udp", one["vip"], 40000), "ok")
check("A cannot reach other ports", phone("a", "tcp", one["vip"], 22), "blocked")
check("A cannot reach the other Chromecast", phone("a", "tcp", two["vip"], 8009), "blocked")
check("B cannot reach A's Chromecast", phone("b", "tcp", one["vip"], 8009), "blocked")
check("B cannot route to the real address", phone("b", "tcp", "10.0.20.11", 8009), "blocked")

check("two rooms at once", status("b", f"-d code={two['code']} {PORTAL}/connect"), "303")
check("B sees only its Chromecast", phone("b", "see", IPS["b"]), f"Chromecast-two {two['vip']} up")

# A stream must survive unrelated session changes and be cut when its own session ends.
hold = subprocess.Popen(f"ip netns exec a python3 -B /src/tests/e2e/phone.py hold {one['vip']} 8009", shell=True,
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
hold.stdout.readline()
session_b = db("SELECT id FROM sessions WHERE mac=(SELECT mac FROM sessions WHERE device_id='two')")[0]["id"]
session_a = db("SELECT id FROM sessions WHERE device_id='one'")[0]["id"]
status("b", f"-d session={session_a} {PORTAL}/disconnect")
check("B cannot end A's session", len(db("SELECT * FROM sessions WHERE device_id='one'")), 1)
status("b", f"-d session={session_b} {PORTAL}/disconnect")
check("B disconnected itself", phone("b", "tcp", two["vip"], 8009), "blocked")
hold.stdin.write("\n"), hold.stdin.flush()
check("A's open connection survives", hold.stdout.readline().strip(), "alive")

# Same phone, new DHCP address
sh("ip -n a addr flush dev pa; ip -n a addr add 10.0.10.60/24 dev pa")
check("session follows a new IP", phone("a", "see", "10.0.10.60"), f"Chromecast-one {one['vip']} up")
time.sleep(0.5)
check("access follows a new IP", phone("a", "tcp", one["vip"], 8009), "ok")
# Another phone taking over the address must not inherit access
sh("ip -n b addr flush dev pb; ip -n a addr flush dev pa; ip -n b addr add 10.0.10.60/24 dev pb")
sh("ip netns exec b ping -c 2 -W 1 10.0.10.5")  # the server learns the new MAC
check("server sees the thief's MAC", sh("ip neigh show 10.0.10.60 dev guest0").split()[2], sh("ip netns exec b cat /sys/class/net/pb/address"))
check("stolen IP alone gives no access", phone("b", "tcp", one["vip"], 8009), "blocked")
sh("ip -n b addr flush dev pb; ip -n b addr add 10.0.10.51/24 dev pb; ip -n a addr add 10.0.10.60/24 dev pa")

# Admin panel
check("panel blocked for guests", status("b", PANEL + "/login"), "403")
check("panel needs a login", status("admin", PANEL + "/"), "303")
check("wrong password rejected", status("admin", f"-d password=nope {PANEL}/login"), "401")
check("login works", status("admin", f"-c /tmp/jar -d password=test-password {PANEL}/login"), "303")
panel = curl("admin", f"-b /tmp/jar {PANEL}/")
check("panel lists devices and codes", panel, lambda p: "Salon" in p and one["code"] in p and two["code"] in p)
status("admin", f"-b /tmp/jar --data-urlencode 'label=Pokój <203>' {PANEL}/device/one/label")
check("label saved and escaped", curl("admin", f"-b /tmp/jar {PANEL}/"), lambda p: "Pokój &lt;203&gt;" in p)
card = curl("admin", f"-b /tmp/jar {PANEL}/device/one/card")
check("card has QR code", card, lambda p: "data:image/svg+xml" in p and one["code"] in p)

check("panel lists the other host separately", panel, lambda p: "Inne urządzenia" in p and "10.0.20.1 " in p)

# Service restart keeps the session. Meanwhile DHCP gives one Chromecast a new address.
sh("ip -n cc4 addr flush dev c4; ip -n cc4 addr add 10.0.20.44/24 dev c4")
sh("systemctl restart castgate"), time.sleep(3)
check("session survives a restart", phone("a", "tcp", one["vip"], 8009), "ok")
check("visible after a restart", phone("a", "see", "10.0.10.60"), f"Chromecast-one {one['vip']} up")
sh("systemctl stop castgate")
check("fails closed when stopped", phone("b", "tcp", one["vip"], 8009), "blocked")
sh("systemctl start castgate"), time.sleep(3)
check("Chromecast followed to its new address", devices()[UDN]["ip"], "10.0.20.44")

# Checkout
status("admin", f"-c /tmp/jar -d password=test-password {PANEL}/login")
listener = subprocess.Popen("ip netns exec a python3 -B /src/tests/e2e/phone.py listen 10.0.10.60 4",
                            shell=True, stdout=subprocess.PIPE, text=True)
time.sleep(0.7)
check("checkout", status("admin", f"-b /tmp/jar -X POST {PANEL}/device/one/checkout"), "303")
check("access ends at checkout", phone("a", "tcp", one["vip"], 8009), "blocked")
check("device disappears from the phone", listener.communicate()[0].strip(), f"Chromecast-one {one['vip']} bye")
check("nothing visible after checkout", phone("a", "see", "10.0.10.60"), "")
check("playback stopped", open("/tmp/playing-one").read(), "no")
check("code changed", devices()["one"]["code"] != one["code"], True)
check("old code rejected", status("a", f"-d code={one['code']} {PORTAL}/connect"), "400")

# Expiry
new = devices()["one"]["code"]
check("new code accepted", status("a", f"-d code={new} {PORTAL}/connect"), "303")
db(f"UPDATE sessions SET expires={time.time() + 1}")
time.sleep(8)
check("expired session removed", (db("SELECT * FROM sessions"), phone("a", "tcp", one["vip"], 8009)), ([], "blocked"))

new = devices()[UDN]["code"]
check("code works for a device without mDNS", status("a", f"-d code={new} {PORTAL}/connect"), "303")
check("phone sees a device without mDNS", phone("a", "see", "10.0.10.60"), lambda s: s.startswith("Chromecast-" + UDN) and s.endswith(" up"))
check("phone casts to a device without mDNS", phone("a", "tcp", devices()[UDN]["vip"], 8009), "ok")

for _ in range(6):
    status("b", f"-d code=1 {PORTAL}/connect")
check("guessing is rate limited", status("b", f"-d code=1 {PORTAL}/connect"), "429")
phone("b", "tcp", one["vip"], 8009)
time.sleep(11)  # one monitoring round
events = " | ".join(f"{e['kind']}:{e['device']}:{e['text']}" for e in db("SELECT * FROM events"))
for name, text in (("discovery", "wykryto Chromecast 10.0.20.11"), ("new address", "10.0.20.14 → 10.0.20.44"),
                   ("correct code", "podał poprawny kod"), ("wrong code", "podał błędny kod"),
                   ("phone query", "szuka Chromecasta"), ("app started", "uruchomiono: X"),
                   ("app ended", "zakończono: X"), ("checkout", "wymeldowanie"),
                   ("traffic", "wymienia dane"), ("blocked phone", "zablokowano 10.0.10.51")):
    check(f"log has: {name}", events, lambda e: text in e)
status("admin", f"-c /tmp/jar -d password=test-password {PANEL}/login")
page = curl("admin", f"-b /tmp/jar {PANEL}/activity")
check("activity page shows traffic", page, lambda p: "Ruch z telefonem" in p and "wymienia dane" in p)
page = curl("admin", f"-b /tmp/jar '{PANEL}/activity?device=two'")
check("activity page filters by device", page, lambda p: "Sypialnia" in p and "Kuchnia" not in p)
check("doctor passes", subprocess.run("castgate doctor", shell=True, capture_output=True).returncode, 0)
log = sh("journalctl -u castgate --no-pager")
check("no tracebacks in the log", log, lambda l: "Traceback" not in l and "ERROR" not in l)

print(f"\n{'OK' if not failed else f'{failed} FAILED'}")
sys.exit(bool(failed))
