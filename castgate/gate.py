"""Ties sessions, firewall and mDNS together."""

import asyncio
import ipaddress
import logging
import time

from . import castv2, firewall, scan, system
from .mdns import Discovery, GuestResponder

log = logging.getLogger("castgate")

ONLINE_WINDOW = 180
SCAN_INTERVAL = 60
MONITOR_INTERVAL = 10
TRAFFIC_IDLE = 60


class Gate:
    def __init__(self, cfg, db):
        self.cfg = cfg
        self.db = db
        self.lock = asyncio.Lock()
        self.tasks = set()
        self.pending = {}    # device id -> MAC, while an address is being picked
        self.others = {}     # hosts on the cast VLAN that are not Chromecasts: ip -> MAC
        self.stats = {}      # device id -> live activity, see stat()
        self.denied = set()
        self.asked = {}
        self.by_mac = {}
        self.guest = self.cast = self.responder = self.discovery = None

    async def start(self):
        cfg = self.cfg
        self.guest = await system.interface(cfg.guest_interface, cfg.in_pool)
        self.cast = await system.interface(cfg.cast_interface)
        if self.guest.network.overlaps(self.cast.network):
            raise system.CommandError("sieci gości i Chromecastów nakładają się")
        for ip in (cfg.vip_first, cfg.vip_last):
            if ip not in self.guest.network:
                raise system.CommandError(f"vip_pool: {ip} nie należy do sieci gości {self.guest.network}")
        # Forwarding is enabled only after the filter is in place.
        await firewall.load_base(cfg)
        for name in (cfg.guest_interface, cfg.cast_interface):
            system.sysctl(f"net/ipv4/conf/{name}/arp_ignore", 1)
        system.sysctl("net/ipv4/ip_forward", 1)
        await self.sync()
        self.responder = GuestResponder(self.guest, self.devices_for, self.client_seen, self.answered)
        self.discovery = Discovery(self.cast, self.device_found)
        self.spawn(self._discover())
        if cfg.scan:
            self.spawn(self._scan())
        self.spawn(self._maintain())
        self.spawn(self._monitor())
        log.info("start: goście %s (%s), Chromecasty %s (%s)", self.guest.name, self.guest.network,
                 self.cast.name, self.cast.network)

    async def close(self):
        for t in list(self.tasks):
            t.cancel()
        for part in (self.responder, self.discovery):
            if part:
                part.close()

    def event(self, kind, text, device=None):
        """Write to the activity log shown in the panel, and to the journal."""
        self.db.add_event(kind, text, device)
        log.info("%s%s", f"[{device['label'] or device['name']}] " if device else "", text)

    def spawn(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self._done)
        return task

    def _done(self, task):
        self.tasks.discard(task)
        if not task.cancelled() and task.exception():
            log.error("błąd zadania w tle", exc_info=task.exception())

    async def sync(self):
        """Bring addresses, firewall and the mDNS view in line with the database."""
        async with self.lock:
            devices, sessions = self.db.devices(), self.db.sessions()
            now = time.time()
            by_id = {d["id"]: d for d in devices}
            view = {}
            for s in sessions:
                if s["expires"] > now:
                    view.setdefault(s["mac"], []).append(by_id[s["device_id"]])
            self.by_mac = view
            await firewall.update(devices, sessions)
            await system.sync_vips(self.cfg.guest_interface, {d["vip"] for d in devices}, self.cfg.in_pool)

    def devices_for(self, mac):
        return self.by_mac.get(mac, [])

    # Discovery

    async def _discover(self):
        delay = 1
        while True:
            self.discovery.query()
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30)

    def device_found(self, dev):
        known = self.db.device(dev.id)
        if not known and dev.mac:
            # Found earlier by scanning, without its real ID. Keep the room's label and code.
            guess = f"mac-{dev.mac.replace(':', '')}"
            if guess in self.pending:
                return
            if self.db.device(guess):
                self.db.rename_device(guess, dev.id)
                if guess in self.stats:
                    self.stats[dev.id] = self.stats.pop(guess)
                known = self.db.device(dev.id)
        if known:
            changed = any(known[k] != getattr(dev, k) for k in ("ip", "port", "instance", "host", "txt"))
            self.db.refresh_device(dev)
            if changed:
                if known["ip"] != dev.ip:
                    self.event("device", f"nowy adres: {known['ip']} → {dev.ip}", known)
                self.spawn(self.sync())
        elif dev.id not in self.pending:
            self.pending[dev.id] = dev.mac
            self.spawn(self._add_device(dev))

    async def _add_device(self, dev):
        try:
            taken = {d["vip"] for d in self.db.devices()} | {self.guest.ip}
            for vip in self.cfg.vips():
                if vip in taken:
                    continue
                if await system.address_in_use(self.guest.name, vip):
                    log.warning("adres %s z vip_pool jest już zajęty w sieci, pomijam", vip)
                    continue
                # Several devices can be probing at the same time.
                if any(d["vip"] == vip for d in self.db.devices()):
                    continue
                self.db.add_device(dev, vip)
                self.event("device", f"wykryto Chromecast {dev.ip}, adres dla gości {vip}",
                           self.db.device(dev.id))
                await self.sync()
                return
            log.error("brak wolnych adresów w vip_pool dla %s", dev.name)
            await asyncio.sleep(60)
        finally:
            self.pending.pop(dev.id, None)

    async def _scan(self):
        while True:
            try:
                await self.scan_once()
            except (OSError, system.CommandError) as e:
                log.warning("skanowanie VLAN-u Chromecastów: %s", e)
            await asyncio.sleep(SCAN_INTERVAL)

    async def scan_once(self):
        hosts = await scan.arp_scan(self.cast)
        limit = asyncio.Semaphore(32)

        async def probe(ip):
            async with limit:
                return await scan.port_open(ip)

        ready = dict(zip(hosts, await asyncio.gather(*(probe(ip) for ip in hosts))))
        chromecasts = {ip: mac for ip, mac in hosts.items() if ready[ip]}
        for ip, mac in chromecasts.items():
            self.discovery.query_host(ip, mac)
        await asyncio.sleep(1.5)  # an mDNS answer is the best source of identity
        await asyncio.gather(*(self._host_found(ip, mac) for ip, mac in chromecasts.items()))
        known = {d["ip"] for d in self.db.devices()}
        self.others = {ip: mac for ip, mac in hosts.items() if not ready[ip] and ip not in known}

    async def _host_found(self, ip, mac):
        same = [d for d in self.db.devices() if d["mac"] == mac]
        if len(same) > 1:  # a Wi-Fi extender can put several devices behind one MAC
            same = [d for d in same if d["ip"] == ip]
        if same:
            device = same[0]
            self.db.touch_device(device["id"], ip, mac)
            if device["ip"] != ip:
                self.event("device", f"nowy adres: {device['ip']} → {ip}", device)
                await self.sync()
            return
        if mac in self.pending.values():
            return
        found = await scan.identify(ip, mac)
        known = self.db.device(found.id)
        if known:
            self.db.touch_device(found.id, ip, mac)
            if known["ip"] != ip:
                await self.sync()
        elif mac not in self.pending.values():
            self.device_found(found)

    # Activity

    def stat(self, device_id):
        return self.stats.setdefault(device_id, {
            "to": 0, "from": 0, "rate": 0, "active_at": 0, "active": False, "apps": None, "online": None})

    def answered(self, mac, device):
        """A phone with a session looked for its Chromecast. Logged once per 10 minutes."""
        now = time.monotonic()
        if now - self.asked.get((mac, device["id"]), -600) >= 600:
            self.asked = {k: t for k, t in self.asked.items() if now - t < 600}
            self.asked[mac, device["id"]] = now
            self.event("phone", f"telefon {mac} szuka Chromecasta, wysłano odpowiedź", device)

    async def _monitor(self):
        rounds = 0
        while True:
            try:
                await self._read_traffic()
                await self._read_denied()
                if rounds % 3 == 0:
                    await self._read_apps()
                if rounds % 360 == 0:
                    self.db.prune_events()
            except (OSError, ValueError, KeyError, system.CommandError) as e:
                log.warning("podgląd aktywności: %r", e)
            rounds += 1
            await asyncio.sleep(MONITOR_INTERVAL)

    async def _read_traffic(self):
        to, back = await firewall.counters("to_cast_bytes"), await firewall.counters("from_cast_bytes")
        now = time.time()
        for d in self.db.devices():
            st = self.stat(d["id"])
            new_to, new_from = to.get(d["ip"], 0), back.get(d["ip"], 0)
            # A new address starts a new counter
            delta = max(0, new_to - st["to"]) + max(0, new_from - st["from"])
            st.update({"to": new_to, "from": new_from, "rate": delta / MONITOR_INTERVAL})
            if delta:
                st["active_at"] = now
            if delta and not st["active"]:
                st["active"] = True
                self.event("traffic", "telefon wymienia dane z Chromecastem", d)
            elif st["active"] and now - st["active_at"] > TRAFFIC_IDLE:
                st["active"] = False
                self.event("traffic", "koniec ruchu z telefonem", d)
            online = now - d["last_seen"] < ONLINE_WINDOW
            if st["online"] is not None and online != st["online"]:
                self.event("device", "znowu online" if online else "offline, nie odpowiada", d)
            st["online"] = online

    async def _read_denied(self):
        current = set(await firewall.counters("denied"))
        by_vip = {d["vip"]: d for d in self.db.devices()}
        for ip, vip in current - self.denied:
            if vip in by_vip:
                self.event("denied", f"zablokowano {ip}: brak aktywnej sesji", by_vip[vip])
        self.denied = current

    async def _read_apps(self):
        limit = asyncio.Semaphore(16)

        async def check(d):
            async with limit:
                try:
                    apps = await castv2.running_apps(d["ip"], d["port"])
                except (OSError, ValueError, KeyError, EOFError, asyncio.TimeoutError):
                    apps = None
            st = self.stat(d["id"])
            if apps is not None:
                before = st["apps"] or []
                for app in [a for a in apps if a not in before]:
                    self.event("app", f"uruchomiono: {app}", d)
                for app in [a for a in before if a not in apps]:
                    self.event("app", f"zakończono: {app}", d)
            st["apps"] = apps

        now = time.time()
        await asyncio.gather(*(check(d) for d in self.db.devices() if now - d["last_seen"] < ONLINE_WINDOW))

    # Sessions

    def client_seen(self, mac, ip):
        """Follow a phone whose address changed after a DHCP renewal."""
        if ipaddress.IPv4Address(ip) not in self.guest.network:
            return
        if self.db.move_sessions(mac, ip):
            self.event("phone", f"telefon {mac} ma nowy adres {ip}")
            self.spawn(self.sync())

    async def connect(self, code, mac, ip):
        device = self.db.device_by_code(code)
        if not device:
            return None
        self.db.move_sessions(mac, ip)
        self.db.add_session(mac, ip, device["id"], time.time() + self.cfg.session_hours * 3600)
        await self.sync()
        self.event("session", f"telefon {mac} ({ip}) podał poprawny kod", device)
        self.spawn(self._announce(mac, device["id"]))
        return device

    async def _announce(self, mac, device_id):
        for delay in (0, 1, 2, 4):
            await asyncio.sleep(delay)
            for device in self.devices_for(mac):
                if device["id"] == device_id:
                    self.responder.announce(mac, device)

    async def end_sessions(self, sessions):
        if not sessions:
            return
        devices = {d["id"]: d for d in self.db.devices()}
        for s in sessions:
            self.db.delete_session(s["id"])
        await self.sync()
        still_used = {s["device_id"] for s in self.db.sessions()}
        for s in sessions:
            self.event("session", f"koniec dostępu telefonu {s['mac']}", devices[s["device_id"]])
            self.responder.announce(s["mac"], devices[s["device_id"]], goodbye=True)
        if self.cfg.stop_playback:
            for device_id in {s["device_id"] for s in sessions} - still_used:
                self.spawn(self._stop_playback(devices[device_id]))

    async def _stop_playback(self, device):
        try:
            if await castv2.stop_playback(device["ip"], device["port"]):
                self.event("app", "zatrzymano odtwarzanie po zakończeniu sesji", device)
        except (OSError, ValueError, KeyError, EOFError, asyncio.TimeoutError) as e:
            log.warning("nie udało się zatrzymać odtwarzania na %s: %r", device["ip"], e)

    async def checkout(self, device_id):
        """End every session on a device and issue a new code."""
        self.db.rotate_code(device_id)
        self.event("session", "wymeldowanie, nowy kod", self.db.device(device_id))
        await self.end_sessions([s for s in self.db.sessions() if s["device_id"] == device_id])

    async def delete_device(self, device_id):
        await self.end_sessions([s for s in self.db.sessions() if s["device_id"] == device_id])
        self.db.delete_device(device_id)
        await self.sync()

    async def _maintain(self):
        ticks = 0
        while True:
            await asyncio.sleep(5)
            ticks += 1
            try:
                now = time.time()
                await self.end_sessions([s for s in self.db.sessions() if s["expires"] <= now])
                if ticks % 6 == 0:  # restores addresses dropped by a network restart
                    await self.sync()
            except (system.CommandError, OSError) as e:
                log.error("synchronizacja: %s", e)
