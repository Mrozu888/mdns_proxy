"""Ties sessions, firewall and mDNS together."""

import asyncio
import ipaddress
import logging
import time

from . import castv2, firewall, system
from .mdns import Discovery, GuestResponder

log = logging.getLogger("castgate")

ONLINE_WINDOW = 180


class Gate:
    def __init__(self, cfg, db):
        self.cfg = cfg
        self.db = db
        self.lock = asyncio.Lock()
        self.tasks = set()
        self.pending = set()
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
        self.responder = GuestResponder(self.guest, self.devices_for, self.client_seen)
        self.discovery = Discovery(self.cast, self.device_found)
        self.spawn(self._discover())
        self.spawn(self._maintain())
        log.info("start: goście %s (%s), Chromecasty %s (%s)", self.guest.name, self.guest.network,
                 self.cast.name, self.cast.network)

    async def close(self):
        for t in list(self.tasks):
            t.cancel()
        for part in (self.responder, self.discovery):
            if part:
                part.close()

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
        if known:
            changed = any(known[k] != getattr(dev, k) for k in ("ip", "port", "instance", "host", "txt"))
            self.db.refresh_device(dev)
            if changed:
                log.info("zmiana danych %s (%s)", dev.name, dev.ip)
                self.spawn(self.sync())
        elif dev.id not in self.pending:
            self.pending.add(dev.id)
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
                log.info("nowy Chromecast %s (%s) -> %s", dev.name, dev.ip, vip)
                await self.sync()
                return
            log.error("brak wolnych adresów w vip_pool dla %s", dev.name)
            await asyncio.sleep(60)
        finally:
            self.pending.discard(dev.id)

    # Sessions

    def client_seen(self, mac, ip):
        """Follow a phone whose address changed after a DHCP renewal."""
        if ipaddress.IPv4Address(ip) not in self.guest.network:
            return
        if self.db.move_sessions(mac, ip):
            log.info("telefon %s ma nowy adres %s", mac, ip)
            self.spawn(self.sync())

    async def connect(self, code, mac, ip):
        device = self.db.device_by_code(code)
        if not device:
            return None
        self.db.move_sessions(mac, ip)
        self.db.add_session(mac, ip, device["id"], time.time() + self.cfg.session_hours * 3600)
        await self.sync()
        log.info("sesja: %s (%s) -> %s", mac, ip, device["label"] or device["name"])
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
            log.info("koniec sesji: %s -> %s", s["mac"], s["label"] or s["name"])
            self.responder.announce(s["mac"], devices[s["device_id"]], goodbye=True)
        if self.cfg.stop_playback:
            for device_id in {s["device_id"] for s in sessions} - still_used:
                self.spawn(self._stop_playback(devices[device_id]))

    async def _stop_playback(self, device):
        try:
            if await castv2.stop_playback(device["ip"], device["port"]):
                log.info("zatrzymano odtwarzanie na %s", device["label"] or device["name"])
        except (OSError, ValueError, KeyError, EOFError, asyncio.TimeoutError) as e:
            log.warning("nie udało się zatrzymać odtwarzania na %s: %r", device["ip"], e)

    async def checkout(self, device_id):
        """End every session on a device and issue a new code."""
        self.db.rotate_code(device_id)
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
