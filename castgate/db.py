"""SQLite storage for devices and guest sessions."""

import os
import secrets
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    model TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    vip TEXT NOT NULL UNIQUE,
    code TEXT NOT NULL UNIQUE,
    instance BLOB NOT NULL,
    host BLOB NOT NULL,
    txt BLOB NOT NULL,
    last_seen REAL NOT NULL,
    mac TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    ip TEXT NOT NULL,
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    UNIQUE (mac, device_id)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    device_id TEXT NOT NULL DEFAULT '',
    device TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL
);
"""


class DB:
    def __init__(self, path, code_length=6):
        if path != ":memory:":
            os.makedirs(os.path.dirname(path), exist_ok=True)
        self.code_length = code_length
        self.con = sqlite3.connect(path, isolation_level=None)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self.con.execute("PRAGMA journal_mode = WAL")
        self.con.executescript(SCHEMA)
        if "mac" not in {r["name"] for r in self.con.execute("PRAGMA table_info(devices)")}:
            self.con.execute("ALTER TABLE devices ADD COLUMN mac TEXT NOT NULL DEFAULT ''")

    def _all(self, sql, *args):
        return [dict(r) for r in self.con.execute(sql, args)]

    def _one(self, sql, *args):
        row = self.con.execute(sql, args).fetchone()
        return dict(row) if row else None

    # Devices

    def devices(self):
        return self._all("SELECT * FROM devices ORDER BY label = '', label, name, id")

    def device(self, device_id):
        return self._one("SELECT * FROM devices WHERE id = ?", device_id)

    def device_by_code(self, code):
        return self._one("SELECT * FROM devices WHERE code = ?", code)

    def new_code(self):
        while True:
            code = "".join(secrets.choice("0123456789") for _ in range(self.code_length))
            if not self.device_by_code(code):
                return code

    def add_device(self, dev, vip):
        self.con.execute(
            "INSERT INTO devices (id, name, model, ip, port, vip, code, instance, host, txt, last_seen, mac)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (dev.id, dev.name, dev.model, dev.ip, dev.port, vip, self.new_code(),
             dev.instance, dev.host, dev.txt, time.time(), dev.mac),
        )

    def refresh_device(self, dev):
        self.con.execute(
            "UPDATE devices SET name=?, model=?, ip=?, port=?, instance=?, host=?, txt=?, last_seen=?, mac=?"
            " WHERE id=?",
            (dev.name, dev.model, dev.ip, dev.port, dev.instance, dev.host, dev.txt,
             time.time(), dev.mac, dev.id),
        )

    def touch_device(self, device_id, ip, mac):
        self.con.execute("UPDATE devices SET ip=?, mac=?, last_seen=? WHERE id=?",
                         (ip, mac, time.time(), device_id))

    def rename_device(self, old, new):
        """Give a device its real ID, keeping its label, code, address and sessions."""
        self.con.execute("BEGIN")
        self.con.execute("PRAGMA defer_foreign_keys = ON")
        self.con.execute("UPDATE devices SET id=? WHERE id=?", (new, old))
        self.con.execute("UPDATE sessions SET device_id=? WHERE device_id=?", (new, old))
        self.con.execute("UPDATE events SET device_id=? WHERE device_id=?", (new, old))
        self.con.execute("COMMIT")

    def set_label(self, device_id, label):
        self.con.execute("UPDATE devices SET label=? WHERE id=?", (label, device_id))

    def rotate_code(self, device_id):
        self.con.execute("UPDATE devices SET code=? WHERE id=?", (self.new_code(), device_id))

    def delete_device(self, device_id):
        self.con.execute("DELETE FROM devices WHERE id=?", (device_id,))

    # Sessions

    def sessions(self):
        return self._all(
            "SELECT s.*, d.vip, d.name, d.label FROM sessions s JOIN devices d ON d.id = s.device_id"
            " ORDER BY s.created"
        )

    def add_session(self, mac, ip, device_id, expires):
        self.con.execute(
            "INSERT INTO sessions (mac, ip, device_id, created, expires) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT (mac, device_id) DO UPDATE SET ip=excluded.ip, expires=excluded.expires",
            (mac, ip, device_id, time.time(), expires),
        )

    def move_sessions(self, mac, ip):
        cur = self.con.execute("UPDATE sessions SET ip=? WHERE mac=? AND ip<>?", (ip, mac, ip))
        return cur.rowcount > 0

    def delete_session(self, session_id):
        self.con.execute("DELETE FROM sessions WHERE id=?", (session_id,))

    # Activity log

    def add_event(self, kind, text, device=None):
        self.con.execute(
            "INSERT INTO events (ts, kind, device_id, device, text) VALUES (?, ?, ?, ?, ?)",
            (time.time(), kind, device["id"] if device else "",
             (device["label"] or device["name"]) if device else "", text),
        )

    def events(self, device_id=None, limit=300):
        if device_id:
            return self._all("SELECT * FROM events WHERE device_id=? ORDER BY id DESC LIMIT ?", device_id, limit)
        return self._all("SELECT * FROM events ORDER BY id DESC LIMIT ?", limit)

    def prune_events(self, days=14, keep=20000):
        self.con.execute("DELETE FROM events WHERE ts < ? OR id <= (SELECT MAX(id) FROM events) - ?",
                         (time.time() - days * 86400, keep))
