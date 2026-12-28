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
    last_seen REAL NOT NULL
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
            "INSERT INTO devices (id, name, model, ip, port, vip, code, instance, host, txt, last_seen)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (dev.id, dev.name, dev.model, dev.ip, dev.port, vip, self.new_code(),
             dev.instance, dev.host, dev.txt, time.time()),
        )

    def refresh_device(self, dev):
        self.con.execute(
            "UPDATE devices SET name=?, model=?, ip=?, port=?, instance=?, host=?, txt=?, last_seen=?"
            " WHERE id=?",
            (dev.name, dev.model, dev.ip, dev.port, dev.instance, dev.host, dev.txt,
             time.time(), dev.id),
        )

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
