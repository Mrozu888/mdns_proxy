"""Admin password storage and rate limiting."""

import hashlib
import hmac
import os
import secrets
import time
from collections import deque


def _digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def hash_file(state_dir):
    return os.path.join(state_dir, "admin.hash")


def set_password(state_dir, password):
    salt = secrets.token_bytes(16)
    os.makedirs(state_dir, exist_ok=True)
    path = hash_file(state_dir)
    tmp = path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(f"{salt.hex()}:{_digest(password, salt).hex()}\n")
    owner = os.stat(state_dir)
    if os.geteuid() == 0:  # run through sudo, read by the service user
        os.chown(tmp, owner.st_uid, owner.st_gid)
    os.replace(tmp, path)


def check_password(state_dir, password):
    try:
        with open(hash_file(state_dir)) as f:
            salt, digest = f.read().strip().split(":")
    except (OSError, ValueError):
        return False
    return hmac.compare_digest(_digest(password, bytes.fromhex(salt)), bytes.fromhex(digest))


class Limiter:
    """At most `limit` failures per key in a sliding window."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.hits = {}

    def _recent(self, key):
        q = self.hits.get(key)
        if q is None:
            return 0
        while q and q[0] <= time.monotonic() - self.window:
            q.popleft()
        if not q:
            del self.hits[key]
        return len(q)

    def blocked(self, key):
        return self._recent(key) >= self.limit

    def hit(self, key):
        if len(self.hits) > 10000:
            for k in list(self.hits):
                self._recent(k)
        self.hits.setdefault(key, deque()).append(time.monotonic())
