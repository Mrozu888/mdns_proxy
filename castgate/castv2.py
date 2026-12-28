"""Minimal Cast v2 client: stops whatever is playing when a guest session ends."""

import asyncio
import json
import ssl
import struct

CONNECTION = "urn:x-cast:com.google.cast.tp.connection"
RECEIVER = "urn:x-cast:com.google.cast.receiver"


def _varint(n):
    out = bytearray()
    while n > 0x7F:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def encode(namespace, data):
    """CastMessage protobuf with a 4-byte length prefix."""
    body = b"\x08\x00"
    for number, text in ((2, "sender-0"), (3, "receiver-0"), (4, namespace)):
        raw = text.encode()
        body += _varint(number << 3 | 2) + _varint(len(raw)) + raw
    raw = json.dumps(data).encode()
    body += b"\x28\x00" + _varint(6 << 3 | 2) + _varint(len(raw)) + raw
    return struct.pack("!I", len(body)) + body


def decode(body):
    """Return (namespace, JSON payload) of a CastMessage."""
    fields, i = {}, 0

    def varint():
        nonlocal i
        value = shift = 0
        while True:
            byte = body[i]
            i += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if byte < 0x80:
                return value

    while i < len(body):
        tag = varint()
        if tag & 7 == 0:
            fields[tag >> 3] = varint()
        elif tag & 7 == 2:
            size = varint()
            fields[tag >> 3] = body[i:i + size]
            i += size
        else:
            raise ValueError("unexpected wire type")
    return fields.get(4, b"").decode(), json.loads(fields.get(6) or b"{}")


async def _session(ip, port, stop):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Chromecasts use self-signed certificates
    reader, writer = await asyncio.open_connection(ip, port, ssl=ctx)
    try:
        writer.write(encode(CONNECTION, {"type": "CONNECT"}))
        writer.write(encode(RECEIVER, {"type": "GET_STATUS", "requestId": 1}))
        await writer.drain()
        running = None
        while True:
            size = struct.unpack("!I", await reader.readexactly(4))[0]
            if size > 1 << 20:
                raise ValueError("oversized message")
            namespace, data = decode(await reader.readexactly(size))
            if namespace != RECEIVER or data.get("type") != "RECEIVER_STATUS":
                continue
            if running is not None:
                return running
            apps = [a for a in data.get("status", {}).get("applications", []) if not a.get("isIdleScreen")]
            running = [str(a.get("displayName") or a.get("appId") or "?")[:64] for a in apps]
            if not stop or not apps:
                return running
            for app in apps:
                writer.write(encode(RECEIVER, {"type": "STOP", "requestId": 2, "sessionId": app["sessionId"]}))
            await writer.drain()
    finally:
        writer.close()


async def running_apps(ip, port=8009, timeout=5):
    """Names of the apps on screen; empty when the device is idle."""
    return await asyncio.wait_for(_session(ip, port, False), timeout)


async def stop_playback(ip, port=8009, timeout=8):
    """Stop whatever is playing. Returns the names of the stopped apps."""
    return await asyncio.wait_for(_session(ip, port, True), timeout)
