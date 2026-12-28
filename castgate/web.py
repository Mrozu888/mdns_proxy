"""Guest portal and admin panel, served on separate ports."""

import ipaddress
import os
import secrets
import time
from datetime import datetime

import segno
from aiohttp import web
from jinja2 import Environment, FileSystemLoader

from . import auth, system
from .gate import ONLINE_WINDOW

TEXT = {
    "pl": {
        "title": "Castowanie na telewizor",
        "intro": "Wpisz kod z karty w pokoju, aby połączyć telefon z telewizorem.",
        "code": "Kod", "connect": "Połącz", "disconnect": "Rozłącz",
        "connected": "Połączono", "until": "Dostęp do",
        "how": "Otwórz YouTube, Netflix lub inną aplikację i dotknij ikony Cast.",
        "tip": "Nie widzisz ikony? Zamknij aplikację całkowicie i otwórz ją ponownie. Na iPhonie zezwól aplikacji na dostęp do sieci lokalnej.",
        "another": "Dodaj kolejny telewizor",
        "bad_code": "Nieprawidłowy kod. Sprawdź go i spróbuj ponownie.",
        "blocked": "Zbyt wiele prób. Odczekaj kilka minut.",
        "no_wifi": "Połącz telefon z hotelowym Wi-Fi, wyłącz VPN i odśwież stronę.",
    },
    "en": {
        "title": "Cast to your TV",
        "intro": "Enter the code from the card in your room to link your phone to the TV.",
        "code": "Code", "connect": "Connect", "disconnect": "Disconnect",
        "connected": "Connected", "until": "Access until",
        "how": "Open YouTube, Netflix or another app and tap the Cast icon.",
        "tip": "No icon? Fully close the app and open it again. On iPhone, allow the app to access the local network.",
        "another": "Add another TV",
        "bad_code": "Wrong code. Check it and try again.",
        "blocked": "Too many attempts. Please wait a few minutes.",
        "no_wifi": "Connect your phone to the hotel Wi-Fi, turn off any VPN and reload this page.",
    },
}

KINDS = {"device": "Urządzenie", "phone": "Telefon", "session": "Sesja", "traffic": "Ruch",
         "app": "Aplikacja", "denied": "Odmowa"}

env = Environment(
    loader=FileSystemLoader(os.path.join(os.path.dirname(__file__), "templates")), autoescape=True
)


def size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1000


env.filters["size"] = size
env.filters["clock"] = lambda ts: datetime.fromtimestamp(ts).strftime("%d.%m %H:%M:%S")
env.filters["when"] = lambda ts: datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M")


def page(template, status=200, **ctx):
    return web.Response(text=env.get_template(template).render(**ctx), content_type="text/html",
                        status=status)


@web.middleware
async def headers(request, handler):
    try:
        response = await handler(request)
    except web.HTTPException as e:
        e.headers.update(SECURITY)
        raise
    response.headers.update(SECURITY)
    return response


SECURITY = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                               "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
}


def portal_app(gate):
    per_phone = auth.Limiter(5, 300)
    # MACs are easy to change, so guessing is also limited across all phones.
    overall = auth.Limiter(60, 60)

    def language(request):
        first = request.headers.get("Accept-Language", "pl")[:2].lower()
        return first if first in TEXT else "en"

    async def client(request):
        ip = request.remote
        if ipaddress.ip_address(ip) not in gate.guest.network:
            return None, ip
        return await system.mac_of(gate.guest.name, ip), ip

    def render(request, mac, error=None, status=200):
        lang = language(request)
        now = time.time()
        sessions = [s for s in gate.db.sessions() if s["mac"] == mac and s["expires"] > now]
        code = request.query.get("code", "")
        return page("portal.html", status, t=TEXT[lang], lang=lang, sessions=sessions,
                    error=error and TEXT[lang][error], reachable=mac is not None,
                    code=code if code.isdigit() else "", length=gate.cfg.code_length)

    async def index(request):
        mac, _ = await client(request)
        return render(request, mac, None if mac else "no_wifi")

    async def connect(request):
        mac, ip = await client(request)
        if mac is None:
            return render(request, None, "no_wifi", 403)
        if per_phone.blocked(mac) or overall.blocked("all"):
            return render(request, mac, "blocked", 429)
        code = "".join(c for c in str((await request.post()).get("code", "")) if c in "0123456789")
        if not await gate.connect(code, mac, ip):
            per_phone.hit(mac)
            overall.hit("all")
            gate.event("denied", f"telefon {mac} ({ip}) podał błędny kod")
            return render(request, mac, "bad_code", 400)
        raise web.HTTPSeeOther("/")

    async def disconnect(request):
        mac, _ = await client(request)
        wanted = str((await request.post()).get("session", ""))
        await gate.end_sessions([s for s in gate.db.sessions() if s["mac"] == mac and str(s["id"]) == wanted])
        raise web.HTTPSeeOther("/")

    app = web.Application(middlewares=[headers], client_max_size=4096)
    app.add_routes([web.get("/", index), web.post("/connect", connect), web.post("/disconnect", disconnect)])
    return app


def panel_allowed(ip, allow, guest_net, cast_net):
    """Guests and Chromecasts share networks with this server, so they are refused by default."""
    ip = ipaddress.ip_address(ip)
    if ip.is_loopback or any(ip in n for n in allow):
        return True
    return ip not in guest_net and ip not in cast_net


def admin_app(gate):
    cfg = gate.cfg
    tokens = {}
    failures = auth.Limiter(5, 300)
    lifetime = 12 * 3600

    @web.middleware
    async def guard(request, handler):
        if not panel_allowed(request.remote, cfg.admin_allow, gate.guest.network, gate.cast.network):
            raise web.HTTPForbidden(text=(
                f"Panel jest niedostępny z Twojego adresu: {request.remote}\n\n"
                "Dopisz ten adres lub jego sieć do allow w sekcji [admin] pliku /etc/castgate/config.toml,\n"
                "a potem uruchom: sudo systemctl restart castgate\n"))
        if request.path != "/login" and tokens.get(request.cookies.get("castgate", ""), 0) < time.time():
            raise web.HTTPSeeOther("/login")
        return await handler(request)

    async def login_form(request):
        return page("login.html")

    async def login(request):
        if failures.blocked(request.remote):
            return page("login.html", 429, error="Zbyt wiele prób. Odczekaj 5 minut.")
        password = str((await request.post()).get("password", ""))
        if not auth.check_password(cfg.state_dir, password):
            failures.hit(request.remote)
            return page("login.html", 401, error="Nieprawidłowe hasło.")
        now = time.time()
        for t in [t for t, exp in tokens.items() if exp < now]:
            del tokens[t]
        token = secrets.token_urlsafe(32)
        tokens[token] = now + lifetime
        response = web.HTTPSeeOther("/")
        response.set_cookie("castgate", token, max_age=lifetime, httponly=True, samesite="Strict")
        raise response

    async def logout(request):
        tokens.pop(request.cookies.get("castgate", ""), None)
        raise web.HTTPSeeOther("/login")

    def device_list():
        now = time.time()
        devices = gate.db.devices()
        for d in devices:
            d["online"] = now - d["last_seen"] < ONLINE_WINDOW
            d["sessions"] = []
            d["stat"] = gate.stat(d["id"])
        by_id = {d["id"]: d for d in devices}
        for s in gate.db.sessions():
            by_id[s["device_id"]]["sessions"].append(s)
        return devices

    async def index(request):
        others = sorted(gate.others.items(), key=lambda h: ipaddress.ip_address(h[0]))
        return page("admin.html", devices=device_list(), others=others[:50])

    async def activity(request):
        devices = device_list()
        wanted = request.query.get("device", "")
        chosen = next((d for d in devices if d["id"] == wanted), None)
        return page("activity.html", devices=[chosen] if chosen else devices, chosen=chosen,
                    events=gate.db.events(chosen and chosen["id"]), kinds=KINDS)

    def device_of(request):
        device = gate.db.device(request.match_info["id"])
        if not device:
            raise web.HTTPNotFound(text="Nie ma takiego urządzenia.")
        return device

    async def label(request):
        device = device_of(request)
        gate.db.set_label(device["id"], str((await request.post()).get("label", "")).strip()[:64])
        raise web.HTTPSeeOther("/")

    async def checkout(request):
        await gate.checkout(device_of(request)["id"])
        raise web.HTTPSeeOther("/")

    async def delete(request):
        await gate.delete_device(device_of(request)["id"])
        raise web.HTTPSeeOther("/")

    async def end(request):
        wanted = request.match_info["id"]
        await gate.end_sessions([s for s in gate.db.sessions() if str(s["id"]) == wanted])
        raise web.HTTPSeeOther("/")

    async def card(request):
        device = device_of(request)
        port = "" if cfg.portal_port == 80 else f":{cfg.portal_port}"
        url = cfg.portal_url or f"http://{gate.guest.ip}{port}"
        qr = segno.make(f"{url}/?code={device['code']}", error="m").svg_data_uri(scale=6, border=2)
        return page("card.html", device=device, url=url, qr=qr, pl=TEXT["pl"], en=TEXT["en"])

    app = web.Application(middlewares=[headers, guard], client_max_size=4096)
    app.add_routes([
        web.get("/", index), web.get("/activity", activity), web.get("/login", login_form), web.post("/login", login),
        web.post("/logout", logout), web.post("/device/{id}/label", label),
        web.post("/device/{id}/checkout", checkout), web.post("/device/{id}/delete", delete),
        web.get("/device/{id}/card", card), web.post("/session/{id}/end", end),
    ])
    return app


async def serve(gate):
    runners = []
    for app, port in ((portal_app(gate), gate.cfg.portal_port), (admin_app(gate), gate.cfg.admin_port)):
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        await web.TCPSite(runner, "0.0.0.0", port).start()
        runners.append(runner)
    return runners
