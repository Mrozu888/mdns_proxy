"""castgate run | doctor | passwd"""

import argparse
import asyncio
import getpass
import logging
import os
import signal
import sys
import time

from . import __version__, auth, config, system
from .db import DB


async def serve(cfg):
    from . import web
    from .gate import Gate

    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    gate = Gate(cfg, DB(os.path.join(cfg.state_dir, "castgate.db"), cfg.code_length))
    await gate.start()
    runners = await web.serve(gate)
    logging.info("panel admina, dodatkowo dozwolone sieci: %s", ", ".join(map(str, cfg.admin_allow)) or "brak")
    logging.info("portal: port %s, panel admina: port %s", cfg.portal_port, cfg.admin_port)
    await stop.wait()
    for runner in runners:
        await runner.cleanup()
    await gate.close()


async def doctor(cfg):
    failed = False

    def report(ok, text, hint=""):
        nonlocal failed
        failed |= not ok
        print(("[ OK ] " if ok else "[BŁĄD] ") + text + (f"\n       {hint}" if hint and not ok else ""))

    nets = {}
    for title, name in (("gości", cfg.guest_interface), ("Chromecastów", cfg.cast_interface)):
        try:
            nets[title] = await system.interface(name, cfg.in_pool)
            report(True, f"interfejs {title}: {name}, {nets[title].ip}, sieć {nets[title].network}")
        except (system.CommandError, StopIteration) as e:
            report(False, f"interfejs {title}: {name}", str(e) or "nie istnieje")
    if "gości" in nets:
        ok = cfg.vip_first in nets["gości"].network and cfg.vip_last in nets["gości"].network
        report(ok, f"pula adresów {cfg.vip_first}-{cfg.vip_last}", "pula musi należeć do sieci gości")
    code, _ = await system.run("systemctl", "is-active", "--quiet", "castgate", check=False)
    report(code == 0, "usługa castgate działa", "sprawdź: sudo journalctl -u castgate -n 50")
    code, _ = await system.run("nft", "list", "table", "ip", "castgate", check=False)
    report(code == 0, "reguły firewalla są załadowane", "uruchom doctor przez sudo i sprawdź usługę")
    code, _ = await system.run("systemctl", "is-active", "--quiet", "avahi-daemon", check=False)
    if code == 0:
        try:
            with open("/etc/avahi/avahi-daemon.conf") as f:
                reflector = "enable-reflector=yes" in f.read().replace(" ", "")
        except OSError:
            reflector = False
        report(not reflector, "avahi nie przekazuje mDNS", "wyłącz enable-reflector, bo pokaże gościom wszystko")
    path = os.path.join(cfg.state_dir, "castgate.db")
    devices = DB(path).devices() if os.path.exists(path) else []
    report(bool(devices), f"znalezione Chromecasty: {len(devices)}",
           "sprawdź tag VLAN na karcie serwera i izolację klientów Wi-Fi")
    for d in devices:
        age = int(time.time() - d["last_seen"])
        print(f"       {d['label'] or d['name']}: {d['ip']} -> {d['vip']}, widziany {age} s temu")
    return 1 if failed else 0


def passwd(cfg):
    if sys.stdin.isatty():
        password = getpass.getpass("Nowe hasło administratora: ")
        if password != getpass.getpass("Powtórz hasło: "):
            sys.exit("Hasła są różne.")
    else:
        password = sys.stdin.readline().rstrip("\n")
    if len(password) < 8:
        sys.exit("Hasło musi mieć co najmniej 8 znaków.")
    auth.set_password(cfg.state_dir, password)
    print("Hasło zapisane.")


def main():
    parser = argparse.ArgumentParser(prog="castgate")
    parser.add_argument("-c", "--config", default=config.DEFAULT_PATH)
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("command", choices=["run", "doctor", "passwd"],
                        help="run: usługa, doctor: diagnostyka, passwd: zmiana hasła panelu")
    args = parser.parse_args()
    try:
        cfg = config.load(args.config)
        if args.command == "run":
            logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
            asyncio.run(serve(cfg))
        elif args.command == "doctor":
            sys.exit(asyncio.run(doctor(cfg)))
        else:
            passwd(cfg)
    except (config.ConfigError, system.CommandError, OSError) as e:
        sys.exit(f"castgate: {e}")
