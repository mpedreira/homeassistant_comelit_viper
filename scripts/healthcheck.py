#!/usr/bin/env python3
"""
Comelit VIPER health check for Uptime Kuma (Push monitor).

Does a read-only session against the MnWi bridge (TCP 64100):
connect -> authenticate (UAUT) -> get-configuration (UCFG) -> disconnect.
It never opens the door. The result is pushed to an Uptime Kuma
"Push" monitor as up/down, with the round-trip time as ping.

Usage (cron every minute, for example):

    COMELIT_HOST=192.168.1.X \
    COMELIT_TOKEN=xxxx \
    KUMA_PUSH_URL="https://kuma.example/api/push/AbCdEf" \
    python3 healthcheck.py

Without KUMA_PUSH_URL it just prints the result and exits 0 (up) / 1 (down),
so it can also be used as a plain check.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

# client.py only depends on the stdlib, so load it straight from disk.
_CANDIDATES = [
    Path(__file__).resolve().parent.parent / "custom_components" / "comelit_viper" / "client.py",
    Path("/config/custom_components/comelit_viper/client.py"),
    Path("/root/homeassistant/custom_components/comelit_viper/client.py"),
]


def _load_client(explicit: str | None):
    paths = [Path(explicit)] if explicit else _CANDIDATES
    for p in paths:
        if p.is_file():
            spec = importlib.util.spec_from_file_location("comelit_viper_client", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    sys.exit(f"client.py not found (tried: {', '.join(map(str, paths))}); use --client")


async def check(mod, host: str, port: int, token: str, with_config: bool) -> tuple[bool, str, int]:
    client = mod.IconaBridgeClient(host, port)
    t0 = time.monotonic()
    try:
        await client.connect()
        code = await asyncio.wait_for(client.authenticate(token), timeout=10)
        if code != 200:
            return False, f"auth rejected (code={code})", _ms(t0)
        if with_config:
            cfg = await asyncio.wait_for(client.get_config(), timeout=10)
            if not cfg or mod.extract_door_config(cfg) is None:
                return False, "config without door", _ms(t0)
        return True, "OK", _ms(t0)
    except asyncio.TimeoutError:
        return False, "timeout waiting for response", _ms(t0)
    except Exception as exc:  # noqa: BLE001 - any failure means "down"
        return False, f"{type(exc).__name__}: {exc}", _ms(t0)
    finally:
        await client.disconnect()


def _ms(t0: float) -> int:
    return int((time.monotonic() - t0) * 1000)


def push(url: str, ok: bool, msg: str, ping: int) -> None:
    # Drop any query the user pasted from Kuma (status=up&msg=OK&ping=).
    base = url.split("?", 1)[0]
    qs = urllib.parse.urlencode({"status": "up" if ok else "down", "msg": msg[:200], "ping": ping})
    with urllib.request.urlopen(f"{base}?{qs}", timeout=10) as r:
        r.read()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default=os.environ.get("COMELIT_HOST", ""))
    ap.add_argument("--port", type=int, default=int(os.environ.get("COMELIT_PORT", "64100")))
    ap.add_argument("--token", default=os.environ.get("COMELIT_TOKEN", ""))
    ap.add_argument("--push-url", default=os.environ.get("KUMA_PUSH_URL", ""))
    ap.add_argument("--auth-only", action="store_true", help="skip get-configuration")
    ap.add_argument("--client", help="path to custom_components/comelit_viper/client.py")
    args = ap.parse_args()

    if not args.host or not args.token:
        sys.exit("Set COMELIT_HOST and COMELIT_TOKEN (or --host / --token)")

    mod = _load_client(args.client)
    ok, msg, ping = asyncio.run(check(mod, args.host, args.port, args.token, not args.auth_only))
    print(f"{'UP' if ok else 'DOWN'} {ping}ms {msg}")

    if args.push_url:
        try:
            push(args.push_url, ok, msg, ping)
        except Exception as exc:  # noqa: BLE001
            print(f"push to Uptime Kuma failed: {exc}", file=sys.stderr)
            sys.exit(2)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
