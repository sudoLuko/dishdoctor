"""A report of a wrong answer, for a person to read, shorten and post themselves. Nothing is sent from here.

A report is public, so it holds less than the ordinary answers do: device names and home addresses go too. The
measurements are picked one by one, so that anything new in a device's reply stays out until someone adds it here.
"""

from __future__ import annotations

import importlib.metadata
import json
import platform
import re
from typing import Any

from . import __version__, app, redact, render
from .client import DISH_TARGET, ROUTER_TARGET, DeviceError
from .diagnose import ACCOUNT_CODES, Evidence, judge
from .probe import Ping, Unsupported
from .values import number

USUAL = {target.partition(":")[0] for target in (DISH_TARGET, ROUTER_TARGET)}  # the same in most homes
_ADDRESS = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_QUOTED = re.compile(r'"[^"\n]*"')  # names and messages from devices are always printed inside double quotes
_ZONE = re.compile(r"UTC[+-]\d\d:\d\d")
_ZONE_NAME = re.compile(
    r"(?<=\d\d:\d\d:\d\d) (?:[A-Z][A-Za-z]{1,4}\b|[+-]\d\d(?:\d\d)?\b)"
)  # shown when the clocks change
_ACCOUNT = re.compile(
    "|".join([*map(re.escape, ACCOUNT_CODES.values()), r"[\w ]+ \(dishdoctor does not know this code\)"])
)
TESTED = {"1.1.1.1", "8.8.8.8"}


def public(text: str) -> str:
    """Take out what is fine to show the owner, but not everyone."""
    for target in {app.dish_target(), *app.router_targets(None)} - {DISH_TARGET, ROUTER_TARGET}:  # set by the user
        text = text.replace(redact.text(target), "<home address>")
    text = _ACCOUNT.sub("<account detail>", _QUOTED.sub('"<hidden>"', text))
    text = _ZONE.sub("time zone hidden", _ZONE_NAME.sub("", text))
    return _ADDRESS.sub(lambda match: match[0] if match[0] in USUAL | TESTED else "<home address>", text)


def _ping(result: Ping) -> dict[str, Any]:
    shown: dict[str, Any] = {"sent": result.sent, "received": result.received}
    if result.times_ms:
        shown["ms"] = [round(ms) for ms in result.times_ms]
    if result.answered and not all(result.answered):
        shown["answered"] = "".join("x" if answered else "." for answered in result.answered)
    return shown


def measurements(e: Evidence) -> dict[str, Any]:
    dish, router = e.dish or {}, e.router or {}
    rounds = {"early": e.early, "main": e.pings} | {f"short {n}": each for n, each in enumerate(e.between, 1)}
    return {
        "wifi": e.network.wifi,
        "vpn": e.network.vpn,
        "pings": {name: {step: _ping(result) for step, result in pings.items()} for name, pings in rounds.items()},
        "names": {
            "ok": e.dns and e.dns.ok,
            "ms": e.dns and e.dns.ms and round(e.dns.ms),
            "failed_first": e.dns_failed_first,
            "direct_ok": e.dns_direct and e.dns_direct.ok,
        },
        "web": e.traffic and {key: getattr(e.traffic, key) for key in ("opened", "verified", "ipv6", "sign_in_page")},
        "computer_hears_router_dbm": e.wifi and e.wifi.signal_dbm,
        "router": e.router is not None and _device(router),
        "dish": e.dish is not None
        and _device(dish) | {key: number(dish.get(key)) for key in ("popPingDropRate", "popPingLatencyMs")},
        "devices_lost_during_test": e.cut_off,
    }


def _device(status: dict[str, Any]) -> dict[str, Any]:
    info = status.get("deviceInfo") or {}
    return {
        "hardware": public(redact.name(info.get("hardwareVersion"))),
        "software": public(redact.name(info.get("softwareVersion"))),
        "alerts": sorted(redact.code(key) for key, on in (status.get("alerts") or {}).items() if on is True),
    }


def where_to_post() -> str:
    """Where to post it, from the package's own description."""
    try:
        links = importlib.metadata.metadata("dishdoctor").get_all("Project-URL") or []
    except importlib.metadata.PackageNotFoundError:
        links = []
    return next((link.partition(", ")[2] for link in links if link.startswith("Wrong answer, ")), "")


def build() -> str:
    evidence = app.gather()
    now = render.diagnosis(judge(evidence))
    try:
        earlier = render.history(*app.what_happened())
    except (DeviceError, ValueError, Unsupported) as exc:
        earlier = f"Not available: {exc}"
    measured = json.dumps(measurements(evidence), separators=(",", ":"))
    system = f"{platform.system()} {platform.release()}, Python {platform.python_version()}"
    parts = [
        f"dishdoctor {__version__} on {system}",
        f"## Now\n\n```\n{public(now)}\n```",
        f"## The last 12 hours\n\n```\n{public(earlier)}\n```",
        f"## Measurements\n\n```\n{measured}\n```",
    ]
    return "\n\n".join(parts)
