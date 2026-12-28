"""What the router's own tests say about the last few minutes.

It pings Starlink, Google and Cloudflare all the time and keeps 15 minutes of results in
15-second steps. That separates trouble at Starlink, on the wider internet, with IPv6 and with DNS.
"""

from __future__ import annotations

from typing import Any

from .values import number, unwrap_ring

STEPS = 8  # the last two minutes
FAILING, DNS_FAILING = 0.10, 0.5
PLACES = ("pop", "google", "cloudflare")


def _loss(history: dict[str, Any], field: str) -> float | None:
    ordered = unwrap_ring(history.get(field, []), int(number(history.get("currentIndex15s")) or 0))
    values = [value for value in map(number, ordered[-STEPS:]) if value is not None]
    return sum(values) / len(values) if values else None


def _dns_loss(history: dict[str, Any]) -> float | None:
    """The newest result of the best resolver. DNS is only tested every five minutes, and is blank in between."""
    newest = []
    for resolver in history.get("dnsResolverDropRate", {}).values():
        ordered = unwrap_ring(resolver.get("dropRateLast15s", []), int(number(history.get("currentIndex15s")) or 0))
        values = [value for value in map(number, ordered) if value is not None]
        newest += values[-1:]
    return min(newest) if newest else None


def troubles(history: dict[str, Any] | None) -> list[str]:
    if not history:
        return []
    loss = {(p, v): _loss(history, f"{p}Ipv{v}PingDropRateLast15s") for p in PLACES for v in (4, 6)}

    def failing(place: str, version: int) -> bool:
        return (loss[place, version] or 0) >= FAILING

    if failing("pop", 4):
        return [f"The Starlink router itself is losing {loss['pop', 4]:.0%} of its pings to Starlink"]
    found = []
    if failing("google", 4) and failing("cloudflare", 4):
        found.append("The Starlink router reaches Starlink, but not Google or Cloudflare reliably")
    elif all(failing(place, 6) for place in PLACES):
        found.append("The Starlink router is losing IPv6 pings while IPv4 is fine, which can make some sites slow")
    if (_dns_loss(history) or 0) >= DNS_FAILING:
        found.append("The Starlink router could not look up names when it last tried, up to five minutes ago")
    return found
