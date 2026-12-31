"""Rate the Wi-Fi link of each device the Starlink router can hear."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from . import redact
from .values import duration, number, seconds

# Rules of thumb, not Starlink's figures. Signal is in dBm, SNR in dB.
POOR_SIGNAL, WEAK_SIGNAL, FAIR_SIGNAL = -80, -70, -60
POOR_SNR, WEAK_SNR, FAIR_SNR = 10, 20, 25
MANY_SWITCHES, DAY_S = 10, 86_400.0
UNNAMED = "unnamed"
BUSY_MBPS, BUSY_SHARE = 5, 0.6  # when one device is using most of the connection

BANDS = {"RF_2GHZ": "2.4 GHz", "RF_5GHZ": "5 GHz", "RF_5GHZ_HIGH": "5 GHz (high)", "ETH": "wired"}
ORDER = ("poor", "weak", "fair", "good", "unknown", "wired")


def rate(signal: float | None, snr: float | None) -> str:
    """Judge a link by the worse of its signal and its margin over noise."""
    if signal is None and snr is None:
        return "unknown"
    signal = 0 if signal is None else signal
    snr = FAIR_SNR - 1 if snr is None else snr  # not known to be good, so do not call it good
    if signal <= POOR_SIGNAL or snr < POOR_SNR:
        return "poor"
    if signal <= WEAK_SIGNAL or snr < WEAK_SNR:
        return "weak"
    if signal <= FAIR_SIGNAL or snr < FAIR_SNR:
        return "fair"
    return "good"


@dataclass
class WifiDevice:
    name: str
    address: str | None
    band: str
    rating: str
    signal_dbm: float | None = None
    snr_db: float | None = None
    link_down_mbps: float | None = None  # what the radio link could carry, not what is being used
    link_up_mbps: float | None = None
    using_down_mbps: float | None = None  # average over the last 15 seconds
    using_up_mbps: float | None = None
    connected_s: float | None = None
    band_switches: int = 0
    this_computer: bool = False
    notes: list[str] = field(default_factory=list)


def label(client: dict[str, Any]) -> str:
    chosen = redact.name(client.get("givenName") or client.get("name"))
    return chosen or UNNAMED


def address(client: dict[str, Any]) -> str | None:
    """The device's home address. Anything else is hidden, since a public address identifies the house."""
    try:
        return redact.text(str(ipaddress.ip_address(client.get("ipAddress", ""))))
    except ValueError:
        return None


def usage(client: dict[str, Any], way: str) -> float | None:
    """Traffic in Mbps, if known. "rxStats" is the device's download and "txStats" its upload."""
    if (number(client.get("associatedTimeS")) or 99) < 15:  # an average over 15 s, seen at 500 Mbps after 3 s
        return None
    mbps = number(client.get(way, {}).get("throughputMbpsLast15sAvg"))
    return None if mbps is None else max(0.0, mbps)


def busiest(clients: list[dict[str, Any]], dish_mbps: float) -> tuple[str, float, float] | None:
    """The device doing most of the downloading, if one is: (name, its Mbps, the total)."""
    used = sorted(
        ((usage(c, "rxStats") or 0.0, label(c)) for c in clients if c.get("role") != "CONTROLLER"), reverse=True
    )
    total = max(sum(mbps for mbps, _ in used), dish_mbps)
    if not used or used[0][0] < BUSY_MBPS or used[0][0] < BUSY_SHARE * total:
        return None
    return used[0][1], used[0][0], total


def names(clients: list[dict[str, Any]], own_address: str | None = None) -> dict[str, str]:
    """Map the router's client ids, as used in its event log, to printable names."""
    return {
        str(client["clientId"]): f'"{label(client)}" at {address(client) or "no address"}'
        + (" (this computer)" if own_address and client.get("ipAddress") == own_address else "")
        for client in clients
        if "clientId" in client
    }


def switch_counts(router_history: dict[str, Any] | None) -> tuple[Counter[str], Counter[tuple[str, bool]], float]:
    """Band changes per device in the last day, those to or from 2.4 GHz, and how much of that day the log covers.

    The log keeps a number of events, so it can hold hours or many days. Older changes say little about now.
    """
    log = (router_history or {}).get("eventLog", {})
    events = [(seconds(event.get("startTimestampNs")), event) for event in log.get("events", [])]
    now = seconds(log.get("currentTimestampNs")) or max((start for start, _ in events), default=0.0)
    recent = [(start, event) for start, event in events if start >= now - DAY_S]
    counts: Counter[str] = Counter()
    slower: Counter[tuple[str, bool]] = Counter()  # whether 2.4 GHz was involved; if not, between two 5 GHz bands
    for _, event in recent:
        change = event.get("clientSwitchingBandMetadata", {})
        client = change.get("clientId")
        if client is not None:
            counts[str(client)] += 1
            bands = (change.get("fromBand"), change.get("toBand"))
            if all(bands):
                slower[str(client), "RF_2GHZ" in bands] += 1
    covered = DAY_S if len(recent) < len(events) else now - min((start for start, _ in recent), default=now)
    return counts, slower, covered


def devices(
    clients: list[dict[str, Any]],
    router_history: dict[str, Any] | None = None,
    own_address: str | None = None,
) -> list[WifiDevice]:
    """List connected devices, worst Wi-Fi first."""
    switches, slower, covered = switch_counts(router_history)
    within = f" in the last {duration(covered)}" if covered > 0 else ""
    result = []
    for client in clients:
        if client.get("role") == "CONTROLLER":  # the router itself
            continue
        wired = client.get("iface") == "ETH"
        signal = None if wired else number(client.get("signalStrength"))
        snr = None if wired else number(client.get("snr"))
        moved = switches[str(client.get("clientId"))]
        # Counted from the device's side: its "rx" is what it downloads. Checked against a Mac's own counters.
        item = WifiDevice(
            name=label(client),
            address=address(client),
            band=BANDS.get(str(client.get("iface")), "unknown"),
            rating="wired" if wired else rate(signal, snr),
            signal_dbm=signal,
            snr_db=snr,
            link_down_mbps=number(client.get("rxStats", {}).get("rateMbpsLast15s")),
            link_up_mbps=number(client.get("txStats", {}).get("rateMbpsLast15s")),
            using_down_mbps=usage(client, "rxStats"),
            using_up_mbps=usage(client, "txStats"),
            connected_s=number(client.get("associatedTimeS")),
            band_switches=moved,
            this_computer=bool(own_address and client.get("ipAddress") == own_address),
        )
        if moved >= MANY_SWITCHES:
            count, fast = (slower[str(client.get("clientId")), kind] for kind in (True, False))
            slow = f", {count} of them to or from the slower 2.4 GHz" if count else ""
            slow = ", always between two 5 GHz bands" if fast == moved else slow
            item.notes.append(f"changed Wi-Fi band {moved} times{within}{slow}")
        if client.get("alerts", {}).get("throughputLimited"):
            item.notes.append("the router marks its speed as limited and does not say why")
        if item.connected_s is not None and item.connected_s < 300:
            item.notes.append(f"joined {duration(item.connected_s)} ago")
        result.append(item)
    return sorted(result, key=lambda d: (ORDER.index(d.rating), d.signal_dbm or 0))
