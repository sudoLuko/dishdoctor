"""The four things dishdoctor can do. The terminal command and the MCP server both call these."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any

from . import probe, redact, timeline, traffic, wifi
from .client import ALLOWED, DISH_TARGET, ROUTER_TARGET, Device, DeviceError
from .diagnose import LABELS, PING_INTERVAL_S, Diagnosis, Evidence, account_problem, judge, needs_more_pings
from .values import GPS_TO_UNIX_S, clock, number, seconds, summarize

PINGS = 40
EARLY_PINGS = 12  # in one short round. The first questions usually take 3 s, but can take 10 when Wi-Fi is bad
LOG_HOURS = 168  # a dish that has not restarted remembers events this long. The router's pings: about 12 hours
MOST_RECORDS = 50  # of a list in one answer
MAP_NOTE = (
    "This summary has no directions, so it does not say where the view is blocked. The map covers only the dish's "
    "present spot. The Starlink app shows the directions and can check another spot."
)
MOST_MB = 100_000_000  # 100 TB since the router started


def _host(target: str) -> str:
    return target.rpartition(":")[0]


def _chosen(variable: str, usual: str) -> str | None:
    """An address set by the user. The port may be left out."""
    host, _, port = os.environ.get(variable, "").strip().partition(":")
    if not host:
        return None
    port = port or usual.rpartition(":")[2]
    if not port.isdigit():
        raise ValueError(f"{variable} must look like {usual}")
    return f"{host}:{port}"


def router_targets(gateway: str | None) -> list[str]:
    """Where a Starlink router could be. It is not the gateway when it sits behind another router."""
    chosen = _chosen("DISHDOCTOR_ROUTER", ROUTER_TARGET)
    if chosen:
        return [chosen]
    first = [f"{gateway}:9000"] if gateway else []
    return list(dict.fromkeys([*first, ROUTER_TARGET]))


def dish_target() -> str:
    return _chosen("DISHDOCTOR_DISH", DISH_TARGET) or DISH_TARGET


def _fetch(role: str, targets: list[str], requests: list[str]) -> tuple[dict[str, Any], str | None, list[str]]:
    """Get several replies from the first target that answers: (replies, target, problems)."""
    problems: list[str] = []
    for target in targets:
        replies: dict[str, Any] = {}
        failed = []
        with Device(role, target) as device:
            for request in requests:
                try:
                    replies[request] = device.get(request)
                except DeviceError as exc:
                    failed.append(str(exc))
                    if exc.kind in ("unreachable", "timeout"):  # the next request would wait just as long
                        break
        if replies:
            return replies, target, failed
        problems += failed
    return {}, None, problems


def _both(gateway: str | None, router_requests: list[str], dish_requests: list[str]) -> tuple[Any, Any]:
    with ThreadPoolExecutor(2) as pool:
        router = pool.submit(_fetch, "router", router_targets(gateway), router_requests)
        dish = pool.submit(_fetch, "dish", [dish_target()], dish_requests)
        return router.result(), dish.result()


def _ping_all(targets: dict[str, str], hops: int | None, count: int) -> dict[str, probe.Ping | None]:
    """Ping every step at the same time, so that a burst of loss hits all of them alike."""
    with ThreadPoolExecutor(len(targets) + 1) as pool:
        running = {name: pool.submit(probe.ping, host, count, PING_INTERVAL_S) for name, host in targets.items()}
        if hops:
            running["starlink"] = pool.submit(probe.ping_gateway, hops, count, PING_INTERVAL_S)
        return {name: running[name].result() for name in LABELS if name in running}


def _ping_meanwhile(work: Callable[[], Any], targets: dict[str, str]) -> tuple[Any, list[dict[str, probe.Ping]]]:
    """Do the work, and send short rounds of pings until it is done, so that trouble in that time is seen too."""
    rounds: list[dict[str, probe.Ping]] = []
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(work)
        while not rounds or not job.done():
            begun = time.monotonic()
            measured = _ping_all(targets, None, EARLY_PINGS)
            rounds.append({name: result for name, result in measured.items() if result})
            if not rounds[-1]:
                break  # ping cannot run here
            # Without a route, ping gives up at once, and this must not start it hundreds of times.
            wait([job], timeout=max(0.0, begun + EARLY_PINGS * PING_INTERVAL_S - time.monotonic()))
        return job.result(), rounds


def _came_back(evidence: Evidence, name: str) -> bool:
    """It stayed silent for a while and also answered pings, so it can now say what happened to it."""
    result = evidence.pings.get(name)
    return result is not None and 0 < result.received < result.sent


def _read_again(evidence: Evidence) -> None:
    """Read both histories right after the pings, so that they cover the test, and what the devices say now.

    The time is noted here too. The device clocks are compared with it, so reading a log early and
    noting the time late would make a correct clock look slow.
    """
    returned = evidence.dish is None and _came_back(evidence, "dish")
    wanted = ["get_history", "get_status"]
    router, dish = _both(
        evidence.network.gateway,
        wanted if evidence.router is not None else [],
        [*wanted, "get_diagnostics"] if returned else wanted if evidence.dish is not None else [],
    )
    evidence.now = time.time()
    if returned and "get_status" in dish[0]:
        evidence.dish_diagnostics = dish[0].get("get_diagnostics")
        evidence.problems = [text for text in evidence.problems if dish_target() not in text]
        evidence.problems.append("The dish did not answer at first, but did later in the test")
    evidence.router = router[0].get("get_status") or evidence.router
    evidence.router_status_is_old = "get_status" not in router[0]
    evidence.dish = dish[0].get("get_status") or evidence.dish
    # An older log is still worth reading, but it does not show that the device can be reached now.
    evidence.cut_off = [name for name, reply in (("router", router), ("dish", dish)) if "get_history" not in reply[0]]
    evidence.router_history = router[0].get("get_history") or evidence.router_history
    evidence.dish_history = dish[0].get("get_history") or evidence.dish_history


def gather(pings: int = PINGS) -> Evidence:
    """Measure everything. Takes about 20 seconds, or 30 when it finds trouble and has to look twice."""
    network = probe.network()
    known = {"gateway": network.gateway or "", "dish": _host(dish_target())}
    known |= {"cloudflare": probe.FAR_TARGET, "google": "8.8.8.8"}
    known = {name: host for name, host in known.items() if host}

    def ask() -> tuple[Any, ...]:
        with ThreadPoolExecutor(4) as pool:
            devices = pool.submit(
                _both,
                network.gateway,
                ["get_status", "wifi_get_clients", "get_radio_stats"],
                ["get_status", "get_diagnostics"],
            )
            ttl = None if network.vpn else pool.submit(probe.find_gateway_ttl)  # a VPN hides the real path
            system, direct = pool.submit(probe.dns_system), pool.submit(probe.dns_direct, probe.FAR_TARGET)
            return *devices.result(), ttl and ttl.result(), system.result(), direct.result()

    asked, (early, *between) = _ping_meanwhile(ask, known)
    (router, router_at, router_problems), (dish, _, dish_problems), hops, dns, dns_direct = asked

    targets = {"gateway": network.gateway or ""}
    if router_at and _host(router_at) != network.gateway:
        targets["starlink_router"] = _host(router_at)
    targets |= {"dish": _host(dish_target()), "cloudflare": probe.FAR_TARGET, "google": "8.8.8.8"}
    targets = {name: host for name, host in targets.items() if host}
    began = time.time()
    with ThreadPoolExecutor(1) as pool:
        web = pool.submit(traffic.check)
        measured = _ping_all(targets, hops, pings)
    evidence = Evidence(
        now=time.time(),
        began=began,
        network=network,
        pings={name: result for name, result in measured.items() if result},
        early=early,
        between=between,
        dns=dns,
        dns_direct=dns_direct,
        dns_failed_first=not dns.ok,
        traffic=web.result(),
        router=router.get("get_status"),
        clients=router.get("wifi_get_clients", {}).get("clients", []),
        radios=router.get("get_radio_stats", {}).get("radioStats", []),
        dish=dish.get("get_status"),
        dish_diagnostics=dish.get("get_diagnostics"),
        problems=[*router_problems, *dish_problems],
    )
    if len(evidence.pings) < len(measured):
        evidence.problems.append("This computer could not run its own ping command")
    if not network.readable:
        evidence.problems.append("This computer could not run the command that shows its network settings")
    if hops is None and not network.vpn and (evidence.router or evidence.dish) and probe.tailscale_filters():
        evidence.problems.append("Tailscale on this computer hides Starlink's gateway, so that step is missing")
    evidence.between += _ping_meanwhile(lambda: _read_again(evidence), known)[1]
    if needs_more_pings(evidence):
        # What failed may have met a gap that is over, and what worked may have stopped, so look again.
        with ThreadPoolExecutor(3) as pool:
            retries = {"traffic": pool.submit(traffic.check)}
            if not dns.ok:
                retries["dns"] = pool.submit(probe.dns_system)
            if not dns_direct.ok:
                retries["dns_direct"] = pool.submit(probe.dns_direct, probe.FAR_TARGET)
            again = _ping_all(targets, hops, pings)
            for name, retry in retries.items():
                setattr(evidence, name, retry.result())
        if not dns.ok and evidence.dns and evidence.dns.ok:
            evidence.problems.append("Looking up website names failed at first, but worked later in the test")
        evidence.pings = {name: first + (again.get(name) or probe.Ping(0, 0)) for name, first in evidence.pings.items()}
        evidence.between += _ping_meanwhile(lambda: _read_again(evidence), known)[1]
    if network.wifi:
        evidence.wifi = probe.wifi_reading(network.interface)  # last, because it slows pings
    return evidence


def diagnose() -> Diagnosis:
    return judge(gather())


def what_happened(around: str = "", hours: float | None = None) -> tuple[timeline.Report, float]:
    """Look back over the last `hours` (12), or at that many hours (1) with `around` in the middle."""
    now = time.time()
    hours = hours if hours is not None else 1.0 if around else 12.0
    if not 0 < hours <= LOG_HOURS:
        raise ValueError(f"hours must be more than 0 and at most {LOG_HOURS}")
    if around:
        middle = timeline.parse_moment(around, now)
        if middle > now + 60:
            raise ValueError(f"{around!r} is in the future")
        start, end = middle - hours * 1800, middle + hours * 1800
    else:
        start, end = now - hours * 3600, now
    network = probe.network()
    (router, _, router_problems), (dish, _, dish_problems) = _both(
        network.gateway, ["get_history", "wifi_get_clients"], ["get_history", "get_status"]
    )
    if not router and not dish:
        why = "; ".join([*router_problems, *dish_problems])
        raise DeviceError(
            "unreachable",
            f"{why}. This needs the logs, so connect to the Starlink network and try again. If this computer is "
            "already on it, its Wi-Fi may be stalling: wait a minute and try again",
        )
    now = time.time()  # reading the logs took a moment, and the device clocks are compared with this
    return look_back(router, dish, start, end, now, network.address), now


def look_back(
    router: dict[str, Any],
    dish: dict[str, Any],
    start: float,
    end: float,
    now: float,
    own_address: str | None = None,
) -> timeline.Report:
    """What the devices' replies say about one period."""
    hour = timeline.update_hour(dish.get("get_status"))
    logs = timeline.read_logs(router.get("get_history"), dish.get("get_history"), now, hour)
    names = wifi.names(router.get("wifi_get_clients", {}).get("clients", []), own_address)
    found = timeline.report(logs, start, end, names)
    found.account = account_problem(dish.get("get_status"))
    return found


def wifi_devices() -> list[wifi.WifiDevice]:
    network = probe.network()
    replies, _, problems = _fetch("router", router_targets(network.gateway), ["wifi_get_clients", "get_history"])
    if "wifi_get_clients" not in replies:
        raise DeviceError("unreachable", " ".join(problems) or "the Starlink router did not list its devices")
    return wifi.devices(replies["wifi_get_clients"].get("clients", []), replies.get("get_history"), network.address)


def _readable(value: Any, now: float) -> Any:
    """Add the local time to raw start times. The dish uses two clocks, and one looks like a date ten years ago."""
    if isinstance(value, list):
        return [_readable(item, now) for item in value]
    if not isinstance(value, dict):
        return value
    result = {key: _readable(item, now) for key, item in value.items()}
    raw = seconds(value.get("startTimestampNs"))
    for moment in (raw, raw + GPS_TO_UNIX_S):
        if abs(now - moment) < 100 * 86_400:
            result["startsAtLocalTime"] = clock(moment, now)
    return result


def _plausible(value: Any) -> Any:
    """Some routers count petabytes for a phone. Say so, or someone will believe it."""
    if isinstance(value, list):
        return [_plausible(item) for item in value]
    if not isinstance(value, dict):
        return value
    wrong = {key for key in ("uploadMb", "downloadMb") if (number(value.get(key)) or 0) > MOST_MB}
    return {key: "<not plausible>" if key in wrong else _plausible(item) for key, item in value.items()}


def _shorten(value: Any, numbers: int, records: int, path: str = "") -> Any:
    """Replace long lists, which would swamp an agent, with a summary or their first items, and say how to get more."""
    if isinstance(value, dict):
        return {key: _shorten(item, numbers, records, f"{path}.{key}".strip(".")) for key, item in value.items()}
    if not isinstance(value, list):
        return value
    nested = any(isinstance(item, (dict, list)) for item in value)
    limit = records if nested else numbers
    if len(value) <= limit:
        return [_shorten(item, numbers, records, f"{path}.{index}") for index, item in enumerate(value)]
    real = [] if nested else [item for item in map(number, value) if item is not None]
    if real:
        return {"summary_of_list": summarize(real), "missing": len(value) - len(real)}
    first = max(0, len(value) - MOST_RECORDS)
    which = "the last ones" if first else "all"
    more = f"... {len(value) - limit} more. For {which}, use path '{path}.{first}-{len(value) - 1}'"
    return [*(_shorten(item, numbers, records, f"{path}.{index}") for index, item in enumerate(value[:limit])), more]


def details(device: str, request: str, path: str = "") -> Any:
    """Return one allowed reply with identifiers hidden.

    `path` picks a part, such as 'eventLog.events', and may end in a range, such as 'eventLog.events.150-199'.
    """
    if device not in ALLOWED:
        raise ValueError(f"device must be one of: {', '.join(ALLOWED)}")
    targets = router_targets(probe.network().gateway) if device == "router" else [dish_target()]
    if request not in ALLOWED[device]:
        raise ValueError(f"{redact.name(request)!r} is not allowed. Choose from: {', '.join(sorted(ALLOWED[device]))}")
    replies, _, problems = _fetch(device, targets, [request])
    if request not in replies:
        raise DeviceError("error", " ".join(problems))
    reply = replies[request]
    if request == "get_ping":  # keyed by public address, which would be hidden
        results = [{**item, **item.pop("target", {})} for item in reply.get("results", {}).values()]
        reply = {"results": [{k: v for k, v in item.items() if k != "address"} for item in results]}
    # Hide first and pick second, so that choosing a path cannot reach a hidden value.
    value = _readable(_plausible(redact.data(reply)), time.time())
    for part in filter(None, path.split(".")):
        if isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        elif isinstance(value, list) and (span := re.fullmatch(r"(\d+)-(\d+)", part)):
            first, last = int(span[1]), int(span[2])
            if not first <= last < first + MOST_RECORDS or first >= len(value):
                raise ValueError(f"a range has at most {MOST_RECORDS} items, from 0 to {len(value) - 1}")
            value = value[first : last + 1]
        elif isinstance(value, dict) and part in value:
            value = value[part]
        else:
            known = "nothing"
            if value and isinstance(value, dict):
                known = ", ".join(value)
            elif value and isinstance(value, list):
                known = f"0 to {len(value) - 1}, or a range such as 0-{min(MOST_RECORDS, len(value)) - 1}"
            raise ValueError(f"no {redact.name(part)!r} here. Available: {known}")
    shown = _shorten(value, 100, MOST_RECORDS, path) if path else _shorten(value, 25, 3)
    if request == "dish_get_obstruction_map" and isinstance(shown, dict):
        shown["note"] = MAP_NOTE
    return shown
