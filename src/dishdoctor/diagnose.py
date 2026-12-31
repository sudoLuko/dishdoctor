"""Decide which part of the connection is at fault right now.

gather() does the measuring. judge() only reasons about what was measured, so every
kind of failure can be tested without breaking a real network.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from . import recent, redact, timeline, wifi
from .blame import Blame, single_gap, weigh
from .probe import Dns, Network, Ping, WifiReading
from .traffic import Traffic
from .values import SILENT, clock, duration, number, unwrap_ring

LOSSY = 0.10
LITTLE_LOSS = 0.25
JUST_STARTED_S = 300  # in one restart pings were back after 57 s and pages after 100 s, but it can take longer
MISSED_PINGS = 10  # an hour. A few are normal
PING_INTERVAL_S = 0.2
RECOVERY_PINGS = 80  # only after both rounds is a quiet second half long enough to mean it recovered
SURE, LIKELY = 0.9, 0.75  # below LIKELY, admit that the place is not clear
READING_WORTH = 4  # the dish pings about 20 times a second, but losses that close together are not independent
NEW_MAP_S = 3600  # the dish needs about this long to learn how much of its view is blocked
LOCAL_SLOW_MS, LOCAL_SPIKE_MS = 30, 100
SPIKES, SPIKY_SHARE = 3, 0.15  # fewer slow replies than this are ordinary
STALL_MS = 1000  # no working home network takes this long to reach its own router
HELD_SHARE, CLEAN_SHARE = 0.5, 0.1  # of the pings that were lost or that late
FAR_SLOW_MS = 150
MISAIMED_DEG = 5
OBSTRUCTED_SHARE = 0.02
OBSTRUCTED_TIME = 0.001  # of the time, which is under 4 s an hour
RECENT_S = 3600

NO_CLIMBING = "Do not climb up for this."
TURN_DISH = (
    "If you can reach the dish while standing on the ground, turn it by hand with the alignment guide in the Starlink "
    f"app. Most dishes do not turn by themselves. {NO_CLIMBING} If it is on a roof, leave it to an installer."
)
ACCOUNT_CODES = {
    "NO_ACTIVE_ACCOUNT": "there is no active Starlink account for this dish",
    "ACCOUNT_DISABLED": "the Starlink account is disabled",
    "TOO_FAR_FROM_SERVICE_ADDRESS": "the dish is too far from its service address",
    "DATA_OVERAGE_SANDBOX_POLICY": "the plan's data limit was reached",
    "ROAM_RESTRICTED": "roaming is restricted on this plan",
    "OUTSIDE_HOME_REGION": "the dish is outside its home region",
    "BLOCKED_COUNTRY": "service is blocked in this country",
    "BLOCKED_AREA": "service is blocked in this area",
    "IN_OCEAN": "the plan does not cover use at sea",
    "UNSUPPORTED_VERSION": "the dish software is too old",
    "MOVING_TOO_FAST_FOR_POLICY": "the dish is moving too fast for its plan",
}
# Alerts that need no action. Anything not listed here is shown as a warning.
QUIET_ALERTS = {
    "installPending", "freshlyFused", "sandboxDisabled", "onlyOverflightBlocked", "offlineNetworksDisabled",
    "wiredMeshNotUsingWanIface", "poeOffCurrentNominal", "isPowerSaveIdle", "obstructionMapReset", "isHeating",
}  # fmt: skip
ALERTS = {
    "lowerSignalThanPredicted": "The dish's signal is weaker than Starlink expects here",
    "slowEthernetSpeeds": "The dish's cable is running below full speed",
    "slowEthernetSpeeds100": "The dish's cable is running at only 100 Mbps",
    "noEthernetLink": "The dish sees no cable connection",
    "thermalThrottle": "Slowed down because it is hot",
    "thermalShutdown": "Shut down because it is too hot",
    "mastNotNearVertical": "The mount is not vertical",
    "unexpectedLocation": "The dish is not at its registered location",
    "dishWaterDetected": "Water detected in the dish",
    "routerWaterDetected": "Water detected in the router",
    "highCablePingDropRate": "The router is losing data on the cable to the dish",
    "wanEthPoorConnection": "Poor cable connection between router and dish",
    "motorsStuck": "The motors that aim the dish are stuck",
}
URGENT_ALERTS = {
    "noEthernetLink", "slowEthernetSpeeds100", "highCablePingDropRate", "wanEthPoorConnection", "thermalShutdown",
    "thermalThrottle", "dishWaterDetected", "routerWaterDetected",
}  # fmt: skip
CHECK_CABLE = "Check that the dish's cable is pushed in fully and is not damaged, starting indoors."
ALERT_ADVICE = {
    "lowerSignalThanPredicted": f"Look from the ground for anything blocking the dish. {NO_CLIMBING}",
    "slowEthernetSpeeds": CHECK_CABLE,
    "slowEthernetSpeeds100": CHECK_CABLE,
    "noEthernetLink": CHECK_CABLE,
    "highCablePingDropRate": CHECK_CABLE,
    "wanEthPoorConnection": CHECK_CABLE,
    "mastNotNearVertical": NO_CLIMBING,
    "motorsStuck": NO_CLIMBING,
    "thermalThrottle": "Shade helps, if the device is in full sun.",
}
LIMITS = {
    "POLICY_LIMIT": "The plan has a top speed, as most do. That is normal and no sign of trouble",
    "OVERAGE_LIMIT": "the plan's data limit was reached",
}


@dataclass
class Evidence:
    """Everything measured. A missing piece is None."""

    now: float
    network: Network
    pings: dict[str, Ping] = field(default_factory=dict)
    early: dict[str, Ping] = field(default_factory=dict)  # from the first seconds, while everything else is asked
    between: list[dict[str, Ping]] = field(default_factory=list)  # short rounds from other moments spent waiting
    dns: Dns | None = None
    dns_direct: Dns | None = None
    dns_failed_first: bool = False  # the first lookup failed, even if a later one worked
    traffic: Traffic | None = None
    wifi: WifiReading | None = None
    router: dict[str, Any] | None = None
    router_history: dict[str, Any] | None = None
    clients: list[dict[str, Any]] = field(default_factory=list)
    dish: dict[str, Any] | None = None
    dish_history: dict[str, Any] | None = None  # read just after the pings, so it covers the same seconds
    dish_diagnostics: dict[str, Any] | None = None
    radios: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    began: float | None = None  # when the first ping was sent
    cut_off: list[str] = field(default_factory=list)  # devices that did not answer any more after the pings
    router_status_is_old: bool = False  # it is from before the pings, because the router did not send a new one


@dataclass
class Finding:
    level: str  # fault, warning or note
    title: str
    detail: str = ""
    advice: str = ""


@dataclass
class Hop:
    name: str
    loss_pct: float
    median_ms: float | None
    p95_ms: float | None


@dataclass
class Diagnosis:
    ok: bool
    area: str
    headline: str
    confidence: str
    findings: list[Finding]
    hops: list[Hop]
    router_visible: bool
    dish_visible: bool
    warnings: int = 0
    also_fine: list[str] = field(default_factory=list)  # tests that show no pings, and found nothing


# What to do when the dish itself says why it is offline: (area, title, advice).
DISH_SAYS = {
    "BOOTING": ("dish", "The dish is starting up", "Wait a few minutes. If it keeps restarting, check its power."),
    "STOWED": ("off", "The dish is stowed, so it is not pointing at the sky", "Unstow it in the Starlink app."),
    "SLEEPING": ("off", "The dish is in its scheduled sleep", "Change the sleep schedule in the Starlink app."),
    "THERMAL_SHUTDOWN": (
        "dish",
        "The dish shut down because it is too hot",
        "Wait for it to cool. It restarts by itself.",
    ),
    "ACTUATOR_ACTIVITY": ("dish", "The dish is moving itself", "Wait a few minutes for it to finish."),
    "CABLE_TEST": ("dish", "The dish is testing its cable", "Wait a few minutes for it to finish."),
    "MOVING_WHILE_NOT_ALLOWED": ("account", "The dish is moving, which its plan does not allow", "Check the plan."),
}
KEEP_THE_LOG = "Before restarting anything, run what-happened, because a restart erases the logs."

LABELS = {
    "gateway": "your router",
    "starlink_router": "Starlink router",
    "dish": "dish",
    "starlink": "Starlink's gateway (via satellite)",
    "cloudflare": "internet (1.1.1.1)",
    "google": "internet (8.8.8.8)",
}


def aim_error(alignment: dict[str, Any]) -> float | None:
    """True angle between where the dish points and where it wants to point.

    Comparing compass directions alone overstates the error for a dish that points high.
    """
    if alignment.get("attitudeEstimationState") != "FILTER_CONVERGED":
        return None
    if (number(alignment.get("attitudeUncertaintyDeg")) or 0) > 10:
        return None
    keys = (
        "boresightAzimuthDeg",
        "boresightElevationDeg",
        "desiredBoresightAzimuthDeg",
        "desiredBoresightElevationDeg",
    )
    values = [number(alignment.get(key)) for key in keys]
    if any(value is None for value in values) or not (values[2] or values[3]):
        return None
    az, el, want_az, want_el = (math.radians(value) for value in values if value is not None)
    cosine = math.sin(el) * math.sin(want_el) + math.cos(el) * math.cos(want_el) * math.cos(az - want_az)
    return math.degrees(math.acos(max(-1.0, min(1.0, cosine))))


def _steps(e: Evidence) -> list[tuple[str, Ping]]:
    """Pings in path order, leaving out steps whose silence means nothing."""
    steps = []
    blocked = _ping_blocked(e)
    for name in (name for name in LABELS if name in e.pings):  # LABELS is in path order
        result = e.pings[name]
        if name == "dish" and result.received == 0 and e.dish is None and e.router is None:
            continue
        if blocked and not result.received:
            continue  # this network blocks ping, so only the steps that do answer can be judged
        steps.append(("internet" if name in ("cloudflare", "google") else name, result))
    return steps


def _reached(e: Evidence) -> str | None:
    """The furthest step that answered a real request, so the way there is not completely dead.

    It must also have answered after the pings. If not, it was cut off since.
    """
    if e.dish is not None and e.dish_history is not None and "dish" not in e.cut_off:
        return "dish"
    if e.router is not None and e.router_history is not None and "router" not in e.cut_off:
        return "starlink_router" if "starlink_router" in e.pings else "gateway"
    return None


def _dish_count(e: Evidence) -> Ping | None:
    """What the dish itself lost on the way to Starlink during the test, one reading a second."""
    history = e.dish_history or {}
    ordered = unwrap_ring(history.get("popPingDropRate", []), int(number(history.get("current")) or 0))
    if "dish" in e.cut_off:
        return None  # what is left is from before the last pings
    span = max((result.sent for result in e.pings.values()), default=0) * PING_INTERVAL_S
    if span and e.began is not None:
        span = max(span, e.now - e.began)  # with two rounds of pings, or slow replies, it took longer than that
    readings = [value for value in map(number, ordered[-round(span) :]) if value is not None] if span else []
    if len(readings) < 5:
        return None
    sent = READING_WORTH * len(readings)
    return Ping(sent, sent - round(READING_WORTH * sum(readings)))


def weigh_loss(e: Evidence) -> Blame:
    return weigh(_steps(e), _reached(e), _dish_count(e))


def needs_more_pings(e: Evidence) -> bool:
    """Some loss, but too few pings to say where, or whether it was only a passing gap. Or names failed only once."""
    if e.dns is not None and not e.dns.ok and any(result.received for result in _far(e)):
        return True
    if not any(result.received < result.sent for _, result in _steps(e)):
        return False
    blame = weigh_loss(e)
    return blame.chance < SURE or (blame.step is not None and single_gap(_steps(e), PING_INTERVAL_S) is not None)


def _far(e: Evidence) -> list[Ping]:
    return [e.pings[name] for name in ("cloudflare", "google") if name in e.pings]


def account_problem(dish: dict[str, Any] | None, router: dict[str, Any] | None = None) -> str | None:
    code = (dish or {}).get("disablementCode") or (router or {}).get("dishDisablementCode")
    if code in (None, "OKAY", "UNKNOWN_STATE"):
        return None
    return ACCOUNT_CODES.get(str(code), f"{_words(str(code))} (dishdoctor does not know this code)")


def _account_problem(e: Evidence) -> str | None:
    return account_problem(e.dish, e.router)


def _account_fault(e: Evidence) -> Verdict | None:
    """An account block stops everything, so it explains nothing while web traffic still works."""
    account = _account_problem(e)
    if not account or _web_works(e):
        return None
    title, sure = "Starlink has restricted this dish", "medium" if "does not know" in account else "high"
    return _fault("account", title, f"Reason given: {account}.", "Check the Starlink app or account.", sure)


def _web_works(e: Evidence) -> bool:
    return e.traffic is not None and e.traffic.works


Verdict = tuple[str, Finding, str]  # area, fault, confidence


def _fault(area: str, title: str, detail: str, advice: str, confidence: str) -> Verdict:
    return area, Finding("fault", title, detail, advice), confidence


def _loss_fault(e: Evidence, blame: Blame) -> Verdict:
    amount = "Nothing gets" if blame.loss >= 0.95 else f"About {blame.loss:.0%} of the data does not get"
    sure = "high" if blame.chance >= SURE else "medium"
    if blame.chance < LIKELY:
        places = [PLACES[step] for step in (blame.step, blame.runner_up) if step]
        detail = f"The likeliest place is {places[0]}" + (f", then {places[1]}." if len(places) > 1 else ".")
        return _fault("unknown", "Some data is being lost, but it is not clear where", detail, "Test again.", "low")
    steps = [name for name, _ in _steps(e)]
    if "gateway" not in steps and blame.step == steps[0]:
        there = LABELS.get(blame.step, "the internet")
        detail = f"{amount} from this computer to {there}. Nothing in between could be tested."
        advice = "Turn off any VPN and test again." if e.network.vpn else "Test again from another device."
        title = "Data is being lost" + (
            " close to this computer" if blame.step in LABELS else ", but it is not clear where"
        )
        return _fault("unknown", title, detail, advice, "low")
    if blame.step == "gateway":
        if e.network.wifi:
            title = "The Wi-Fi link between this computer and the router is failing"
            advice = "Move closer to the router, or turn Wi-Fi off and on. "
            advice += "If other devices work, the problem is this computer's Wi-Fi."
        else:
            title = "The connection between this computer and the router is failing"
            advice = "Check the network cable and whether the router has power."
        return _fault("local", title, f"{amount} past the first step.", advice, sure)
    if blame.step == "starlink_router":
        title = "The link between your own router and the Starlink router is failing"
        advice = "Check that the Starlink router has power, then the cable between the two routers."
        return _fault("local", title, f"{amount} through.", advice, "medium")
    if blame.step == "dish":
        if e.dish is not None or e.pings["dish"].received:
            title = "Data is being lost between the router and the dish"
            advice = "Check that the cable is pushed in fully at the router or power supply, and is not damaged."
        else:
            sure = "medium"
            title = "The router is working but the dish is not answering"
            advice = "Wait 5 minutes in case the dish is restarting. Then check the plugs and power indoors. "
            advice += "Check the dish's end only if that does not help."
        return _fault("dish_link", title, f"{amount} to the dish.", f"{advice} {KEEP_THE_LOG}", sure)
    return _past_dish(e, blame, amount, sure)


def _just_back(result: Ping | None) -> bool:
    """Silent for a second or more during the test, and answering every ping at the end of it."""
    order = (result.answered if result else None) or []
    silent = [index for index, answered in enumerate(order) if not answered]
    return len(silent) >= 1 / PING_INTERVAL_S and 5 <= len(order) - 1 - silent[-1]


def _router_view(e: Evidence) -> str:
    """How the router's own test of the link to Starlink did just after the pings: lossy, slow, fine, or "" if unknown.

    It is a single reading, but it was fine in 475 healthy runs of 475, and never in a full outage.
    """
    router = e.router or {}
    if "router" in e.cut_off or e.router_status_is_old:
        return ""
    lost, took = number(router.get("popPingDropRate")) or 0, number(router.get("popPingLatencyMs"))
    if lost >= 0.25:
        return "lossy"
    return "" if lost or took is None else "slow" if took > FAR_SLOW_MS else "fine"


def _past_dish(e: Evidence, blame: Blame, amount: str, sure: str) -> Verdict:
    """The way to the dish is fine, and what comes after is not."""
    account = _account_fault(e)
    if account:
        return account
    outage = (e.dish or {}).get("outage")
    dish_says_so = "starlink" not in e.pings and (outage is not None or _dish_loss(e) >= LOSSY)
    if blame.step == "starlink" or dish_says_so:
        words = timeline.PLAIN.get(str((outage or {}).get("cause", "")).upper())
        detail = f"{amount} from the dish to Starlink." + (f" The dish reports: {words}." if words else "")
        advice = (
            "Wait 15 minutes. If it lasts, look from the ground for anything blocking the dish, or a dish that moved. "
        )
        advice += KEEP_THE_LOG
        known = sure if words or blame.step == "starlink" else "medium"
        return _fault("satellite", "The satellite link is failing", detail, advice, known)
    vpn = "Turn off the VPN and test again. " if e.network.vpn else ""
    if "starlink" in e.pings:
        title = "Starlink is working, but the internet beyond it is not"
        detail = f"Starlink's gateway answers, but the test sites do not. {amount} that far."
        advice = f"{vpn}If this lasts, it is probably outside your home, and nothing here will fix it."
        return _fault("internet", title, detail, advice, sure)
    if e.dish is None and _just_back(e.pings.get("dish")) and not any(result.received for result in _far(e)):
        title = "The dish went silent and has just come back, so it is probably restarting"
        advice = f"Wait a few minutes and test again. If it keeps restarting, check its power and cable. {KEEP_THE_LOG}"
        return _fault("dish", title, "The internet is still down behind it.", advice, "medium")
    view = _router_view(e)
    slow = _delay_fault(e) if view == "slow" else None
    if slow and slow[0] != "local":  # long delays make some pings look lost
        return slow
    if view == "lossy":
        detail = f"{amount} that far, and the router's own test of the link to Starlink does badly too."
        advice = f"Wait 15 minutes. If it lasts, look from the ground for anything blocking the dish. {KEEP_THE_LOG}"
        return _fault("satellite", "The satellite link is failing", detail, advice, "medium")
    if view == "fine" and not e.network.vpn and not any(result.received for result in _far(e)):
        title = "Starlink is working, but the internet beyond it is not"
        detail = "The router reaches Starlink, but nothing gets through to the test sites."
        advice = "If this lasts, it is probably outside your home, and nothing here will fix it."
        return _fault("internet", title, detail, advice, "medium")
    if e.router is not None or e.dish is not None:
        title = "Data is being lost somewhere past the dish"
        advice = vpn.strip() or "Test again in a minute."
        why = "cannot be tested through a VPN" if e.network.vpn else "could not be found"
        amount = f"Starlink's gateway {why}, so the place is unclear. {amount}"
        return _fault("unknown", title, f"{amount} through.", advice, "low")
    title = "The internet is failing somewhere past your router"
    detail = f"{amount} through. No Starlink router or dish could be seen from here, so there is no more to go on."
    return _fault("unknown", title, detail, vpn.strip() or "Test again in a minute.", "low")


ALSO_LOST = "A second fault:"
PLACES = {
    "gateway": "between this computer and the router",
    "starlink_router": "between your own router and the Starlink router",
    "dish": "between the router and the dish",
    "starlink": "on the satellite link",
    "internet": "past Starlink, on the wider internet",
}


def _latest(e: Evidence, name: str) -> float:
    """Average of a dish reading over the last 30 seconds, since a single second says little."""
    history = e.dish_history or {}
    ordered = unwrap_ring(history.get(name, []), int(number(history.get("current")) or 0))
    values = [value for value in map(number, ordered[-30:]) if value is not None]
    return sum(values) / len(values) if values else number((e.dish or {}).get(name)) or 0.0


def _dish_loss(e: Evidence) -> float:
    return max(_latest(e, "popPingDropRate"), number((e.dish or {}).get("popPingDropRate")) or 0.0)


def _late(pings: dict[str, Ping]) -> bool:
    """The first step holds replies back for seconds and then delivers them together.

    Wi-Fi has a queue for each priority and one can stall alone. Replies from 1.1.1.1 are marked as more urgent than
    others and were seen to pass at full speed, so it is enough that half of the later steps are as slow.
    """
    gateway = pings.get("gateway")
    if gateway is None or (gateway.p95 or 0) < STALL_MS:
        return False
    if sum(ms > STALL_MS for ms in gateway.times_ms) < SPIKES:
        return False
    at_home = [pings[name].p95 for name in ("starlink_router", "dish") if name in pings]
    if any(p95 is not None and p95 < 0.7 * (gateway.p95 or 0) for p95 in at_home):
        return False  # these replies crossed the first step too, and quickly
    later = [result.p95 for name, result in pings.items() if name != "gateway" and result.p95 is not None]
    follow = sum(p95 >= 0.7 * (gateway.p95 or 0) for p95 in later)
    return follow > 0 and follow >= len(later) / 2  # a router may be slow to answer its own pings


def _held(result: Ping) -> float:
    """Share of the pings that were lost or answered after more than a second."""
    return 1 - sum(ms <= STALL_MS for ms in result.times_ms) / result.sent if result.sent else 0.0


def _never_came(e: Evidence, pings: dict[str, Ping]) -> bool:
    """The same stall, but so long that most replies were lost. Only the urgent ones, from 1.1.1.1, got through."""
    gateway, far = pings.get("gateway"), [pings[name] for name in ("cloudflare", "google") if name in pings]
    if gateway is None or _held(gateway) < HELD_SHARE or not any(_held(result) <= CLEAN_SHARE for result in far):
        return False
    others = [result for name, result in pings.items() if name in ("starlink_router", "dish", "google")]
    if len(others) < 2 or any(_held(result) < 0.7 * _held(gateway) for result in others):
        return False
    # Some networks never answer these pings, so the router must have answered once, or something else must fail too.
    # One lookup that works later may be an answer that was stored, or have slipped through, so it clears nothing.
    dish_fell_silent = any(text.startswith("the dish at ") and text.endswith(SILENT) for text in e.problems)
    names_failed = e.dns_failed_first or (e.dns is not None and not e.dns.ok)
    return _answered(e, "gateway") or names_failed or dish_fell_silent


def _maybe_stalled(e: Evidence) -> bool:
    """A stall that outlasts the whole test. Some networks that ignore ping look the same, so this is never a fault."""
    if not e.network.wifi or e.network.vpn or e.router is not None or e.dish is not None:
        return False
    if not {"gateway", "cloudflare", "google"} <= e.pings.keys():
        return False
    silent = e.pings["google"].loss >= 0.9  # one stray reply can slip through
    return silent and _answered(e, "cloudflare") and not _answered(e, "gateway")


def _answered(e: Evidence, name: str) -> bool:
    """It answered at least one ping at some time in the test."""
    return any(name in pings and pings[name].received for pings in (e.pings, e.early, *e.between))


def _stalled(e: Evidence, pings: dict[str, Ping]) -> Verdict | None:
    if not _late(pings) and not _never_came(e, pings):
        return None
    gateway = pings["gateway"]
    if pings is not e.pings and _held(gateway) < HELD_SHARE:
        return None  # over in 2 s. There are many short rounds, and ordinary Wi-Fi has such a hiccup now and then
    where = "Wi-Fi" if e.network.wifi else "The local network"
    if _held(gateway) * gateway.sent > 2 * (gateway.sent - gateway.received):  # most came late
        detail = f"Replies from the router, the very first step, took up to {max(gateway.times_ms) / 1000:.1f} s."
    else:
        lost = gateway.sent - gateway.received
        detail = f"{lost} of {gateway.sent} pings to the router, the very first step, got no answer in time."
    if pings is not e.pings and _held(e.pings.get("gateway", gateway)) < HELD_SHARE:
        detail += " That was only for part of the test, so it comes and goes, and the table shows a calmer moment."
    elif e.network.wifi and "cloudflare" in pings and _held(pings["cloudflare"]) <= CLEAN_SHARE:
        detail += " Replies from 1.1.1.1 still came because Wi-Fi puts them in a faster lane."
    advice = "Pause large transfers on this computer and test again."
    if e.network.wifi:
        advice = "Turn this computer's Wi-Fi off and on. If it returns, try a cable, or restart the router it joins."
    sure = "high" if _answered(e, "gateway") else "medium"
    return _fault("local", f"{where} is holding data back for seconds at a time", detail, advice, sure)


def _replies_lost(e: Evidence) -> Verdict | None:
    """Wi-Fi sorts data into lanes, and one can fail alone. Seen for real: for 2.5 minutes no ping reply arrived, not
    even from the router, while pages loaded slowly and pings that expire at Starlink's gateway were answered."""
    near = [e.pings[name] for name in ("gateway", "starlink_router", "dish") if name in e.pings]
    starlink, all_ = e.pings.get("starlink"), [*near, *_far(e)]
    if not e.network.wifi or e.network.vpn or not _web_works(e) or "gateway" not in e.pings or not _far(e):
        return None
    if starlink is None or starlink.loss >= 0.5:
        if any(result.received for result in all_):
            return None  # everything was being lost, which needs no special explanation
    elif any(result.loss < 0.9 for result in all_):
        return None
    # A network or a program that blocks ping does so all the time, and other data then gets through unharmed.
    poor = any("is poor" in finding.title for finding in _own_wifi(e))
    beyond_is_fine = _router_view(e) == "fine" and "starlink_router" not in e.pings
    harmed = starlink is not None and round(starlink.loss, 3) >= LOSSY and poor and beyond_is_fine
    if not _answered(e, "gateway") and not harmed:
        return None
    gateway = e.pings["gateway"]
    detail = f"{gateway.sent - gateway.received} of {gateway.sent} pings to the router, the very first step, got no "
    detail += "answer, although web pages did load. They may be slow."
    advice = "Move closer to the router, or turn this computer's Wi-Fi off and on."
    return _fault("local", "Wi-Fi is losing part of this computer's data", detail, advice, "medium")


def _delay_fault(e: Evidence) -> Verdict | None:
    stalled = _stalled(e, e.pings)
    if stalled:
        return stalled
    gateway = e.pings.get("gateway")
    far = [result for result in _far(e) if result.median is not None]
    nearest = min(far, key=lambda result: result.median or 0) if far else None
    near_ms = gateway.median if gateway and gateway.median is not None else None
    if gateway and near_ms is not None and gateway.p95 is not None:
        spikes = sum(ms > LOCAL_SPIKE_MS for ms in gateway.times_ms)
        steady, spiky = near_ms > LOCAL_SLOW_MS, spikes >= max(SPIKES, SPIKY_SHARE * gateway.received)
        # A router may be slow to answer its own pings. Real delay also shows in every reply from further away.
        later = [result for name, result in e.pings.items() if name != "gateway" and result.median is not None]
        slow = [result for result in later if (result.median or 0) >= 0.8 * near_ms]
        carries = len(slow) == len(later)
        if spiky and (not steady or e.network.wifi):
            spikes_carry = all((result.p95 or 0) >= 0.7 * gateway.p95 for result in later)
            # Replies from 1.1.1.1 use a faster Wi-Fi lane, so its typical reply may be quicker than the router's.
            others = [result for result in later if result is not e.pings.get("cloudflare")]
            only_that_one = bool(others) and all(result in slow for result in others)
            # If it is quick throughout, only a delay too large for chance in at least three places clears up the doubt.
            all_slow = near_ms > LOCAL_SPIKE_MS and len(others) >= 2
            carries = spikes_carry if not steady else carries or (only_that_one and (spikes_carry or all_slow))
        if (steady or spiky) and carries:
            where = "Wi-Fi" if e.network.wifi else "The local network"
            detail = f"Just reaching the router takes {near_ms:.0f} ms"
            detail += f", and {spikes} of {gateway.received} replies took over {LOCAL_SPIKE_MS} ms." if spiky else "."
            quick = e.pings.get("cloudflare")
            if e.network.wifi and steady and quick and (quick.median or near_ms) < 0.5 * near_ms:
                detail += " Replies from 1.1.1.1 are quicker because Wi-Fi puts them in a faster lane."
            advice = "Pause large downloads on this computer and test again."
            if e.network.wifi:
                advice = f"Move closer to the router. {advice}"
            return _fault("local", f"{where} is adding delay", detail, advice, "high" if steady else "medium")
    if nearest and (nearest.median or 0) > FAR_SLOW_MS:
        down, up = _latest(e, "downlinkThroughputBps") / 1e6, _latest(e, "uplinkThroughputBps") / 1e6
        detail = f"The internet takes {nearest.median:.0f} ms to answer, but the router answers quickly."
        if down > 50 or up > 8:
            detail += f" The connection is carrying a lot of data ({down:.0f} Mbps down, {up:.0f} up), "
            detail += "which may be why."
            return _fault("busy", "The connection is busy", detail, "Pause large transfers and test again.", "medium")
        to_starlink = number((e.dish or {}).get("popPingLatencyMs"))
        if to_starlink and to_starlink < 0.5 * (nearest.median or 0) and _router_view(e) not in ("lossy", "slow"):
            detail += f" The dish reaches Starlink in {to_starlink:.0f} ms, so the delay is further out."
            advice = "Turn off any VPN and test again. If it lasts, it is outside your home."
            return _fault("internet", "The wider internet is responding slowly", detail, advice, "medium")
        return _fault("satellite", "Starlink is responding slowly", detail, "Test again in a few minutes.", "medium")
    return None


def _dns_fault(e: Evidence) -> Verdict | None:
    if e.dns is None or e.dns.ok:
        return None
    direct = e.dns_direct is not None and e.dns_direct.ok
    detail = "The internet answers, but website names cannot be looked up, so pages will not load."
    advice = "Check this computer's DNS settings" + (", any VPN or ad blocker," if e.network.vpn else "")
    advice += f" and restart the router if other devices fail too. {KEEP_THE_LOG}"
    return _fault("dns", "Name lookup (DNS) is broken", detail, advice, "high" if direct else "medium")


def _no_network(e: Evidence) -> Verdict | None:
    """Not connected at all. Being unable to read the network settings is not enough to say that."""
    if (e.traffic and e.traffic.works) or any(result.received for result in _far(e)):
        return None
    if e.network.self_assigned:
        title = "This computer joined the network but was not given an address"
        detail = "The router did not hand one out, so nothing can get through."
        advice = (
            "Turn Wi-Fi off and on. If that fails and another device works, run what-happened there, because a restart "
        )
        advice += "erases the logs. Then restart the router."
        return _fault("local", title, detail, advice, "high")
    if e.network.gateway is None and e.network.interface is None and e.network.readable:
        title = "This computer is not connected to a network"
        return _fault("local", title, "", "Join the Wi-Fi or plug in a cable.", "high")
    return None


def _traffic_fault(e: Evidence) -> Verdict | None:
    """Real connections fail although the pings name no fault. Nothing that gets here may be called working."""
    answered = any(result.received for result in _far(e))
    if _web_works(e) or (e.traffic is None and (answered or not _far(e))):
        return None
    account = _account_fault(e)
    if account:
        return account
    if e.traffic is None or not answered:
        title = "The internet is not working, and the tests could not show where"
        return _fault("unknown", title, "Nothing beyond your home answered.", "Run diagnose again.", "low")
    if e.traffic.opened:
        title = "Something is standing in for real websites"
        detail = "Secure connections open, but do not come from the real site."
        advice = "Look for a sign-in page, a VPN or a filter, and check that this computer's clock is right."
        return _fault("intercepted", title, detail, advice, "medium")
    title = "Pings get through, but web connections do not"
    detail = "Neither test site accepted a secure connection."
    return _fault("internet", title, detail, "Turn off any VPN, firewall or filter and test again.", "medium")


def _restarted(e: Evidence, confidence: str) -> Verdict | None:
    """The dish started moments ago. Its status stops saying so before everything works again."""
    up = number((e.dish or {}).get("deviceState", {}).get("uptimeS"))
    if up is None or not 0 <= up < JUST_STARTED_S or _account_fault(e):
        return None
    detail = f"It started {duration(up)} ago."
    advice = f"Wait a few minutes. If it keeps restarting, check its power. {KEEP_THE_LOG}"
    return _fault("dish", "The dish has just restarted and is not fully back yet", detail, advice, confidence)


def _find_fault(e: Evidence, watch: list[Finding]) -> Verdict | None:
    """The first explanation that fits, most certain kinds first."""
    unconnected = _no_network(e)
    if unconnected:
        return unconnected
    working = _web_works(e)
    if e.traffic and e.traffic.sign_in_page and not working:
        title = "A sign-in or account page is standing in the way of the internet"
        account = _account_problem(e)
        detail = f"Starlink reports: {account}." if account else ""
        return _fault("sign_in", title, detail, "Open any website in a browser and follow the page.", "high")
    outage = (e.dish or {}).get("outage")
    if outage is not None and not working:
        says = DISH_SAYS.get(str(outage.get("cause", "")).upper())
        if says:
            area, title, advice = says
            return _fault(area, title, "The dish itself reports this.", f"{advice} {KEEP_THE_LOG}", "high")
    partial = _replies_lost(e)
    if partial:
        return partial
    blame = weigh_loss(e)
    if blame.step and blame.fault_chance >= LIKELY:
        passing = _passing(e, blame)
        if passing is None:
            # Delay that is plain to see beats a little loss from an unclear place.
            little = max((result.loss for result in _far(e)), default=1.0) <= LITTLE_LOSS
            dish = _dish_count(e)
            unseen = blame.step == "starlink" and dish is not None and dish.received == dish.sent
            slow = _delay_fault(e) if little and (blame.chance < LIKELY or unseen) else None
            if slow:
                watch.append(Finding("note", "A few pings were lost too, as often happens when a connection is slow"))
                return slow
            watch += _also_failing(e, blame)
            if blame.chance < LIKELY:  # one lane of the Wi-Fi may be stuck, which a short round can show more clearly
                stuck = next(filter(None, (_stalled(e, pings) for pings in (e.early, *e.between))), None)
                if stuck:
                    return stuck
            beyond = blame.step in ("dish", "starlink", "internet") and blame.chance >= LIKELY
            return (_restarted(e, "high") if beyond else None) or _loss_fault(e, blame)
        watch.append(passing)
    elif not _ping_blocked(e):
        lost = max((result.sent - result.received for result in _far(e)), default=0)
        sent = max((result.sent for result in _far(e)), default=0)
        if 3 <= lost <= LITTLE_LOSS * sent:
            title = f"{lost} of {sent} pings were lost, which is too few to call a fault"
            watch.append(Finding("note", title, advice="If trouble comes and goes, use what-happened."))
    broken = _traffic_fault(e) or _dns_fault(e)
    stalled = _stalled(e, e.pings)
    if stalled and not (broken and broken[0] in ("account", "intercepted")):
        restarted = _restarted(e, "medium")
        if restarted:
            watch.append(Finding("warning", restarted[1].title, restarted[1].detail))
        if broken:
            title = f"{broken[1].title}. The delay may be why"
            watch.append(Finding("warning", title, "If it lasts longer than the delay, it has another cause."))
        return stalled
    restarted = _restarted(e, "medium") if broken and broken[0] != "intercepted" else None
    if broken and restarted:  # pages were seen to come back 45 s after pings, but this may also be a second fault
        watch.append(Finding("warning", broken[1].title, "If this lasts, it has another cause than the restart."))
        return restarted
    present = broken or _delay_fault(e)
    passed = next(filter(None, (_stalled(e, pings) for pings in (e.early, *e.between))), None)
    if present and passed:  # it may be over, and what is still wrong matters more
        watch.append(Finding("warning", passed[1].title, passed[1].detail))
    elif not passed:
        watch += _short_drop(e)
    return present or passed


def _passing(e: Evidence, blame: Blame) -> Finding | None:
    """Loss that was already over when the test ended, or was one short gap."""
    steps = _steps(e)
    ends = [result for name, result in steps if name == steps[-1][0]]
    if (e.dish or {}).get("outage") is not None or not all(result.received for result in ends):
        return None  # it is still failing
    place = PLACES[blame.step or "internet"]
    gap = single_gap(steps, PING_INTERVAL_S)
    if gap is not None:
        if gap >= 1 and all(result.answered and not result.answered[-1] for result in ends):
            return None  # it began near the end, so nothing shows that it is over
        if blame.step in ("starlink", "internet"):
            return Finding("note", f"There was one gap of about {gap:.1f} s. That is normal now and then on Starlink")
        return Finding("warning", f"The connection dropped for about {gap:.1f} s {place} during the test")
    orders = [result.answered for _, result in steps if result.answered and result.received]
    lost = [index for order in orders for index, answered in enumerate(order) if not answered]
    shortest = min(map(len, orders), default=0)
    if not lost or shortest < RECOVERY_PINGS or max(lost) >= shortest / 2:
        return None
    length = (max(lost) - min(lost) + 1) * PING_INTERVAL_S
    title = f"The connection failed for about {length:.0f} s {place} during the test, then came back"
    return Finding("warning", title, advice="If this repeats, use what-happened to see how often.")


def _short_drop(e: Evidence) -> list[Finding]:
    """Nothing got through for a few seconds outside the main pings."""
    if not all(result.received for result in _far(e)):
        return []  # some networks block these pings all the time
    for pings in (e.early, *e.between):
        far = [pings[name] for name in ("cloudflare", "google") if name in pings]
        if not far or any(_held(result) < HELD_SHARE for result in far):
            continue
        at_home = "gateway" in pings and _held(pings["gateway"]) >= HELD_SHARE
        if at_home and not _answered(e, "gateway"):
            continue
        place = PLACES["gateway"] if at_home else "past your router"
        title = f"The connection failed for a few seconds {place} during the test"
        return [Finding("warning", title, advice="If this repeats, use what-happened to see how often.")]
    return []


def _also_failing(e: Evidence, blame: Blame) -> list[Finding]:
    """A second fault that the main one would otherwise hide."""
    found = []
    steps = _steps(e)
    before = steps[: [name for name, _ in steps].index(blame.step or "")]
    earlier = weigh(before, _reached(e))
    if earlier.step and earlier.chance >= LIKELY and "gateway" in e.pings:
        title = f"{ALSO_LOST} about {earlier.loss:.0%} of the data is being lost {PLACES[earlier.step]}"
        found.append(Finding("warning", title))
    if e.dns and not e.dns.ok and blame.loss < 0.5:
        title = "Website names could not be looked up either. The data loss may be why, or DNS may be broken too"
        found.append(Finding("warning", title))
    return found


def _words(key: str) -> str:
    return re.sub(r"(?<=[a-z])(?=[A-Z0-9])", " ", redact.code(key)).replace("_", " ").lower()


def _restart_time(e: Evidence) -> str:
    """When the dish plans to restart for an update. It was right to the second when this was checked."""
    planned = number((e.dish or {}).get("softwareUpdateStats", {}).get("rebootScheduledUtcTime"))
    if planned is None or not e.now < planned < e.now + 7 * 86400:
        return ""
    return f"Planned for {clock(planned, e.now)}. Expect about 2 minutes without internet then."


def _dish_health(e: Evidence) -> list[Finding]:
    found: list[Finding] = []
    dish = e.dish or {}
    checks = e.dish_diagnostics or {}
    if checks.get("hardwareSelfTest") == "FAILED":
        codes = ", ".join(_words(str(code)) for code in checks.get("hardwareSelfTestCodes", []))
        title = "The dish failed its own hardware test" + (f" ({codes})" if codes else "")
        # On one dish "general" came and went for nine hours while the connection stayed perfect.
        advice = "This can come and go by itself. Contact Starlink support if it is still there tomorrow."
        found.append(Finding("warning", title, advice=advice))
    if dish.get("isSnrPersistentlyLow"):
        found.append(Finding("warning", "The dish says its signal has been weak for a long time"))
    blocked = dish.get("obstructionStats", {})
    share = number(blocked.get("fractionObstructed")) or 0
    known_for = number(blocked.get("validS"))
    settled = known_for is None or known_for >= NEW_MAP_S  # a new map judges the sky from a few minutes
    if blocked.get("currentlyObstructed") or (share >= OBSTRUCTED_SHARE and settled):
        now = "right now" if blocked.get("currentlyObstructed") else "part of the time"
        title = f"The dish's view is blocked {now}" + (f" ({share:.1%} of the sky)" if settled else "")
        cut = number(blocked.get("timeObstructed"))
        harmless = cut is not None and cut < OBSTRUCTED_TIME and not blocked.get("currentlyObstructed")
        if harmless:  # the share alone hovers around the limit, and says nothing about what it costs
            found.append(Finding("note", title, "It has hardly ever cut the connection."))
        else:
            advice = f"Look from the ground for trees, roofs or poles. {NO_CLIMBING}"
            found.append(Finding("warning", title, advice=advice))
    error = aim_error(dish.get("alignmentStats", {}))
    if error is not None and error > MISAIMED_DEG:
        title = f"The dish is aimed {error:.0f}° away from its best direction"
        calm = bool(e.pings) and all(result.received == result.sent for result in e.pings.values())
        detail = "No pings were lost in this test, so it does no visible harm right now." if calm else ""
        found.append(Finding("warning", title, detail, TURN_DISH))
    if dish.get("softwareUpdateState") == "REBOOT_REQUIRED" or dish.get("alerts", {}).get("installPending"):
        found.append(Finding("note", "The dish has an update waiting and will restart to install it", _restart_time(e)))
    return found


def _alerts(e: Evidence) -> list[tuple[bool, Finding]]:
    """Alerts from the dish and router, each marked by whether it can cut the connection."""
    found = []
    for device, status in (("Dish", e.dish), ("Router", e.router)):
        for key, active in (status or {}).get("alerts", {}).items():
            if active and key not in QUIET_ALERTS:
                words = ALERTS.get(key) or f"{_words(key)} (dishdoctor does not know this one)"
                finding = Finding("warning", f"{device} alert: {words}", advice=ALERT_ADVICE.get(key, ""))
                found.append((key in URGENT_ALERTS, finding))
    return found


def _own_wifi(e: Evidence) -> list[Finding]:
    if not e.network.wifi:
        return []
    own = next((c for c in e.clients if e.network.address and c.get("ipAddress") == e.network.address), None)
    views = []
    if e.wifi:
        views.append((e.wifi.signal_dbm, e.wifi.snr, "this computer hears the router"))
    if own:
        views.append((number(own.get("signalStrength")), number(own.get("snr")), "the router hears this computer"))
    rated = [(wifi.rate(signal, snr), signal, words) for signal, snr, words in views]
    bad = [view for view in rated if view[0] in ("poor", "weak")]
    if not bad:
        return []
    worst = "poor" if any(rating == "poor" for rating, _, _ in bad) else "weak"
    detail = "; ".join(f"{words} at {signal:.0f} dBm" for _, signal, words in bad if signal is not None) + "."
    detail = detail[0].upper() + detail[1:] + " Speeds will be lower, and calls may break up."
    return [Finding("warning", f"This computer's Wi-Fi signal is {worst}", detail, "Move closer to the router.")]


def _watch(e: Evidence, failing: bool = False) -> list[Finding]:
    """Things worth knowing that are not the present fault, the most telling first."""
    found: list[Finding] = []
    if e.router_history or e.dish_history:
        logs = timeline.read_logs(e.router_history, e.dish_history, e.now, timeline.update_hour(e.dish), e.cut_off)
        past = timeline.report(logs, e.now - RECENT_S, e.now)
        for item in past.incidents[-3:]:
            lost = item.no_internet_in_period_s
            when = clock(item.start, e.now) + (f", {duration(lost)} without internet" if lost else "")
            level = "note" if item.kind == "planned" else "warning"
            title, summary = f"Problem in the last hour ({when})", item.summary
            if failing and item.ongoing and item.kind != "planned":
                title = f"The internet has been failing since {when}, and still was at the end of the log"
                summary = "" if _account_problem(e) else summary  # the logs cannot see an account block
            found.append(Finding(level, title, summary))
        if past.choppy:
            title = f"The connection dropped briefly {past.choppy.dropouts} times in the last hour"
            found.append(Finding("warning", title))
        elif past.missed_pings > MISSED_PINGS:
            title = f"The router missed {past.missed_pings} of its pings to Starlink in the last hour"
            found.append(Finding("note", title, "On their own, those are rarely noticeable."))
    account = _account_problem(e)
    if account:
        found.append(Finding("warning", f"Starlink has restricted this dish: {account}"))
    alerts = _alerts(e)
    found += [finding for urgent, finding in alerts if urgent]
    found += _dish_health(e)
    found += [finding for urgent, finding in alerts if not urgent]
    found += _own_wifi(e)
    if any((number(radio.get("thermalStatus", {}).get("dutyCycle")) or 100) < 100 for radio in e.radios):
        found.append(Finding("warning", "The router is slowing its Wi-Fi to cool down", advice="Give it more air."))
    found += [Finding("warning", text) for text in recent.troubles(e.router_history)]

    dish = e.dish or {}
    limits = {dish.get("dlBandwidthRestrictedReason"), dish.get("ulBandwidthRestrictedReason")}
    for reason in sorted(str(item) for item in limits - {None, "NO_LIMIT", "UNKNOWN"}):
        # A policy limit is how some plans normally work. The other reasons are changes from normal.
        level = "note" if reason == "POLICY_LIMIT" else "warning"
        title = f"Starlink is limiting speed: {LIMITS.get(reason, _words(reason))}"
        found.append(Finding(level, LIMITS[reason] if reason == "POLICY_LIMIT" else title))
    if e.traffic and e.traffic.works and e.traffic.ipv6 is False:
        detail = "Neither Cloudflare nor Google answered over it. Most sites still work, but some may be slow to open."
        found.append(Finding("warning", "The newer kind of internet address (IPv6) is not working", detail))
    if e.dns and e.dns.ok and (e.dns.ms or 0) > 1000:
        found.append(Finding("warning", f"Looking up website names is slow ({e.dns.ms:.0f} ms)"))

    top = wifi.busiest(e.clients, _latest(e, "downlinkThroughputBps") / 1e6)
    if top:
        name, mbps, total = top
        found.append(Finding("note", f'"{name}" is using {mbps:.0f} of the {total:.0f} Mbps being downloaded'))
    if e.network.vpn:
        found.append(Finding("note", "A VPN is carrying this computer's traffic, which can hide or cause problems"))
    far = {site: e.pings[name] for name, site in (("cloudflare", "1.1.1.1"), ("google", "8.8.8.8")) if name in e.pings}
    bad = [site for site, result in far.items() if result.sent - result.received >= 3 and result.loss >= LOSSY]
    clean = [site for site, result in far.items() if result.sent - result.received <= 1]
    near = e.pings.get("gateway")  # when the first step loses pings too, the far site is not to blame
    if len(bad) == 1 and len(clean) == 1 and (near is None or near.loss < LOSSY):
        found.append(Finding("note", f"Only {bad[0]} is losing pings, so that is probably a problem at its end"))
    return found


def _ping_blocked(e: Evidence) -> bool:
    """Real connections work and no ping gets that far, so ping says nothing about the connection."""
    return _web_works(e) and bool(_far(e)) and not any(result.received for result in _far(e))


def _hops(e: Evidence) -> list[Hop]:
    if _ping_blocked(e):
        return []
    hops = []
    for name, result in e.pings.items():
        if name == "dish" and not result.received and e.dish is None and e.router is None:
            continue
        typical, slow = (None if value is None else round(value, 1) for value in (result.median, result.p95))
        hops.append(Hop(LABELS[name], round(result.loss * 100, 1), typical, slow))
    return hops


def _working_headline(e: Evidence, warnings: list[Finding]) -> tuple[str, str, str]:
    """Area, headline and confidence when nothing is failing now."""
    if e.router is None and e.dish is None:
        if _maybe_stalled(e):
            return "not_visible", "Part of the connection works, but the router and 8.8.8.8 hardly answer", "low"
        if "starlink" in e.pings:
            text = "The connection works and looks like Starlink, but its router and dish cannot be reached from here"
        else:
            text = "The connection works, but this does not look like a Starlink network"
        return "not_visible", text, "medium"
    if not _far(e):
        return "none", "Web pages load, but ping could not run, so loss and delay could not be tested", "medium"
    if _ping_blocked(e) and any(_answered(e, name) for name in ("cloudflare", "google")):
        return "none", "Web pages load, but pings stopped being answered during the test", "medium"
    if _ping_blocked(e):
        return "none", "Web pages load, but this network blocks ping, so loss and delay could not be tested", "medium"
    if not warnings:
        return "none", "Everything is working right now", "high"
    count = f"{len(warnings)} problems need" if len(warnings) > 1 else "1 problem needs"
    return "none", f"The internet works right now, but {count} a look", "high"


def _dish_troubles(e: Evidence) -> bool:
    """Whether the dish's own status names anything at all, however small."""
    dish = e.dish or {}
    limits = {dish.get("dlBandwidthRestrictedReason"), dish.get("ulBandwidthRestrictedReason")}
    alert = any(on and key not in QUIET_ALERTS for key, on in dish.get("alerts", {}).items())
    return alert or bool(limits - {None, "NO_LIMIT", "UNKNOWN"}) or bool(_dish_health(e))


def _also_fine(e: Evidence) -> list[str]:
    """Without this, a reader cannot tell a test that passed from one that was never made."""
    fine = []
    if e.dns and e.dns.ok and not e.dns_failed_first and (e.dns.ms or 0) <= 1000:
        fine.append("website name lookup (DNS)")
    if _web_works(e):
        fine.append("a secure web connection")
    if e.traffic and e.traffic.sign_in_page is False:
        fine.append("no sign-in page in the way")
    return fine


def judge(e: Evidence) -> Diagnosis:
    """Turn measurements into one answer plus things worth watching."""
    extra: list[Finding] = [Finding("note", text) for text in e.problems]
    seen = {"router_visible": e.router is not None, "dish_visible": e.dish is not None}
    if not _far(e) and e.traffic is None:
        title = "The connection could not be tested from this computer"
        fault = Finding("fault", title, "None of the tests could run, so this says nothing about Starlink.")
        return Diagnosis(False, "unknown", title, "low", [fault, *extra], [], **seen)
    during: list[Finding] = []
    result = _find_fault(e, during)
    if (result is None or result[0] == "unknown") and _maybe_stalled(e):
        detail = (
            "Only 1.1.1.1 answers normally: Wi-Fi puts its replies in a faster lane. "
            "A few networks always look like this."
        )
        advice = "If pages do not load, turn this computer's Wi-Fi off and on, then test again."
        during.insert(0, Finding("warning", "Wi-Fi may be holding data back", detail, advice))
    watch = [*during, *_watch(e, failing=result is not None)]
    if result:
        area, fault, confidence = result
        if area in ("account", "sign_in"):
            watch = [item for item in watch if "restricted this dish" not in item.title]
        warnings = sum(item.level == "warning" for item in watch)
        hops = [] if _no_network(e) else _hops(e)
        return Diagnosis(False, area, fault.title, confidence, [fault, *watch, *extra], hops, **seen, warnings=warnings)
    bad = [item for item in watch if item.level == "warning"]
    area, headline, confidence = _working_headline(e, bad)
    findings, fine = [*watch, *extra], _also_fine(e)
    if (e.dish or {}).get("disablementCode") == "OKAY" and not _dish_troubles(e):
        fine.append("the dish reports no alerts and no restriction")
    return Diagnosis(True, area, headline, confidence, findings, _hops(e), **seen, warnings=len(bad), also_fine=fine)
