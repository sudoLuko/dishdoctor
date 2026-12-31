"""Work out what went wrong earlier from the logs the router and dish already keep.

The router keeps 12 hours of one-per-second pings and an event log. The dish keeps an event
log and a list of outages, but loses both when it restarts. Neither log is always complete,
so every result also says what the logs cover.

Two rules keep this honest. Lost time comes from the pings, and events only explain it; events
stand in for pings only where there are none. And blame goes to whatever covers most of the
lost time, not to whichever event happens to be nearby.
"""

from __future__ import annotations

import dataclasses
import re
import statistics
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import accumulate
from typing import Any

from . import redact
from .values import GPS_TO_UNIX_S, clock, duration, number, percentile, period, seconds, since, unwrap_ring

Span = tuple[float, float]

JOIN_GAP_S = 120  # bad periods closer than this are one incident
BLIP_S = 5  # shorter periods are ordinary, and are only counted
STRAY_S = 2.5  # the router's pings can fail for this long without anything else failing
LISTED_S = 15  # incidents that lost less than this in total are counted, not listed
BLIP_GAP_S = 15  # a short period joins an incident only when it is this close
RESTART_LOOKBACK_S = 3600
PING_LAG_S = 2.0  # the router stamps its pings about this much later than the dish stamps the same outage
MATCH_S = 2.0  # how far apart the two logs may still be about one event
CLOCK_OFF_S = 10  # correct a device clock only when it is wrong by more than a slow reply could explain
WAKE_S = 120  # after sleeping or being stowed, a dish may need this long to get back online
ONLINE_S = 60  # once back this long after a restart, a later failure is a new one
SLACK_S = 20  # a hole in the ping history this short does not matter
UPDATE_WINDOW_H = 0.55  # half an hour either side, and a little for the time it takes to begin
BACK_S = 10  # the internet working for this long inside an incident is worth telling
WAS_BACK = "In between, the internet was back"
NO_REASON = "the dish logged no reason"  # said, or a reader gives it the reason of the dropout next to it
LOGGABLE_S = 10  # a dish does not always log a shorter fault, so its silence then means nothing

# Tuned on one 12-hour recording: about 3 one-second dropouts an hour were normal, and 56 to 79 were not.
CHOPPY_PER_HOUR = 15
CHOPPY_LOST_S, CHOPPY_WINDOW_S = 10, 300
LOSSY_PCT = 0.5  # those few dropouts an hour are under 0.1%
SLOW_MS, SLOW_TIMES_USUAL, SLOW_SHARE = 100, 3, 0.25
SLOW_WINDOW_S, SLOW_MIN_S = 60, 120

# What each event says about where a fault is.
SATELLITE = {"SKY_SEARCH", "NO_SATS", "NO_SCHEDULE", "NO_DOWNLINK", "NO_PINGS", "UNKNOWN", "INHIBIT_RF"}
DISH_STATES = {
    "THERMAL_SHUTDOWN": "the dish shut down because it was too hot",
    "STOWED": "the dish was stowed, which is a setting or someone's choice",
    "SLEEPING": "the dish was in its scheduled sleep",
    "ACTUATOR_ACTIVITY": "the dish was moving itself",
    "CABLE_TEST": "the dish was running a cable test",
    "MOVING_WHILE_NOT_ALLOWED": "the dish was moving, which the plan does not allow",
}
ON_PURPOSE = {"STOWED", "SLEEPING"}
ROUTER_RESTARTS = {
    "ROUTER_REBOOT",
    "ROUTER_POWER_CYCLE",
    "ROUTER_REBOOT_CONFIG_UPDATE",
    "ROUTER_FACTORY_RESET",
}
CABLE_DOWN = {"ROUTER_DISH_PING_DROP", "ROUTER_WAN_ETH_DOWN_FDIR", "UT_ALERT_ETH_NO_LINK"}
CABLE = CABLE_DOWN | {"ROUTER_WAN_ETH_HIGH_PACKET_LOSS"}
# These mean the connection was cut. The degraded ones mean trouble, but not how much was lost.
CUT = SATELLITE | set(DISH_STATES) | CABLE_DOWN | {"OBSTRUCTED", "BOOTING"}
DEGRADED = {"ROUTER_WAN_ETH_HIGH_PACKET_LOSS", "HIGH_DOWNLINK_PACKET_LOSS", "ROUTER_POP_IPV4_PING_DROP"}
WIFI = {"CLIENT_SWITCHING_BAND", "CLIENT_RECONNECTING_OFTEN", "CLIENT_SWITCHING_UPSTREAM_MAC"}

PLAIN = {
    "SKY_SEARCH": "searching the sky for satellites",
    "NO_SATS": "no satellites in view",
    "NO_SCHEDULE": "no satellite assigned",
    "NO_DOWNLINK": "no signal from the satellite",
    "NO_PINGS": "no replies through the satellite",
    "OBSTRUCTED": "something blocking the dish's view of the sky",
    "INHIBIT_RF": "dish radio switched off",
    "BOOTING": "dish starting up",
    "HIGH_DOWNLINK_PACKET_LOSS": "heavy data loss from the satellite down to the dish",
    "ROUTER_WAN_ETH_HIGH_PACKET_LOSS": "data loss between router and dish",
    "ROUTER_POP_IPV4_PING_DROP": "router had trouble reaching Starlink",
    "ROUTER_POP_IPV6_PING_DROP": "router had trouble reaching Starlink over IPv6",
    "ROUTER_DISH_PING_DROP": "router could not reach the dish",
    "ROUTER_PUBLIC_IPV4_CHANGE": "public address changed",
    "ROUTER_SOFTWARE_UPDATE": "router software updated",
}


@dataclass
class Event:
    start: float
    end: float
    source: str  # "router" or "dish"
    code: str
    client: str | None = None

    @property
    def plain(self) -> str:
        return PLAIN.get(self.code, self.code.replace("_", " ").lower())


@dataclass
class Incident:
    start: float
    end: float
    kind: str  # outage, unstable (dropped again and again), restart, planned, or trouble (logged, no loss measured)
    side: str  # power, router restart, dish restart, cable, dish, obstruction, satellite, starlink or unknown
    summary: str
    confidence: str
    no_internet_s: float | None  # over the whole incident; None when nothing recorded it
    no_internet_in_period_s: float | None = None  # only the part inside the period that was asked about
    ongoing: bool = False
    may_have_begun_earlier: bool = False  # it was already under way when the ping history starts
    notes: list[str] = field(default_factory=list)


@dataclass
class SlowPeriod:
    start: float
    end: float
    typical_ms: float
    slowest_5pct_ms: float


@dataclass
class Choppy:
    """The stretch with the most brief dropouts, when there were too many to be normal."""

    start: float
    end: float
    dropouts: int
    no_internet_s: float


@dataclass
class Logged:
    """Something else the devices logged."""

    what: str
    at: list[float]  # oldest first
    lasted: list[float]  # seconds, one for each
    unanswered: list[float | None] = field(default_factory=list)  # router pings lost meanwhile; None: not measured


@dataclass
class Switching:
    device: str
    times: int


@dataclass
class Logs:
    """Everything the devices remember, on this computer's clock."""

    now: float
    events: list[Event] = field(default_factory=list)
    lost: list[Span] = field(default_factory=list)  # periods without replies
    measured: list[Span] = field(default_factory=list)  # where the ping history has readings
    drops: list[float | None] = field(default_factory=list)  # one per second, from `ping_from`
    slow: list[SlowPeriod] = field(default_factory=list)
    usual_ms: float | None = None
    ping_from: float | None = None
    ping_to: float | None = None
    router_from: float | None = None
    dish_from: float | None = None
    corrections: list[str] = field(default_factory=list)
    update_hour: float | None = None  # when the dish restarts for updates, in local time


@dataclass
class Brief:
    """One short dropout."""

    start: float
    lost_s: float
    whole_s: float  # longer than `lost_s` when it came in pieces
    cause: str = ""  # what the dish logged at that moment


@dataclass
class Report:
    start: float
    end: float
    incidents: list[Incident]
    brief_dropouts: int
    brief_dropouts_s: float
    longest_dropout_s: float
    choppy: Choppy | None
    slow_periods: list[SlowPeriod]
    usual_ms: float | None
    also_logged: list[Logged]
    band_switching: list[Switching]
    lost_pct: float | None  # how much the router's pings lost, leaving out time the dish was off on purpose
    pings: tuple[int, int]  # how many the router sent, and how many got no reply, likewise
    router_pings_cover_period: bool
    dish_from: float | None
    dish_log_covers_period: bool
    restarted: dict[str, bool]  # "router" and "dish", as far as the log of each covers the period
    pings_from: float | None  # where the ping history begins, which is what measures an outage
    nothing_recorded: bool  # no log reaches this period at all
    gaps: list[str]
    missed_pings: int = 0  # times only the router's own pings failed, for a second or two
    brief_causes: list[tuple[str, int]] = field(default_factory=list)  # what the dish logged at the brief dropouts
    brief_times: list[Brief] = field(default_factory=list)
    account: str | None = None  # a restriction that Starlink reports now


def _logged(log: dict[str, Any], source: str, shift: float) -> list[Event]:
    events = []
    for item in log.get("events", []):
        start = seconds(item.get("startTimestampNs")) + shift
        client = item.get("clientSwitchingBandMetadata", {}).get("clientId")
        events.append(
            Event(
                start,
                start + seconds(item.get("durationNs")),
                source,
                redact.code(re.sub(r"^EVENT_REASON_(OUTAGE_)?", "", str(item.get("reason", "UNKNOWN")))),
                str(client) if client is not None else None,
            )
        )
    return events


def _runs(flags: Iterable[bool], first: float) -> list[Span]:
    """Turn one flag per second into the periods where it was set."""
    periods, opened, index = [], None, -1
    for index, flag in enumerate(flags):
        if flag and opened is None:
            opened = index
        elif not flag and opened is not None:
            periods.append((first + opened, first + index))
            opened = None
    if opened is not None:
        periods.append((first + opened, first + index + 1))
    return periods


def _join(spans: Iterable[Span], gap: float) -> list[Span]:
    joined: list[Span] = []
    for start, end in sorted(spans):
        if joined and start - joined[-1][1] <= gap:
            joined[-1] = (joined[-1][0], max(joined[-1][1], end))
        else:
            joined.append((start, end))
    return joined


def _overlap(start: float, end: float, spans: Iterable[Span]) -> float:
    """Seconds of the period covered by the spans, counting overlapping spans once."""
    return _covered(start, end, _join(spans, 0))


def _covered(start: float, end: float, spans: list[Span]) -> float:
    """The same for spans that are already in order and apart, which is much faster."""
    return sum(max(0.0, min(end, b) - max(start, a)) for a, b in _near(spans, start, end))


def _clip(spans: Iterable[Span], start: float, end: float) -> list[Span]:
    return [(max(a, start), min(b, end)) for a, b in spans if a < end and b > start]


def _without(spans: Iterable[Span], holes: list[Span]) -> list[Span]:
    """The parts of the spans that lie outside every hole. The holes must be in order and apart."""
    left = []
    for start, end in spans:
        for a, b in _near(holes, start, end):
            if a > start:
                left.append((start, a))
            start = max(start, b)
        if end > start:
            left.append((start, end))
    return left


def _near(spans: list[Span], start: float, end: float) -> list[Span]:
    """The spans that touch a period. They must be in order and apart, as `Logs.lost` is."""
    first = bisect_left(spans, start, key=lambda span: span[1])
    return spans[first : bisect_right(spans, end, key=lambda span: span[0])]


def find_slow(samples: Sequence[Any], end: float) -> tuple[list[SlowPeriod], float | None]:
    """Find periods when replies came back late, and the usual delay to compare them with."""
    values = [number(sample) for sample in samples]
    replies = [value for value in values if value]
    if len(replies) < 600:
        return [], None
    usual = statistics.median(replies)
    limit = max(SLOW_MS, SLOW_TIMES_USUAL * usual)
    got = [0, *accumulate(1 if value else 0 for value in values)]
    late = [0, *accumulate(1 if value and value > limit else 0 for value in values)]
    half, size, first = SLOW_WINDOW_S // 2, len(values), end - len(values)

    def is_slow(index: int) -> bool:
        low, high = max(0, index - half), min(size, index + half)
        seen = got[high] - got[low]
        return seen >= half and late[high] - late[low] > SLOW_SHARE * seen

    periods = []
    for start, stop in _join(_runs(map(is_slow, range(size)), first), JOIN_GAP_S):
        inside = [value for value in values[round(start - first) : round(stop - first)] if value]
        if stop - start >= SLOW_MIN_S and inside:
            periods.append(SlowPeriod(start, stop, statistics.median(inside), percentile(inside, 0.95)))
    return periods, usual


def _clock_shift(log: dict[str, Any], device: str, logs: Logs) -> float:
    """How much to add to a device's times. Its clock can be wrong, especially after an outage."""
    theirs = seconds(log.get("currentTimestampNs"))
    shift = logs.now - theirs if theirs else 0.0
    if abs(shift) <= CLOCK_OFF_S:
        return 0.0
    way = "behind" if shift > 0 else "ahead"
    logs.corrections.append(f"The {device}'s clock is {duration(abs(shift))} {way}. Times here are corrected.")
    return shift


def update_hour(status: dict[str, Any] | None) -> float | None:
    """The hour the dish has set for restarting after an update, from its status."""
    return number((status or {}).get("config", {}).get("swupdateRebootHour"))


def read_logs(
    router: dict[str, Any] | None,
    dish: dict[str, Any] | None,
    now: float,
    update_hour: float | None = None,
    older: Sequence[str] = (),
) -> Logs:
    """Combine the raw history replies. Either may be missing.

    `older` names the devices whose log was not read at `now` but before, so their clocks cannot be compared with it.
    """
    logs = Logs(now, update_hour=update_hour)
    if router:
        log = router.get("eventLog", {})
        shift = 0.0 if "router" in older else _clock_shift(log, "router", logs)
        logs.events += _logged(log, "router", shift)
        begin = seconds(log.get("startTimestampNs"))
        logs.router_from = begin + shift if begin else None
        current = int(number(router.get("current")) or 0)
        drops = [number(sample) for sample in unwrap_ring(router.get("pingDropRate", []), current)]
        if any(drop is not None for drop in drops):
            end = (seconds(log.get("currentTimestampNs")) or now) + shift - PING_LAG_S
            first = end - len(drops)
            logs.ping_from, logs.ping_to, logs.drops = first, end, drops
            logs.lost = _runs((drop is not None and drop >= 0.5 for drop in drops), first)
            logs.measured = _runs((drop is not None for drop in drops), first)
            logs.slow, logs.usual_ms = find_slow(unwrap_ring(router.get("pingLatencyMs", []), current), end)
    if dish:
        log = dish.get("eventLog", {})
        shift = 0.0 if "dish" in older else _clock_shift(log, "dish", logs)
        logs.events += _logged(log, "dish", shift)
        begin = seconds(log.get("startTimestampNs"))
        logs.dish_from = begin + shift if begin else None
        # The outage list repeats the event log but can name a different cause, so add what differs.
        known: dict[str, list[Span]] = {}
        for event in logs.events:
            known.setdefault(event.code, []).append((event.start, event.end))
        for item in dish.get("outages", []):
            start = seconds(item.get("startTimestampNs")) + GPS_TO_UNIX_S + shift
            end = start + seconds(item.get("durationNs"))
            code = redact.code(item.get("cause", "UNKNOWN"))
            if not any(abs(a - start) <= MATCH_S and abs(b - end) <= MATCH_S for a, b in known.get(code, [])):
                logs.events.append(Event(start, end, "dish", code))
            logs.dish_from = min(logs.dish_from or start, start)
    logs.events.sort(key=lambda event: event.start)
    return logs


def _measured(logs: Logs, start: float, end: float) -> bool:
    """Did the router's pings cover at least half of this?"""
    if logs.ping_from is None or start < logs.ping_from:
        return False
    end = max(end, start + 1)
    return _covered(start, end, logs.measured) >= 0.5 * (end - start)


def _group(spans: list[Span]) -> list[Span]:
    """Join bad periods into incidents.

    Dropouts of a second or two are common. If they could chain together, they would drag an
    incident's start far ahead of the real failure, so they only join one they almost touch.
    """
    long = _join([span for span in spans if span[1] - span[0] >= BLIP_S], JOIN_GAP_S)
    return _join(long + [span for span in spans if span[1] - span[0] < BLIP_S], BLIP_GAP_S)


def _lost(start: float, end: float, events: list[Event], logs: Logs) -> list[Span] | None:
    """When there was no internet. Pings decide where they exist, and logged cuts stand in where they do not."""
    cuts = _join(((event.start, event.end) for event in events if event.code in CUT), 0)
    spans = _clip([*_near(logs.lost, start, end), *_without(cuts, logs.measured)], start, end)
    return _join(spans, 0) if spans or _measured(logs, start, end) else None


def _first_restarts(start: float, events: list[Event]) -> tuple[Event | None, Event | None]:
    """The router and dish restarts that could have caused this. People also restart things because of an outage."""

    # A router that lost the dish does not count as a cut: that is how a dish without power looks.
    cuts = _join(((e.start, e.end) for e in events if e.code in CUT - CABLE_DOWN - {"BOOTING"}), 0)
    restarts = [event for event in events if event.code in ROUTER_RESTARTS or event.code == "BOOTING"]
    first = [e for e in restarts if _covered(start, e.start, cuts) < max(10.0, 0.5 * (e.start - start))]
    router = next((e for e in first if e.code in ROUTER_RESTARTS and e.start <= start + 30), None)
    boot = next((e for e in first if e.code == "BOOTING" and e.start <= start + JOIN_GAP_S), None)
    return router, boot


def _at_update_time(moment: float, hour: float | None) -> bool:
    """Starlink says the restart comes within 30 minutes of the chosen hour, 3:00 unless it was changed."""
    if hour is None:
        return False
    at = datetime.fromtimestamp(moment)
    apart = abs(at.hour + at.minute / 60 + at.second / 3600 - hour)
    return min(apart, 24 - apart) <= UPDATE_WINDOW_H


def _restart(
    start: float, end: float, events: list[Event], now: float, update_hour: float | None = None
) -> tuple[tuple[str, str, str] | None, list[str]]:
    """Was a restart the cause? Gives (side, summary, confidence) if so, and notes either way."""
    notes = []
    router, boot = _first_restarts(start, events)
    for device, chosen, codes in (("router", router, ROUTER_RESTARTS), ("dish", boot, {"BOOTING"})):
        other = next((event for event in events if event.code in codes), None)
        if other and not chosen:
            notes.append(f"The {device} restarted at {clock(other.start, now)}, after the trouble had begun.")
    if not router and not boot:
        return None, notes
    up = max(event.end for event in (router, boot) if event)
    late = end - up > 600
    then = f", then took {duration(end - up)} to get back online" if late else ""
    sure = "high"
    if router and boot:
        side, who = "power", "The Starlink router and dish restarted together"
        notes.append("That fits a power cut, or both being unplugged.")
    elif router:
        side, who = "router restart", "The Starlink router restarted"
    else:
        side, who, delay = "dish restart", "The dish restarted", boot.start - start
        gone = [(event.start, event.end) for event in events if event.code in CABLE_DOWN]
        if delay > 30 and _overlap(start, boot.start, gone) < 0.5 * delay:
            sure = "medium"
            text = (
                f"It restarted {duration(delay)} after the connection failed. It may have had no power until then, or "
            )
            notes.append(text + "someone may have restarted it because of the outage.")
        if _at_update_time(boot.start, update_hour):
            text = f"It installs updates around {int(update_hour or 0):02d}:00, so an update is the likely reason."
            notes.append(f"{text} It does not mean it is faulty.")
        else:
            text = "Why it restarted is not recorded: power, the cable, an update or a person."
            notes.append(f"{text} It does not mean it is faulty.")
    lengths: Counter[str] = Counter()
    for event in events:
        if event.code in CUT - {"BOOTING"} and event.end > up:
            lengths[event.plain] += event.end - max(event.start, up)
    if late and lengths:
        notes.append(f"After that, the logs mostly say: {lengths.most_common(1)[0][0]}.")
    elif late:
        notes.append("The logs do not say what kept it offline after that.")
    return (side, f"{who}{then}.", sure), notes


def _explain(start: float, end: float, events: list[Event], logs: Logs) -> tuple[str, str, str, str, list[str]]:
    """Decide whose side an incident was on: (kind, side, summary, confidence, notes)."""
    restart, notes = _restart(start, end, events, logs.now, logs.update_hour)
    if restart:
        return "restart", *restart, notes

    lost = _lost(start, end, events, logs)
    if not lost:  # nothing measured here, so go by the length of the events
        lost = [(event.start, event.end) for event in events if event.end > event.start] or [(start, end)]
    total = _overlap(start, end, lost) or 1.0

    def explains(codes: Iterable[str]) -> float:
        """The share of the lost time that events with these codes cover."""
        spans = _join([(e.start - MATCH_S, e.end + MATCH_S) for e in events if e.code in codes and e.end > e.start], 0)
        return sum(_covered(a, b, spans) for a, b in _join(lost, 0)) / total

    causes: list[tuple[str, str, set[str]]] = [
        *(
            ("dish", f"{words[0].upper()}{words[1:]}.", {code})
            for code, words in DISH_STATES.items()
            if code not in ON_PURPOSE
        ),
        ("obstruction", "Something blocked the dish's view of the sky.", {"OBSTRUCTED"}),
        ("cable", "The router lost contact with the dish. Suspect the cable, its plugs or the dish's power.", CABLE),
        ("satellite", "The dish was running but could not hold its satellite link.", SATELLITE),
    ]
    ranked = sorted(((explains(codes), side, words, codes) for side, words, codes in causes), key=lambda c: -c[0])
    share, side, words, _ = ranked[0]
    if share >= 0.2:
        confidence = "high" if share >= 0.5 and side != "cable" else "medium"
        if side == "cable" and logs.dish_from is not None and logs.dish_from > end + MATCH_S:
            text = (
                "The dish's log does not go back this far. A dish that restarts looks the same as a bad cable or plug."
            )
            notes.append(text)
            if _at_update_time(start, logs.update_hour):
                notes.append(f"The dish installs updates around {int(logs.update_hour or 0):02d}:00, which would fit.")
            return "", "unknown", "The router lost contact with the dish.", "low", notes
        if side == "cable" and not any(event.code in CABLE_DOWN for event in events):
            words = "Data was being lost between the router and the dish. Suspect the cable or its plugs."
        if side == "satellite":
            notes += _satellite_notes(start, events, logs)
        others = [other[2].rstrip(".") for other in ranked[1:] if other[0] >= 0.2]
        if others:
            notes.append(f"Part of it had another cause: {'; '.join(others)}.")
        if side == "obstruction":
            notes.append("Look from the ground for trees or anything else in the dish's view.")
        return "", side, words, confidence, notes

    if {event.code for event in events} & DEGRADED and not any(event.code in CUT for event in events):
        if not _measured(logs, start, end):
            words = sorted({event.plain for event in events if event.code in DEGRADED})
            return "trouble", "unknown", f"The logs mention this: {', '.join(words)}.", "low", notes
    if logs.dish_from is None or logs.dish_from > start + 60:
        notes.append("The dish's log does not cover this time, so its side of the story is missing.")
        words = "The router could not reach the internet, but the logs do not show where it broke."
        return "", "unknown", words, "low", notes
    if max(b - a for a, b in lost) >= LOGGABLE_S:
        words = "The dish logged no fault that explains this, so it was probably further into Starlink's network."
        return "", "starlink", words, "medium", notes
    notes.append("Each gap was short, and the dish does not always log short ones.")
    return "", "unknown", "The connection kept dropping for a few seconds at a time.", "low", notes


def _satellite_notes(start: float, events: list[Event], logs: Logs) -> list[str]:
    lengths: Counter[str] = Counter()
    for event in events:
        if event.code in SATELLITE:
            lengths[event.plain] += event.end - event.start
    notes = ["The dish logged: " + ", ".join(words for words, _ in lengths.most_common(3)) + "."]
    restart = max((e.start for e in logs.events if e.code == "BOOTING" and e.start < start), default=None)
    if restart is not None and start - restart <= RESTART_LOOKBACK_S:
        notes.append(f"This began {duration(start - restart)} after the dish restarted.")
    notes.append("The logs do not say why. A moved dish, a blocked view, weather or a Starlink fault can all do this.")
    return notes


def _planned(logs: Logs) -> list[Span]:
    """When the dish was off on purpose, with the short wait to get back online afterwards."""
    cuts = [(event.start, event.end) for event in logs.events if event.code in CUT]
    offline = _join([*logs.lost, *_without(_join(cuts, 0), logs.measured)], BLIP_S)
    spans = []
    for start, end in _join(
        [(e.start, e.end) for e in logs.events if e.code in ON_PURPOSE and e.end > e.start], BLIP_S
    ):
        back = max((b for a, b in offline if a <= end + MATCH_S and end < b <= end + WAKE_S), default=end)
        spans.append((start, back))
    return _join(spans, 0)


def _split(start: float, end: float, events: list[Event], logs: Logs) -> list[Span]:
    """Separate a restart from a new failure that came after the connection was back."""
    restarts = [event for event in _first_restarts(start, events) if event]
    if not restarts:
        return [(start, end)]
    up = max(event.end for event in restarts)
    online = _join(_lost(start, end, events, logs) or [], ONLINE_S)
    for (_, stopped), (again, _) in zip(online, online[1:], strict=False):
        if stopped >= up - MATCH_S and _overlap(again, end, online) >= LISTED_S:
            later = [event for event in events if event.end >= again - MATCH_S]
            return [(start, stopped), *_split(again, end, later, logs)]
    return [(start, end)]


def _find(logs: Logs) -> list[tuple[Incident, list[Span] | None]]:
    """Every incident, with the exact times it had no internet."""

    def is_bad(event: Event) -> bool:
        if _measured(logs, event.start, event.end):  # the pings already show short cuts, and degraded periods
            return event.code in CUT and event.end - event.start >= BLIP_S
        return event.code in CUT | DEGRADED and event.end > event.start

    def inside(start: float, end: float) -> list[Event]:
        near = [e for e in others if e.start <= end + MATCH_S and e.end >= start - MATCH_S]
        return [e for e in near if e.code in CUT | DEGRADED | ROUTER_RESTARTS]

    def is_ongoing(lost: list[Span] | None) -> bool:
        long = [b for a, b in lost or [] if b - a >= BLIP_S]
        return bool(long) and max(long) >= (logs.now if logs.ping_to is None else logs.ping_to) - BLIP_S

    found: list[tuple[Incident, list[Span] | None]] = []
    planned = _planned(logs)
    for start, end in planned:
        events = [event for event in logs.events if event.start < end and event.end > start]
        why = max((e for e in events if e.code in ON_PURPOSE), key=lambda e: e.end - e.start).code
        lost = _lost(start - MATCH_S, end, events, logs)
        words = f"{DISH_STATES[why][0].upper()}{DISH_STATES[why][1:]}."
        hot = any(event.code == "THERMAL_SHUTDOWN" for event in events)
        notes = ["The dish also shut down because it was too hot during this time."] if hot else []
        item = Incident(start, end, "planned", "dish", words, "high", None, ongoing=is_ongoing(lost), notes=notes)
        found.append((item, lost))

    # What is left must be explained without the time the dish was off on purpose.
    holes = _join([(start - MATCH_S, end + MATCH_S) for start, end in planned], 0)
    others = [event for event in logs.events if event.code not in ON_PURPOSE]
    rest = dataclasses.replace(logs, events=others, lost=_without(logs.lost, holes))
    restarts = [(event.start, event.end) for event in others if event.code in ROUTER_RESTARTS]
    whole = {(event.start, event.end) for event in others if is_bad(event)}
    # A sliver left at the edge of a hole is only the two logs disagreeing by a second or two.
    bad = [span for span in _without(whole, holes) if span in whole or span[1] - span[0] >= BLIP_S]
    for group in _group(restarts + bad + rest.lost):
        for start, end in _split(*group, inside(*group), rest):
            events = inside(start, end)
            kind, side, summary, confidence, notes = _explain(start, end, events, rest)
            lost = _lost(start, end, events, rest)
            lost = lost and _without(lost, holes)
            total = None if lost is None else _overlap(start, end, lost)
            if not kind and total == 0:
                kind = "trouble"
                share = _lost_pct(logs, start, end, []) or 0
                text = "The router's own pings kept getting replies, so this may not have been noticeable."
                notes.append(text if share < LOSSY_PCT else f"{share:.0f}% of the router's pings got no reply.")
            if not kind:
                kind = "unstable" if total is not None and total < 0.5 * (end - start) else "outage"
            item = Incident(start, end, kind, side, summary, confidence, None, ongoing=is_ongoing(lost), notes=notes)
            found.append((item, lost))
    for item, lost in found:
        # A router loses its ping history when it restarts, so the time before that is unknown.
        if lost and logs.ping_from is not None and lost[0][0] <= logs.ping_from + BLIP_S and item.end > logs.ping_from:
            item.may_have_begun_earlier = True
            item.notes.append("The router's ping history starts here, so this may have begun earlier.")
        elif lost and _log_begins_with(lost[0][0], item.end, logs):
            item.may_have_begun_earlier = True
            item.notes.append("The dish's log starts here, so this may have begun earlier.")
        item.no_internet_s = None if lost is None else sum(b - a for a, b in lost)
        if item.kind != "planned" and lost:
            item.notes += _back(lost, logs)
    return sorted(found, key=lambda each: each[0].start)


def _log_begins_with(start: float, end: float, logs: Logs) -> bool:
    """A dish loses its log when it restarts, so how long it was off before that is unknown, unless pings show it."""
    begin = logs.dish_from
    return begin is not None and start <= begin + BLIP_S and end > begin and not _measured(logs, begin - 60, begin)


def _back(lost: list[Span], logs: Logs) -> list[str]:
    """When the internet worked again for a while in the middle. Close outages are joined, so this must be told."""
    spans = _join(lost, 0)
    between = [(a, b) for (_, a), (b, _) in zip(spans, spans[1:], strict=False)]
    between = _without(between, logs.lost)  # `lost` leaves out the time the dish was off on purpose
    back = [(a, b) for a, b in between if b - a >= BACK_S and _covered(a, b, logs.measured) >= 0.9 * (b - a)]
    if not back:
        return []
    when = f": {', '.join(period(a, b, logs.now) for a, b in back)}" if len(back) <= 3 else f" {len(back)} times"
    return [f"{WAS_BACK}{when}."]


def find_incidents(logs: Logs) -> list[Incident]:
    return [item for item, _ in _find(logs)]


def _is_brief(item: Incident) -> bool:
    if item.kind in ("restart", "planned") or item.side == "dish" or item.no_internet_s is None:
        return False
    size = item.end - item.start if item.kind == "trouble" else item.no_internet_s
    return size < LISTED_S


def _dish_dropouts(logs: Logs, start: float, end: float, found: list[Incident]) -> list[Incident]:
    """Short outages that only the dish logged. The router pings once a second, so it misses about half of them."""
    return [
        Incident(event.start, event.end, "outage", "satellite", "", "high", event.end - event.start)
        for event in logs.events
        if event.source == "dish"
        and event.code in CUT - ON_PURPOSE - {"BOOTING"}
        and 0 < event.end - event.start < BLIP_S
        and start <= event.start <= end
        and not any(item.start - MATCH_S <= event.end and item.end + MATCH_S >= event.start for item in found)
    ]


def _only_pings(item: Incident, lost: list[Span], logs: Logs) -> bool:
    """The router's pings failed for a second or two, and the dish's log does not show a dropout.

    An independent recording of 15 hours compared the two. Of the router's 38 lost seconds, 2 were real dropouts.
    Of the 4 short outages in the dish's log, 3 were.
    """
    if not lost or max(b - a for a, b in lost) > STRAY_S:
        return False
    return not any(
        event.source == "dish"
        and event.code in CUT
        and event.start - MATCH_S <= item.end
        and event.end + MATCH_S >= item.start
        for event in logs.events
    )


def _cause(item: Incident, logs: Logs) -> str:
    """What the dish logged for most of a brief dropout, or nothing."""
    overlaps = [
        (min(event.end, item.end + MATCH_S) - max(event.start, item.start - MATCH_S), event.plain)
        for event in logs.events
        if event.source == "dish" and event.code in CUT
    ]
    longest = max(overlaps, default=(0.0, ""))
    return longest[1] if longest[0] > 0 else ""


def _causes(brief: list[Incident], logs: Logs) -> list[tuple[str, int]]:
    """What the dish says about brief dropouts, most frequent first. Each dropout counts once."""
    return Counter(cause for item in brief if (cause := _cause(item, logs))).most_common()


def find_choppy(dropouts: list[Incident], bursts: bool = True) -> Choppy | None:
    """Find the worst stretch of brief dropouts, if there were more than is normal. `bursts` counts short ones too."""
    best: Choppy | None = None
    for window, enough in ((3600.0, None), (float(CHOPPY_WINDOW_S), CHOPPY_LOST_S))[: 2 if bursts else 1]:
        first = 0
        for last, item in enumerate(dropouts):
            while item.start - dropouts[first].start > window:
                first += 1
            inside = dropouts[first : last + 1]
            lost = sum(each.no_internet_s or 0 for each in inside)
            unusual = len(inside) > CHOPPY_PER_HOUR if enough is None else len(inside) > 1 and lost >= enough
            if unusual and (best is None or lost > best.no_internet_s):
                best = Choppy(inside[0].start, item.end, len(inside), lost)
    return best


def report(logs: Logs, start: float, end: float, names: dict[str, str] | None = None) -> Report:
    """Describe one period. `names` maps a router client id to a printable device name."""
    end = min(end, logs.now)
    found: list[Incident] = []
    brief: list[Incident] = []
    missed: list[Incident] = []
    stray, longer = 0, []
    for item, lost in _find(logs):
        if not (item.start < end and item.end > start) and not start <= item.start == item.end <= end:
            continue
        item.no_internet_in_period_s = None if lost is None else _overlap(start, end, lost)
        found.append(item)
        if _is_brief(item):
            short = dataclasses.replace(item, no_internet_s=item.no_internet_in_period_s)
            if _only_pings(item, lost or [], logs):
                inside = _clip(lost or [], start, end)
                stray += len(inside)
                missed.append(short)
                longer.append(dataclasses.replace(short, no_internet_s=sum(b - a for a, b in inside if b - a >= 2)))
            else:
                brief.append(short)
    if find_choppy(missed, bursts=False) or find_choppy([item for item in longer if item.no_internet_s]):
        # That many are not stray. Loss between the router and the dish looks like this, and the dish cannot see it.
        brief, stray = [*brief, *missed], 0
    brief = sorted([*brief, *_dish_dropouts(logs, start, end, found)], key=lambda item: item.start)
    listed = [item for item in found if not _is_brief(item)]

    inside = [event for event in logs.events if event.start <= end and event.end >= start]
    explained = CUT | ROUTER_RESTARTS | WIFI
    others: dict[str, Logged] = {}
    for event in inside:
        in_incident = event.code in DEGRADED and any(i.start <= event.end and i.end >= event.start for i in listed)
        if event.code not in explained and not in_incident:
            logged = others.setdefault(event.plain, Logged(event.plain, [], []))
            logged.at.append(event.start)
            logged.lasted.append(event.end - event.start)
            known = event.code in DEGRADED and _measured(logs, event.start, event.end)
            logged.unanswered.append(sum(_pings(logs, event.start, event.end + PING_LAG_S, [])) if known else None)
    counts = Counter(event.client for event in inside if event.code in WIFI and event.client)
    names = names or {}
    off = [(i.start - MATCH_S, i.end + MATCH_S) for i in found if i.kind == "planned"]
    seen = _pings(logs, start, end, off)
    return Report(
        start=start,
        end=end,
        incidents=listed,
        brief_dropouts=len(brief),
        brief_dropouts_s=sum(item.no_internet_s or 0 for item in brief),
        longest_dropout_s=max((item.no_internet_s or 0 for item in brief), default=0.0),
        choppy=find_choppy(brief),
        slow_periods=[item for item in logs.slow if item.start < end and item.end > start],
        usual_ms=logs.usual_ms,
        also_logged=sorted(others.values(), key=lambda item: item.at[-1]),
        band_switching=[
            Switching(names.get(client, "a device that is not connected now"), n)
            for client, n in counts.most_common(5)
            if n >= 5
        ],
        lost_pct=_lost_pct(logs, start, end, off),
        pings=(len(seen), round(sum(seen))),
        router_pings_cover_period=end - start - _overlap(start, end, logs.measured) <= _slack(start, end),
        dish_from=logs.dish_from,
        dish_log_covers_period=logs.dish_from is not None and logs.dish_from <= start + 60,
        restarted={
            name: any(event.code in codes for event in inside)
            for name, begin, codes in (
                ("router", logs.router_from, ROUTER_RESTARTS),
                ("dish", logs.dish_from, {"BOOTING"}),
            )
            if begin is not None and begin <= start + 60
        },
        pings_from=logs.ping_from,
        nothing_recorded=all(
            begin is None or begin >= end for begin in (logs.ping_from, logs.router_from, logs.dish_from)
        ),
        gaps=_gaps(logs, start, end),
        missed_pings=stray,
        brief_causes=_causes(brief, logs),
        brief_times=[
            Brief(
                item.start,
                item.no_internet_s or 0.0,
                item.end - item.start,
                _cause(item, logs) or (NO_REASON if logs.dish_from and logs.dish_from <= item.start else ""),
            )
            for item in brief
        ],
    )


def _pings(logs: Logs, start: float, end: float, leave_out: list[Span]) -> list[float]:
    """The lost share of each second that the router measured."""
    seen: list[float] = []
    for a, b in _without([(start, end)], leave_out):
        first, last = (max(0, round(moment - (logs.ping_from or 0))) for moment in (a, b))
        seen += [drop for drop in logs.drops[first:last] if drop is not None]
    return seen


def _lost_pct(logs: Logs, start: float, end: float, leave_out: list[Span]) -> float | None:
    seen = _pings(logs, start, end, leave_out)
    return 100 * sum(seen) / len(seen) if seen else None


def _slack(start: float, end: float) -> float:
    """How much blank time does not matter in a period of this length."""
    return min(SLACK_S, 0.1 * (end - start))


def _gaps(logs: Logs, start: float, end: float) -> list[str]:
    gaps = list(logs.corrections)
    if logs.ping_from is None:
        gaps.append("The Starlink router's ping history was not available.")
    elif logs.ping_from > start + SLACK_S:
        text = f"The router's ping history holds at most about 12 hours, now back to {since(logs.ping_from, logs.now)}."
        if logs.dish_from is not None and logs.dish_from <= start + 60:
            text += " Before that there is the dish's own log, which does cover this period."
        gaps.append(text)
    begin, finish = max(start, logs.ping_from or start), min(end, logs.ping_to or start)
    missing = finish - begin - _overlap(begin, finish, logs.measured)
    if missing > _slack(start, end):
        gaps.append(f"{duration(missing)} of the router's ping history is blank.")
    if logs.dish_from is None:
        gaps.append("The dish's log was not available.")
    elif logs.dish_from > start + 60:
        gaps.append(
            f"The dish's log only goes back to {since(logs.dish_from, logs.now)}. It is lost when the dish restarts."
        )
    gaps.append("Trouble between a device and its own router, such as bad Wi-Fi, is not in these logs.")
    gaps.append("Short jumps in delay, which games and calls notice, are not listed.")
    return gaps


def parse_moment(value: str, now: float) -> float:
    """Read '13:45', '1:45pm' or '2026-12-21 13:45' as local time, choosing the latest past match."""
    cleaned = re.sub(r"(\d)\.(\d)", r"\1:\2", value.strip().lower()).replace(".", "")
    match = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?\s*(am|pm)?", cleaned)
    if match and (match.group(2) or match.group(3)):
        hour, minute, half = int(match.group(1)), int(match.group(2) or 0), match.group(3)
        if half:
            if not 1 <= hour <= 12:
                raise ValueError(f"{value!r} is not a time of day")
            hour = hour % 12 + (12 if half == "pm" else 0)
        if hour > 23 or minute > 59:
            raise ValueError(f"{value!r} is not a time of day")
        today = datetime.fromtimestamp(now).replace(hour=hour, minute=minute, second=0, microsecond=0, fold=0)
        # When clocks go back, one time of day happens twice. `fold` picks which.
        times = [(today - timedelta(days=d)).replace(fold=f).timestamp() for d in (0, 1) for f in (0, 1)]
        return max(moment for moment in times if moment <= now)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
        raise ValueError(f"{value.strip()} needs a time too, such as '{value.strip()} 13:45'")
    try:
        return datetime.fromisoformat(value.strip()).timestamp()
    except ValueError:
        raise ValueError(f"cannot read {value!r} as a time; try 13:45, 1:45pm or 2026-12-21 13:45") from None
