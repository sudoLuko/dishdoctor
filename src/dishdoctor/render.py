"""Turn results into short plain text for people and agents."""

from __future__ import annotations

import math
from datetime import datetime

from .diagnose import ALSO_LOST, Diagnosis
from .timeline import LOSSY_PCT, WAS_BACK, Incident, Report
from .values import clock, duration, period
from .wifi import WifiDevice

MOST_LISTED = 6
MOST_TIMED = 8  # repeated problems and brief dropouts that are shown with their time
REPEATED = 3  # the same problem this often becomes one entry

SIDES = {
    "power": "power to the router and dish",
    "router restart": "the router restarting",
    "dish restart": "the dish restarting",
    "router": "Starlink router",
    "cable": "cable or power between router and dish",
    "dish": "dish",
    "obstruction": "blocked view of the sky",
    "satellite": "satellite link",
    "starlink": "Starlink's network",
    "unknown": "not clear",
}


def _ms(value: float | None) -> str:
    return "-" if value is None else f"{value:.0f} ms"


def diagnosis(result: Diagnosis) -> str:
    lines = [("OK: " if result.ok else "OFF: " if result.area == "off" else "FAULT: ") + result.headline + "."]
    if not result.ok:
        lines[0] += f" (confidence: {result.confidence})"
    for item in result.findings:
        first = item.level == "fault"
        text = "" if first else f"- {item.level.capitalize()}: {item.title.rstrip('.')}."
        parts = [text, item.detail, item.advice and f"Try: {item.advice}"]
        line = " ".join(part for part in parts if part)
        if line:
            lines.append(line)
    if result.hops:
        lines += ["", f"{'Step':<36}{'Lost':>6}{'Typical':>10}{'Slowest 5%':>12}"]
        for hop in result.hops:
            lines.append(f"{hop.name:<36}{hop.loss_pct:>5.0f}%{_ms(hop.median_ms):>10}{_ms(hop.p95_ms):>12}")
        lossy = max(hop.loss_pct for hop in result.hops) >= 5
        if not result.ok and lossy and result.area in ("local", "dish_link", "satellite"):
            second = any(item.title.startswith(ALSO_LOST) for item in result.findings)
            also = "" if second else " Those are not separate faults."
            lines.append(f"Loss at one step also shows, roughly, at every later step.{also}")
    missing = [n for n, seen in (("Starlink router", result.router_visible), ("dish", result.dish_visible)) if not seen]
    if missing:
        lines += ["", f"Could not read the status of: {' and '.join(missing)}. That limits this answer."]
    if result.also_fine:
        lines += ["", f"Also tested and fine: {', '.join(result.also_fine)}."]
    if result.ok:
        lines += ["", "This is only about right now. For an earlier problem, use what-happened."]
    return "\n".join(lines)


def history_headline(result: Report, now: float) -> str:
    """The answer in one line."""
    span = f"from {period(result.start, result.end, now)}"
    planned = [item for item in result.incidents if item.kind == "planned"]
    others = [item for item in result.incidents if item.kind != "planned"]
    logged = [item for item in others if item.kind == "trouble" or item.no_internet_in_period_s == 0]
    faults = [item for item in others if item not in logged]
    partly = "" if result.router_pings_cover_period else " The logs cover only part of that time."
    if faults:
        known = [item.no_internet_in_period_s for item in faults if item.no_internet_in_period_s is not None]
        lost = f"{duration(sum(known))} without internet" if known else "time without internet not recorded"
        if known and (len(known) < len(faults) or any(item.may_have_begun_earlier for item in faults)):
            lost = f"at least {lost}"
        now_down = "STILL DOWN. " if any(item.ongoing for item in faults) else ""
        return f"{now_down}{len(faults)} problem{'s' if len(faults) > 1 else ''} {span}, {lost}.{partly}"
    off = duration(sum(item.no_internet_in_period_s or 0 for item in planned))
    if any(item.ongoing for item in planned):
        return f"STILL OFF, on purpose and not a fault. Off for {off} {span}.{partly}"
    trouble = _lesser_trouble(result, logged, span)
    if planned:
        return f"{trouble or f'No fault found {span}.'} The dish was off on purpose for {off}.{partly}"
    if trouble:
        return f"{trouble}{partly}"
    if result.nothing_recorded:
        return f"Unknown. The logs have nothing {span}."
    if partly:
        return f"No outage found {span}, but the logs do not cover all of it, so this is not proof."
    apart = ", apart from the brief dropouts below" if result.brief_dropouts else ""
    return f"No outage recorded {span}. Starlink stayed up{apart}."


def _lesser_trouble(result: Report, logged: list[Incident], span: str) -> str:
    """Trouble that was not an outage, most noticeable first."""
    if result.choppy:
        return f"No long outage {span}, but the connection was choppy. That can break calls and games."
    share = result.lost_pct or 0
    if share >= LOSSY_PCT:
        words = f"{share:.0f}%" if share >= 1 else "Nearly 1%"
        return f"No long outage {span}, but data was being lost. {words} of the router's pings got no reply."
    if logged:
        known = all(item.no_internet_in_period_s == 0 for item in logged)
        after = "but the router's pings mostly got replies" if known else "but not how much was lost"
        return f"No outage recorded {span}. The logs mention trouble, {after}."
    if result.slow_periods:
        slow = sum(min(item.end, result.end) - max(item.start, result.start) for item in result.slow_periods)
        return f"No outage {span}, but replies were slow for {duration(slow)}. That can feel like a bad connection."
    if result.longest_dropout_s > 3:
        return f"No long outage {span}. The longest gap was {duration(result.longest_dropout_s)}."
    return ""


def _times(dropouts: list[tuple[float, float]], now: float) -> str:
    """When they were, so that a person can compare them with a call or a download that broke."""

    def one(start: float, lost: float) -> str:
        if lost < 0.05:  # logged, but the router's pings kept getting replies
            return clock(start, now)
        return f"{clock(start, now)} ({duration(lost) if lost >= 1 else 'under 1 s'})"

    # Of equal ones the latest, which people are most likely to ask about.
    chosen = sorted(sorted(dropouts, key=lambda each: (-round(each[1]), -each[0]))[:MOST_TIMED])
    listed = ", ".join(one(*each) for each in chosen)
    if len(chosen) == len(dropouts):
        return f"  They began at: {listed}."
    longest = f"The longest {len(chosen)} (of equal ones, the latest)"
    return f"  {longest} began at: {listed}. Ask about a shorter period for more."


def _repeats(items: list[Incident], now: float) -> list[str]:
    """One block for the same short problem again and again."""
    lengths = sorted(item.no_internet_s or 0 for item in items)
    times = period(items[0].start, items[-1].end, now)
    typical = duration(lengths[len(lengths) // 2])
    came_back = any(note.startswith(WAS_BACK) for item in items for note in item.notes)
    return [
        "",
        f"{times}, {len(items)} times: {items[0].summary}",
        f"  Likely cause: {SIDES[items[0].side]} (confidence: {items[0].confidence}). "
        f"Without internet: typically {typical} each time, {duration(sum(lengths))} in all.",
        _times([(item.start, item.no_internet_s or 0.0) for item in items], now),
        *(f"  {note}" for note in items[0].notes if all(note in item.notes for item in items)),
        *(["  Not all were solid: the internet was back for a while in the middle."] if came_back else []),
    ]


def _incident(item: Incident, now: float) -> list[str]:
    times = f"{clock(item.start, now)} to now" if item.ongoing else period(item.start, item.end, now)
    whole, part = item.no_internet_s, item.no_internet_in_period_s
    if whole is None:
        lost = "Time without internet: not recorded."
    elif part is not None and whole - part > 1:
        lost = f"Without internet: {duration(part)} in this period, {duration(whole)} in all."
    elif item.kind == "unstable":
        lost = f"It came and went: {duration(whole)} without internet over {duration(item.end - item.start)}."
    else:
        lost = f"Without internet: {'at least ' if item.may_have_begun_earlier else ''}{duration(whole)}."
    cause = "" if item.kind == "planned" else f"Likely cause: {SIDES[item.side]} (confidence: {item.confidence}). "
    return [
        "",
        f"{times}: {item.summary}",
        f"  {cause}{lost}",
        *(f"  {note}" for note in item.notes),
    ]


def history(result: Report, now: float) -> str:
    lines = [history_headline(result, now)]
    if "stayed up" in lines[0] and not result.account:
        lines.append("If something felt broken then, suspect Wi-Fi, that one device, or the website.")
    if any(item.ongoing and item.kind != "planned" for item in result.incidents):
        lines.append("Next: keep this answer, because a restart erases the logs. Then run diagnose for what to do.")
    zone = datetime.fromtimestamp(now).astimezone().strftime("%z")
    lines.append(f"The period is {duration(result.end - result.start)}. Times are local (UTC{zone[:3]}:{zone[3:5]}).")
    if result.account:
        lines.append(f"Starlink restricts this dish now: {result.account}. That alone can stop the internet.")
    alike: dict[tuple[str, ...], list[Incident]] = {}
    for item in result.incidents:
        short = not item.ongoing and item.no_internet_s is not None and item.no_internet_s < 300
        same = (item.kind, item.side, item.summary, item.confidence) if short else (str(item.start),)
        alike.setdefault(same, []).append(item)
    repeated = [items for items in alike.values() if len(items) >= REPEATED]
    single = [item for items in alike.values() if len(items) < REPEATED for item in items]
    biggest = sorted(
        single, key=lambda item: (not item.ongoing, -math.inf if item.no_internet_s is None else -item.no_internet_s)
    )[:MOST_LISTED]
    blocks = [(item.start, _incident(item, now)) for item in biggest]
    blocks += [(items[0].start, _repeats(items, now)) for items in repeated]
    for _, block in sorted(blocks, key=lambda block: block[0]):
        lines += block
    left_out = len(single) - len(biggest)
    if left_out:
        lines += ["", f"{left_out} shorter problem{'s' if left_out > 1 else ''} not shown. Ask about a shorter period."]
    if result.brief_dropouts:
        many = "s" if result.brief_dropouts > 1 else ""
        text = f"Also {result.brief_dropouts} brief dropout{many}, {duration(result.brief_dropouts_s)} in total."
        if result.choppy:
            worst = result.choppy
            times = period(worst.start, worst.end, now)
            text += (
                f" That is more than usual. The worst stretch was {times}: "
                f"{worst.dropouts} dropouts, {duration(worst.no_internet_s)} lost."
            )
        elif result.longest_dropout_s <= 3 and (result.lost_pct or 0) < LOSSY_PCT:
            text += " A few an hour are normal."
        if result.brief_causes and result.brief_dropouts >= REPEATED:
            causes = ", ".join(f"{cause} ({count})" for cause, count in result.brief_causes[:3])
            text += f" The dish logged: {causes}."
        lines += ["", text, _times(result.brief_times, now)]
    if result.missed_pings > 1:
        text = f"The router also missed {result.missed_pings} single pings to Starlink."
        lines += ["", f"{text} On their own, those are rarely noticeable."]
    if result.slow_periods:
        usual = f" (usually about {result.usual_ms:.0f} ms)" if result.usual_ms else ""
        lines += ["", f"Slow replies{usual}:"]
        for slow in result.slow_periods[-MOST_LISTED:]:
            times = period(slow.start, slow.end, now)
            lines.append(
                f"- {times}: typically {slow.typical_ms:.0f} ms, and 1 in 20 took over {slow.slowest_5pct_ms:.0f} ms"
            )
        lines.append("A busy connection or a struggling satellite link can cause this. The logs do not say which.")
    if result.also_logged:
        lines += ["", "Also logged, but not counted as an outage:"]
        for item in result.also_logged[-10:]:
            times = f" (the latest of {item.times} times)" if item.times > 1 else ""
            lines.append(f"- {clock(item.start, now)} {item.what}{times}")
    if result.band_switching:
        lines += ["", "Devices that kept changing Wi-Fi band:"]
        lines += [f"- {item.device}: {item.times} times" for item in result.band_switching]
    if result.gaps:
        lines += ["", "What the logs miss:", *(f"- {gap}" for gap in result.gaps)]
    return "\n".join(lines)


def wifi(devices: list[WifiDevice]) -> str:
    if not devices:
        return "The Starlink router lists no connected devices."
    bad = [item for item in devices if item.rating in ("poor", "weak")]
    wireless = sum(item.rating not in ("wired", "unknown") for item in devices)
    lines = [
        f"{len(bad)} of {wireless} Wi-Fi devices have a weak or poor signal.",
        "",
        f"{'Rating':<8}{'Signal':>9}{'SNR':>5}  {'Band':<14}{'Down':>7}{'Up':>7}  {'Address':<16}Device",
    ]
    for item in devices:
        signal = "-" if item.signal_dbm is None else f"{item.signal_dbm:.0f} dBm"
        snr = "-" if item.snr_db is None else f"{item.snr_db:.0f}"
        who = f'"{item.name}"' + (" (this computer)" if item.this_computer else "")
        notes = f" - {'; '.join(item.notes)}" if item.notes else ""
        down, up = (f"{mbps:.1f}" if mbps >= 0.1 else "-" for mbps in (item.using_down_mbps, item.using_up_mbps))
        where = f"{item.band:<14}{down:>7}{up:>7}  {item.address or '-':<16}"
        lines.append(f"{item.rating:<8}{signal:>9}{snr:>5}  {where}{who}{notes}")
    lines += [
        "",
        "Signal is in dBm (closer to 0 is stronger) and SNR is how far it stands above the noise.",
        "Down and Up are what a device downloads and uploads right now, in Mbps. They are not the most it could reach.",
        "Ratings are rules of thumb, and sleeping devices often look worse than they are.",
        "Devices connected through another router or mesh system are not listed.",
    ]
    if bad:
        lines.append("Try: move a weak device closer to the router, or add a mesh point near it.")
    return "\n".join(lines)
