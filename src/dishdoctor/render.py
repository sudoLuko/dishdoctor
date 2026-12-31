"""Turn results into short plain text for people and agents."""

from __future__ import annotations

import math
from datetime import date, datetime, timedelta

from .diagnose import ALSO_LOST, Diagnosis
from .timeline import DEGRADED, LOSSY_PCT, NO_REASON, PLAIN, WAS_BACK, Brief, Incident, Logged, Report
from .values import clock, duration, exact, period, since
from .wifi import BANDS, MANY_SWITCHES, UNNAMED, WifiDevice

MOST_LISTED = 6
MOST_TIMED = 8  # repeated problems and brief dropouts that are shown with their time
REPEATED = 3  # the same problem this often becomes one entry
FEW_PINGS = 5  # fewer lost ones in a short period say nothing
BY_DAY_S = 36 * 3600  # a longer period also gets a table with one line for each day
NOT_MEASURED = "Nothing measured how bad it was, or whether the internet was gone."

TROUBLE_WORDS = {PLAIN[code] for code in DEGRADED}
IPV6_TROUBLE = PLAIN["ROUTER_POP_IPV6_PING_DROP"]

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
        if any(hop.median_ms is None and hop.loss_pct < 100 for hop in result.hops):
            lines.append("A - means that this step only shows whether it answered, not how fast. It is not a fault.")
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
    partly = "" if result.router_pings_cover_period else " The router's pings cover only part of that time."
    if partly and not result.pings[0]:
        partly = " The router's pings do not go back that far."
    if partly and result.pings_from and result.start < result.pings_from < result.end:
        rest = (
            "Before that this uses the dish's own log"
            if result.dish_log_covers_period
            else "Earlier outages are only here if a log mentions them"
        )
        partly = f" The router's pings only go back to {since(result.pings_from, now)}. {rest}."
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
    if partly and result.dish_log_covers_period:
        reach = "do not cover all of that time" if result.pings[0] else "do not go back that far"
        return (
            f"No outage logged {span}. That is from the dish's own log. The router's pings, which would also show a "
            f"cable or router problem, {reach}, so this is not proof."
        )
    if partly:
        return f"No outage found {span}, but the logs do not cover all of it, so this is not proof."
    apart = ", apart from the brief dropouts below" if result.brief_dropouts else ""
    return f"No outage recorded {span}. The router kept reaching Starlink{apart}."


def _lesser_trouble(result: Report, logged: list[Incident], span: str) -> str:
    """Trouble that was not an outage, most noticeable first."""
    if result.choppy:
        return f"No long outage {span}, but the connection was choppy. That can break calls and games."
    share = result.lost_pct or 0
    if share >= LOSSY_PCT and result.pings[1] >= FEW_PINGS:
        words = f"{share:.0f}%" if share >= 1 else "Nearly 1%"
        return f"No long outage {span}, but data was being lost. {words} of the router's pings got no reply."
    if logged:
        if all(item.no_internet_in_period_s == 0 for item in logged):
            return f"No outage recorded {span}. The logs mention trouble, but the router's pings mostly got replies."
        count = len(logged) + sum(len(item.at) for item in result.also_logged if item.what in TROUBLE_WORDS)
        many = f"{count} times" if count > 1 else "once"
        return (
            f"No outage logged {span}. Other trouble was logged {many}, which does not show that the internet was gone."
        )
    if result.slow_periods:
        slow = sum(min(item.end, result.end) - max(item.start, result.start) for item in result.slow_periods)
        return f"No outage {span}, but replies were slow for {duration(slow)}. That can feel like a bad connection."
    if result.longest_dropout_s > 3:
        lost = duration(result.longest_dropout_s)
        return f"No long outage {span}. The worst of the brief dropouts below lost {lost}."
    return ""


def _times(dropouts: list[Brief], now: float) -> str:
    """When they were, so that a person can compare them with a call or a download that broke."""

    def one(item: Brief) -> str:
        said = []
        if item.lost_s >= 0.05:  # less was logged, but the router's pings kept getting replies
            said.append(duration(item.lost_s) if item.lost_s >= 1 else "under 1 s")
            if item.whole_s - item.lost_s >= 2 and item.whole_s >= 1.3 * item.lost_s:  # not one gap
                said[0] += f" lost, on and off over {duration(item.whole_s)}"
        if item.cause:
            said.append(item.cause)
        return clock(item.start, now) + (f" ({', '.join(said)})" if said else "")

    # Of equal ones the latest, which people are most likely to ask about.
    chosen = sorted(dropouts, key=lambda each: (-round(each.lost_s, 1), -each.start))[:MOST_TIMED]
    listed = "; ".join(one(each) for each in sorted(chosen, key=lambda each: each.start))
    if len(chosen) == len(dropouts):
        return f"  They began at: {listed}."
    return f"  The {len(chosen)} longest began at: {listed}. Ask about a shorter period for the others."


def _unanswered(item: Logged) -> str:
    """Whether data loss that a log mentions also showed in the router's own pings."""
    if not item.unanswered or None in item.unanswered:
        return ""
    lost = round(sum(share or 0 for share in item.unanswered))
    if not lost:
        return ". The router's pings to Starlink kept getting replies meanwhile"
    return f". {lost} of the router's pings to Starlink got no reply meanwhile"


def _repeats(items: list[Incident], now: float, also_logged: list[Logged]) -> list[str]:
    """One block for the same short problem again and again."""
    if items[0].no_internet_s is None:
        latest = ", ".join(clock(item.start, now) for item in items[-MOST_TIMED:])
        lasted = sorted(item.end - item.start for item in items)
        span = " to ".join(dict.fromkeys((duration(lasted[0]), duration(lasted[-1]))))
        each = f"Each took {span} from start to end, which can include calm moments."
        which = "They" if len(items) <= MOST_TIMED else f"The latest {MOST_TIMED}"
        # Once the router's pings cover it, the same kind of event is listed there.
        later = any(item.what in items[0].summary and item.at[-1] > items[-1].start for item in also_logged)
        newer = ' Newer ones are under "Also logged" below.' if later else ""
        which += " of these" if later and which != "They" else ""
        return [
            "",
            f"{period(items[0].start, items[-1].end, now)}, {len(items)} times: {items[0].summary}",
            f"  Likely cause: {SIDES[items[0].side]} (confidence: {items[0].confidence}). {each} {NOT_MEASURED}",
            f"  {which} began at: {latest}.{newer}",
        ]
    lengths = sorted(item.no_internet_s or 0 for item in items)
    times = period(items[0].start, items[-1].end, now)
    typical = duration(lengths[len(lengths) // 2])
    came_back = any(note.startswith(WAS_BACK) for item in items for note in item.notes)
    return [
        "",
        f"{times}, {len(items)} times: {items[0].summary}",
        f"  Likely cause: {SIDES[items[0].side]} (confidence: {items[0].confidence}). "
        f"Without internet: typically {typical} each time, {duration(sum(lengths))} in all.",
        _times([Brief(item.start, item.no_internet_s or 0.0, item.end - item.start) for item in items], now),
        *(f"  {note}" for note in items[0].notes if all(note in item.notes for item in items)),
        *(["  Not all were solid: the internet was back for a while in the middle."] if came_back else []),
    ]


def _incident(item: Incident, now: float) -> list[str]:
    times = f"{clock(item.start, now)} to now" if item.ongoing else period(item.start, item.end, now)
    whole, part = item.no_internet_s, item.no_internet_in_period_s
    if whole is None:
        lost = NOT_MEASURED
    elif part is not None and whole - part > 1:
        lost = f"Without internet: {duration(part)} in this period, {duration(whole)} in all."
    elif item.kind == "unstable":
        lost = f"It came and went: {exact(whole)} without internet over {exact(item.end - item.start)}."
    else:
        lost = f"Without internet: {'at least ' if item.may_have_begun_earlier else ''}{exact(whole)}."
    cause = "" if item.kind == "planned" else f"Likely cause: {SIDES[item.side]} (confidence: {item.confidence}). "
    return [
        "",
        f"{times}: {item.summary}",
        f"  {cause}{lost}",
        *(f"  {note}" for note in item.notes),
    ]


def _by_day(result: Report, now: float) -> list[str]:
    """One line for each day, for someone who wants to show how the last week was."""
    days: dict[date, list[float]] = {}
    day = datetime.fromtimestamp(result.start).date()
    while day <= datetime.fromtimestamp(result.end).date():
        days[day] = [0, 0, 0, 0]
        day += timedelta(days=1)

    def add(moment: float, column: int, amount: float = 1) -> None:
        days[datetime.fromtimestamp(max(moment, result.start)).date()][column] += amount

    for item in result.incidents:
        if item.kind == "planned":
            continue
        add(item.start, 2 if item.kind == "trouble" else 0)
        add(item.start, 1, item.no_internet_in_period_s or 0)
    for brief in result.brief_times:
        add(brief.start, 3)
        add(brief.start, 1, brief.lost_s)
    for logged in result.also_logged:
        if logged.what in TROUBLE_WORDS:
            for moment in logged.at:
                add(moment, 2)
    lines = ["", f"{'By day':<8}{'Outages':>8}{'Known time offline':>20}{'Logged trouble':>16}{'Brief dropouts':>16}"]
    for day, (outages, lost, trouble, short) in days.items():
        unseen = result.dish_from is None or datetime.fromtimestamp(result.dish_from).date() > day
        shown = "-" if unseen and not short else f"{short:.0f}"
        known = "-" if not outages and not short else "under 1 s" if lost < 1 else duration(lost)
        lines.append(f"{day:%b %d}  {outages:>8.0f}{known:>20}{trouble:>16.0f}{shown:>16}")
    lines.append("The first and last day may be partial. An outage counts on the day it began.")
    if result.pings_from and result.pings_from > result.start + 60:
        lines.append(f"Before {since(result.pings_from, now)}, a 0 means only that no log mentions an outage.")
    if any(row[2] for row in days.values()):
        apart = ", apart from IPv6" if any(item.what == IPV6_TROUBLE for item in result.also_logged) else ""
        lines.append(f'Logged trouble includes any under "Also logged"{apart}. It is not counted as time offline.')
    return lines


def history(result: Report, now: float) -> str:
    lines = [history_headline(result, now)]
    down = any(item.kind != "trouble" and item.no_internet_in_period_s != 0 for item in result.incidents)
    if not down and not result.nothing_recorded and not result.account:
        lines.append(
            "This is only Starlink's side. It does not show that this computer or anyone's phone was online: they can "
            "lose the router without a trace here. If something felt broken then, suspect Wi-Fi, that one device, or "
            "the website."
        )
    if any(item.ongoing and item.kind != "planned" for item in result.incidents):
        lines.append("Next: keep this answer, because a restart erases the logs. Then run diagnose for what to do.")
    zone = datetime.fromtimestamp(now).astimezone().strftime("%z")
    text = f"The period is {duration(result.end - result.start)}. Times are local (UTC{zone[:3]}:{zone[3:5]})."
    if datetime.fromtimestamp(result.start).date() != datetime.fromtimestamp(now).date():
        text += " A time without a date is today."
    if result.dish_from is not None and result.dish_from < result.start - 60:
        text += f" The dish's log goes back further, to {since(result.dish_from, now)}."
    lines.append(text)
    calm = [name for name, restarted in result.restarted.items() if not restarted]
    if calm:
        verb = "Neither the router nor the dish restarted" if len(calm) == 2 else f"The {calm[0]} did not restart"
        lines.append(f"{verb} in this period.")
    if result.router_pings_cover_period and result.lost_pct is not None:
        sent, lost = result.pings
        share = f"{lost:,} got no reply ({result.lost_pct:.2f}%)" if lost else "all got a reply"
        if not lost and result.brief_dropouts:
            share += ", because a gap under a second can fall between two pings"
        lines.append(f"The router pings Starlink once a second. Of {sent:,} pings, {share}.")
    if result.account:
        lines.append(f"Starlink restricts this dish now: {result.account}. That alone can stop the internet.")
    alike: dict[tuple[str, ...], list[Incident]] = {}
    for item in result.incidents:
        unknown = item.no_internet_s is None
        short = not item.ongoing and (item.kind == "trouble" if unknown else (item.no_internet_s or 0) < 300)
        same = (item.kind, item.side, item.summary, item.confidence, str(unknown)) if short else (str(item.start),)
        alike.setdefault(same, []).append(item)
    repeated = [items for items in alike.values() if len(items) >= REPEATED]
    single = [item for items in alike.values() if len(items) < REPEATED for item in items]
    biggest = sorted(
        single, key=lambda item: (not item.ongoing, -math.inf if item.no_internet_s is None else -item.no_internet_s)
    )[:MOST_LISTED]
    blocks = [(item.start, _incident(item, now)) for item in biggest]
    blocks += [(items[0].start, _repeats(items, now, result.also_logged)) for items in repeated]
    for _, block in sorted(blocks, key=lambda block: block[0]):
        lines += block
    left_out = len(single) - len(biggest)
    if left_out:
        lines += ["", f"{left_out} shorter problem{'s' if left_out > 1 else ''} not shown. Ask about a shorter period."]
    if result.brief_dropouts:
        many = "s" if result.brief_dropouts > 1 else ""
        total = "under 1 s" if result.brief_dropouts_s < 1 else duration(result.brief_dropouts_s)
        text = f"Also {result.brief_dropouts} brief dropout{many}, {total} in total."
        if result.choppy:
            worst = result.choppy
            times = period(worst.start, worst.end, now)
            text += (
                f" That is more than usual. The worst stretch was {times}: "
                f"{worst.dropouts} dropouts, {duration(worst.no_internet_s)} lost."
            )
        elif result.longest_dropout_s <= 3 and (result.lost_pct or 0) < LOSSY_PCT:
            text += " A few an hour are normal."
        if result.brief_dropouts > 1 and result.longest_dropout_s > 3:
            longest = max(result.brief_times, key=lambda item: item.lost_s)
            text += f" The longest lost {duration(longest.lost_s)}, at {clock(longest.start, now)}."
        if result.brief_causes:
            causes = ", ".join(f"{cause} ({count})" for cause, count in result.brief_causes[:3])
            rest = result.brief_dropouts - sum(count for _, count in result.brief_causes[:3])
            silent = min(rest, sum(item.cause in ("", NO_REASON) for item in result.brief_times))
            causes += f", something else ({rest - silent})" if rest > silent else ""
            causes += f", no reason ({silent})" if silent > 0 else ""
            text += f" The dish logged: {causes}."
            if any(cause == PLAIN["OBSTRUCTED"] for cause, _ in result.brief_causes[:3]):
                text += " A blocked view is about where the dish stands, not about Starlink's service."
        lines += ["", text, _times(result.brief_times, now)]
    elif result.dish_log_covers_period:
        lines.append("No brief dropouts either. The dish logs those too, even under a second.")
    if result.missed_pings > 1:
        many = "All " if result.missed_pings == result.pings[1] else ""
        text = f"{many}{result.missed_pings} of the router's unanswered pings to Starlink were single ones."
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
        lines += ["", "Also logged, on top of anything above, but not counted as an outage or as time offline:"]
        for item in result.also_logged[-10:]:
            pairs = list(zip(item.at, item.lasted, strict=True))[-MOST_TIMED:]
            when = ", ".join(
                clock(at, now) + (f" (logged for {duration(took)})" if took >= 1 else "") for at, took in pairs
            )
            more = f", {len(item.at)} times" if len(item.at) > 1 else ""
            latest = "the latest at " if len(item.at) > MOST_TIMED else ""
            lines.append(f"- {item.what}{more}: {latest}{when}{_unanswered(item)}")
    if result.band_switching:
        lines += [
            "",
            "How often devices switched between the router's Wi-Fi bands in this period (they stayed connected):",
        ]
        lines += [f"- {item.device}: {item.times} times" for item in result.band_switching]
    if result.end - result.start > BY_DAY_S:
        lines += _by_day(result, now)
    if result.gaps:
        lines += ["", "What the logs miss:", *(f"- {gap}" for gap in result.gaps)]
    return "\n".join(lines)


def wifi(devices: list[WifiDevice]) -> str:
    if not devices:
        return "The Starlink router lists no connected devices."
    bad = [item for item in devices if item.rating in ("poor", "weak")]
    wireless = sum(item.rating not in ("wired", "unknown") for item in devices)
    nameless = sum(item.name == UNNAMED for item in devices)
    count = f"{len(devices)} device{'s' if len(devices) != 1 else ''} listed."
    if nameless:
        count += f" {nameless} gave the router no name, which is common and no sign of a stranger."
    lines = [
        f"{len(bad)} of {wireless} Wi-Fi devices have a weak or poor signal now, at {datetime.now():%H:%M}. {count}",
    ]
    if not any(item.this_computer for item in devices):
        lines.append(
            "This computer, the one running dishdoctor, is not in the list: none of these devices is it, and its Wi-Fi "
            "band and signal are not known here. It is probably behind another router, and other devices may be too. "
            "diagnose still tests this computer's own connection."
        )
    lines += [
        "",
        f"{'Rating':<8}{'Signal':>9}{'SNR':>5}  {'Band':<14}{'Down now':>10}{'Up now':>8}{'Joined':>14}  "
        f"{'Address':<16}Device",
    ]
    for item in devices:
        signal = "-" if item.signal_dbm is None else f"{item.signal_dbm:.0f} dBm"
        snr = "-" if item.snr_db is None else f"{item.snr_db:.0f}"
        who = f'"{item.name}"' + (" (this computer)" if item.this_computer else "")
        notes = f" - {'; '.join(item.notes)}" if item.notes else ""
        down, up = ("-" if mbps is None else f"{mbps:.1f}" for mbps in (item.using_down_mbps, item.using_up_mbps))
        joined = "-" if item.connected_s is None else f"{duration(item.connected_s)} ago"
        where = f"{item.band:<14}{down:>10}{up:>8}{joined:>14}  {item.address or '-':<16}"
        lines.append(f"{item.rating:<8}{signal:>9}{snr:>5}  {where}{who}{notes}")
    lines += [
        "",
        "Signal is in dBm (closer to 0 is stronger) and SNR is how far it stands above the noise.",
        "Down now and Up now are what a device downloads and uploads at this moment, in Mbps. They are not the most it "
        "could reach. 0.0 means idle, not off.",
        "Joined is when it last connected, not how long someone used it. Only devices connected now are listed.",
        "A - means not known.",
        "Ratings are rules of thumb, and sleeping devices often look worse than they are.",
        "Devices connected through another router or mesh system are not listed.",
    ]
    if any(item.band == BANDS["RF_5GHZ_HIGH"] for item in devices):
        lines.append("5 GHz (high) is a second 5 GHz band on higher channels. It does not mean a stronger signal.")
    if any(item.band_switches >= MANY_SWITCHES for item in devices):
        lines.append(
            "Changing band often can cause short stutters. This table does not show whether a device had trouble at an "
            "earlier moment."
        )
    if bad:
        lines.append("Try: move a weak device closer to the router, or add a mesh point near it.")
    return "\n".join(lines)
