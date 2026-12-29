"""Small helpers for the values the devices return."""

from __future__ import annotations

import math
import statistics
from collections.abc import Sequence
from datetime import datetime
from typing import Any

# Dish outage records count from the GPS epoch, which ignores leap seconds (18 since 2017).
# The event logs on the dish and router use ordinary Unix time.
GPS_TO_UNIX_S = 315_964_800 - 18


def number(value: Any, default: float | None = None) -> float | None:
    """Return a finite float. Large integers arrive as text, and missing readings as 'NaN'."""
    try:
        result = float(value)
    except (TypeError, ValueError):
        return default
    return result if math.isfinite(result) else default


def seconds(nanoseconds: Any) -> float:
    return (number(nanoseconds) or 0.0) / 1e9


def unwrap_ring(values: Sequence[Any], current: int) -> list[Any]:
    """Put a circular buffer in time order, oldest first. `current` counts all samples ever written."""
    size = len(values)
    if size == 0 or current <= 0:
        return []
    if current < size:
        return list(values[:current])
    split = current % size
    return [*values[split:], *values[:split]]


def percentile(values: Sequence[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def summarize(values: Sequence[float]) -> dict[str, float]:
    return {
        "count": len(values),
        "min": round(min(values), 3),
        "median": round(statistics.median(values), 3),
        "max": round(max(values), 3),
    }


def clock(timestamp: float, reference: float | None = None) -> str:
    """Local time of day, with the date when it is not the reference day, and the zone when that differs."""
    moment = datetime.fromtimestamp(timestamp).astimezone()
    now = datetime.fromtimestamp(reference).astimezone() if reference is not None else None
    text = moment.strftime("%H:%M:%S" if now and moment.date() == now.date() else "%b %d %H:%M:%S")
    return text if not now or moment.utcoffset() == now.utcoffset() else f"{text} {moment.tzname()}"


def since(timestamp: float, now: float) -> str:
    """Like clock(), but it also names today. Next to a period on another day, a bare time would be read as that day."""
    same = datetime.fromtimestamp(timestamp).date() == datetime.fromtimestamp(now).date()
    return clock(timestamp, now) + (" today" if same else "")


def period(start: float, end: float, now: float) -> str:
    """Two times. When the first needs its date, so does the second, or a night reads like a longer time."""
    moments = [datetime.fromtimestamp(item).astimezone() for item in (start, end, now)]
    dated = any(item.date() != moments[2].date() for item in moments)
    zoned = any(item.utcoffset() != moments[2].utcoffset() for item in moments)
    style = ("%b %d " if dated else "") + "%H:%M:%S" + (" %Z" if zoned else "")
    return " to ".join(item.strftime(style) for item in moments[:2])


SILENT = "accepted a connection but did not answer"  # how client.py reports it, and diagnose.py recognizes it


def exact(total: float) -> str:
    """Like duration(), but 132 s is not cut to 2 min, which people compare with the times next to it."""
    if 90 <= total < 600 and round(total) % 60:
        return f"{round(total) // 60} min {round(total) % 60} s"
    return duration(total)


def duration(total: float) -> str:
    total = max(0.0, total)
    if total < 90:
        return f"{total:.0f} s"
    if total < 5400:
        return f"{total / 60:.0f} min"
    if total < 172_800:
        return f"{total / 3600:.1f} h"
    return f"{total / 86_400:.1f} days"
