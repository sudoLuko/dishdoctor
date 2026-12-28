import json
import os
import time
from pathlib import Path

import pytest

os.environ["TZ"] = "UTC"
time.tzset()

NOW = 1768500000.0  # 2026-01-15 18:00 UTC, when the recorded outage fixture ends


@pytest.fixture
def outage():
    """A real outage: the dish restarted, then could not hold its satellite link for 20 minutes."""
    data = json.loads((Path(__file__).parent / "outage.json").read_text())
    router = data["router"]
    samples = [0] * router.pop("size")
    for index, length in router.pop("lost_runs"):
        samples[index : index + length] = [1] * length
    router["pingDropRate"] = samples
    return router, data["dish"]


def log(events=(), start=NOW - 43200, now=NOW):
    return {
        "events": [
            {
                "reason": f"EVENT_REASON_{reason}",
                "severity": "EVENT_SEVERITY_WARNING",
                "startTimestampNs": str(int(begin * 1e9)),
                "durationNs": str(int(length * 1e9)),
            }
            for reason, begin, length in events
        ],
        "startTimestampNs": str(int(start * 1e9)),
        "currentTimestampNs": str(int(now * 1e9)),
    }


def router_history(lost=(), events=(), hours=12.0, now=NOW):
    """Pings with loss at the given (start, seconds) moments, stored as a wrapped circular buffer."""
    size = int(hours * 3600)
    ordered = [0] * size
    for begin, length in lost:
        first = int(begin - (now - size))
        ordered[first : first + length] = [1] * length
    current = size * 3 + 1234
    split = current % size
    return {
        "pingDropRate": ordered[size - split :] + ordered[: size - split],
        "current": str(current),
        "eventLog": log(events, start=now - size, now=now),
    }


def dish_history(events=(), start=NOW - 43200, outages=()):
    return {"eventLog": log(events, start=start), "outages": list(outages)}
