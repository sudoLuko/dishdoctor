"""Work out which stretch of the path is losing data, from pings to every step at the same time.

Loss on an early stretch also hits every later step, so a real fault carries through to the far
end. A step that answers pings badly while later steps are fine is only a poor witness. With a
few dozen pings, chance alone can make a healthy step look worse than a broken one. So this
weighs every explanation against all the counts at once and reports how sure it is.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from .probe import Ping

BACKGROUND = (0.0005, 0.005, 0.015)  # loss that is ordinary, so not a fault
FAULT = (0.04, 0.07, 0.1, 0.15, 0.2, 0.3, 0.4, 0.5, 0.65, 0.8, 0.9, 0.97, 0.9995)  # equally likely beforehand
POOR_WITNESS = (0.1, 0.3, 0.5, 0.7, 0.9, 0.9995)  # how often a step may ignore pings although traffic passes
CHANCE_OF_FAULT = 0.4  # shared between the stretches; people run this when something seems wrong
CHANCE_OF_POOR_WITNESS = {"gateway": 0.05, "starlink_router": 0.05, "dish": 0.05, "starlink": 0.15, "internet": 0.02}
DISH_SEES_NONE = 0.2  # how often the dish counts nothing although data is lost up there, as seen in real trouble
DIED_SINCE = 0.002  # a stretch that just carried a request may have died a moment later, but rarely
BURST_DISCOUNT = 0.7  # lost pings come in bursts, so each one tells less than an independent one would
SHORT_GAP_S = 2.5


@dataclass
class Blame:
    step: str | None  # the first step beyond the failing stretch, or None when nothing is failing
    chance: float  # how likely that is, given the counts
    loss: float  # how much gets lost there
    runner_up: str | None = None
    fault_chance: float = 0.0  # how likely it is that anything is failing, wherever it is


def _likelihood(result: Ping, loss: float) -> float:
    """How well a loss rate fits a count, where the rate that fits best scores 1."""
    lost, received = result.sent - result.received, result.received
    fit = lost * math.log(loss) + received * math.log1p(-loss)
    best = sum(part * math.log(part / result.sent) for part in (lost, received) if part)
    return math.exp(BURST_DISCOUNT * (fit - best))


def _step(name: str, result: Ping, loss: float) -> float:
    """How well one step's count fits, allowing that it may be a poor witness."""
    doubt = CHANCE_OF_POOR_WITNESS[name]
    ignoring = sum(_likelihood(result, 1 - (1 - loss) * (1 - quiet)) for quiet in POOR_WITNESS) / len(POOR_WITNESS)
    return (1 - doubt) * _likelihood(result, loss) + doubt * ignoring


def weigh(steps: list[tuple[str, Ping]], reached: str | None = None, satellite: Ping | None = None) -> Blame:
    """Name the failing stretch.

    `steps` are in path order, and the far end may appear more than once. `reached` is the furthest
    step that answered a real request, so the path up to it is very unlikely to be dead. `satellite`
    is the dish's own count of what it lost, which nothing in the home can affect. It helps to say
    where loss is, but only the pings can say that there is any.
    """
    steps = [(name, result) for name, result in steps if result.sent]
    names = list(dict.fromkeys(name for name, _ in steps))
    if not names:
        return Blame(None, 0.0, 0.0)
    alive = names.index(reached) if reached in names else -1

    def fits(level: float) -> list[float]:
        """How well each place in the path fits this much loss."""
        together = [1.0] * len(names)
        for name, result in steps:
            together[names.index(name)] *= _step(name, result, level)
        return together

    healthy_fits = [fits(usual) for usual in BACKGROUND]
    faulty_fits = {loss: fits(loss) for loss in FAULT}
    healthy = (1 - CHANCE_OF_FAULT) * sum(math.prod(fit) for fit in healthy_fits) / len(BACKGROUND)

    def explain(first_bad: int, loss: float) -> float:
        """How well it fits that everything is ordinary up to one stretch, which loses this much."""
        before = sum(math.prod(fit[:first_bad]) for fit in healthy_fits) / len(BACKGROUND)
        lately = DIED_SINCE if first_bad <= alive and loss > 0.7 else 1.0
        return before * math.prod(faulty_fits[loss][first_bad:]) * lately

    levels = {name: {loss: explain(index, loss) for loss in FAULT} for index, name in enumerate(names)}
    failing = CHANCE_OF_FAULT / len(names) / len(FAULT) * sum(sum(level.values()) for level in levels.values())
    if not healthy + failing:
        return Blame(None, 0.0, 0.0)
    if healthy >= failing:
        return Blame(None, healthy / (healthy + failing), 0.0)

    if satellite and satellite.sent:
        calm = sum(_likelihood(satellite, usual) for usual in BACKGROUND) / len(BACKGROUND)
        for name, level in levels.items():
            for loss in level:
                seen = (1 - DISH_SEES_NONE) * _likelihood(satellite, loss) + DISH_SEES_NONE * calm
                level[loss] *= seen if name == "starlink" else calm
    scores = {name: sum(level.values()) for name, level in levels.items()}
    ranked = sorted(names, key=lambda name: -scores[name])
    top, total = ranked[0], sum(scores.values())
    fault_chance = failing / (healthy + failing)
    chance = fault_chance * (scores[top] / total if total else 0.0)
    loss = max(levels[top], key=lambda loss: levels[top][loss])
    return Blame(top, chance, loss, ranked[1] if len(ranked) > 1 else None, fault_chance)


def single_gap(steps: list[tuple[str, Ping]], interval: float) -> float | None:
    """Length of the only gap, when all loss was one short gap. Satellite handovers cause these, and they are normal.

    Each step may also have lost one other ping, which is ordinary.
    """
    most = round(SHORT_GAP_S / interval)
    gaps: list[tuple[int, int]] = []
    for _, result in steps:
        lost = [index for index, answered in enumerate(result.answered or []) if not answered]
        if len(lost) <= 1:
            continue
        runs = [lost, lost[1:], lost[:-1]]  # as it is, or without one stray ping before or after
        inside = [run for run in runs if run[-1] - run[0] < most]
        if not inside:
            return None
        gaps.append((inside[0][0], inside[0][-1] + 1))
    if not gaps:
        return None
    start, end = min(gap[0] for gap in gaps), max(gap[1] for gap in gaps)
    return (end - start) * interval if end - start <= most else None
