import time
from datetime import datetime

import pytest
from conftest import NOW, dish_history, router_history

from dishdoctor import render
from dishdoctor.timeline import PING_LAG_S, find_incidents, find_slow, parse_moment, read_logs, report
from dishdoctor.values import GPS_TO_UNIX_S, clock, duration, unwrap_ring


def run(router, dish, hours=12):
    return report(read_logs(router, dish, NOW), NOW - hours * 3600, NOW)


def test_real_outage(outage):
    result = run(*outage)
    assert [item.side for item in result.incidents] == ["dish restart", "satellite"]
    restart, long = result.incidents
    assert 60 <= restart.no_internet_s <= 100
    assert 1200 <= long.no_internet_s <= 1350
    text = render.history(result, NOW)
    assert "The dish restarted" in text and "after the dish restarted" in text
    assert "do not say why" in text and "only goes back to" in text


def test_unwrap_ring():
    assert unwrap_ring([4, 5, 2, 3], 6) == [2, 3, 4, 5]
    assert unwrap_ring([1, 2, 0, 0], 2) == [1, 2]  # not yet full
    assert unwrap_ring([1, 2, 3], 3) == [1, 2, 3]
    assert unwrap_ring([], 5) == []


def test_ping_loss_lands_at_the_right_time():
    logs = read_logs(router_history(lost=[(NOW - 7200, 90)]), None, NOW)
    assert logs.lost == [(NOW - 7200 - PING_LAG_S, NOW - 7110 - PING_LAG_S)]


def test_dish_outages_use_gps_time():
    begin = NOW - 600
    item = {
        "cause": "OBSTRUCTED",
        "startTimestampNs": str(int((begin - GPS_TO_UNIX_S) * 1e9)),
        "durationNs": "30000000000",
    }
    logs = read_logs(None, dish_history(outages=[item]), NOW)
    assert logs.events[0].start == pytest.approx(begin)
    assert find_incidents(logs)[0].side == "obstruction"


@pytest.mark.parametrize(
    ("router_events", "dish_events", "side"),
    [
        ([("ROUTER_REBOOT", 0, 0)], [], "router restart"),
        ([("ROUTER_POWER_CYCLE", 0, 0)], [("OUTAGE_BOOTING", 5, 40)], "power"),
        ([("ROUTER_DISH_PING_DROP", 0, 60)], [("OUTAGE_BOOTING", 5, 40)], "dish restart"),
        ([("ROUTER_DISH_PING_DROP", 0, 60)], [], "cable"),
        ([], [("OUTAGE_OBSTRUCTED", 0, 60)], "obstruction"),
        ([], [("OUTAGE_THERMAL_SHUTDOWN", 0, 60)], "dish"),
        ([("ROUTER_POP_IPV4_PING_DROP", 0, 60)], [("OUTAGE_SKY_SEARCH", 0, 60)], "satellite"),
        ([("ROUTER_POP_IPV4_PING_DROP", 0, 60)], [], "starlink"),
    ],
)
def test_sides(router_events, dish_events, side):
    begin = NOW - 5000

    def at(events):
        return [(reason, begin + offset, length) for reason, offset, length in events]

    result = run(router_history(lost=[(begin, 60)], events=at(router_events)), dish_history(events=at(dish_events)))
    assert [item.side for item in result.incidents] == [side]


def test_missing_dish_log_is_not_read_as_innocence():
    begin = NOW - 20000
    result = run(router_history(lost=[(begin, 60)]), dish_history(start=NOW - 3600))
    assert result.incidents[0].side == "unknown" and result.incidents[0].confidence == "low"
    assert any("dish's log only goes back" in gap for gap in result.gaps)
    assert any("bad Wi-Fi" in gap for gap in result.gaps)  # always said, because these logs never show it


def test_quiet_period_says_starlink_stayed_up_only_when_covered():
    assert "kept reaching Starlink" in render.history(run(router_history(), dish_history()), NOW)
    short = render.history(run(router_history(hours=2), dish_history()), NOW)
    assert "not proof" in short and "kept reaching Starlink" not in short
    assert "not proof" in render.history(run(None, dish_history()), NOW)


def test_choppy_period_is_not_called_fine():
    lost = [(NOW - 5000 + 50 * n, 2) for n in range(10)]
    result = run(router_history(lost=lost), dish_history(events=[("OUTAGE_NO_SATS", *span) for span in lost]))
    text = render.history(result, NOW)
    assert not result.incidents and result.brief_dropouts == 10
    assert "choppy" in text and "kept reaching Starlink" not in text


def test_stray_pings_of_the_router_are_not_dropouts():
    """An independent recording showed that nothing else failed during 36 of 38 of these."""
    burst = router_history(lost=[(NOW - 5000 + n, 1) for n in (0, 5, 8, 14, 20, 45, 47, 60, 64, 70, 72)])
    for dish in (dish_history(), dish_history(start=NOW - 1000), None):
        result = run(burst, dish)
        assert (result.brief_dropouts, result.choppy, result.missed_pings) == (0, None, 11)
    assert "11 of the router's unanswered pings to Starlink were single ones" in text_of(
        burst, dish_history()
    ) and "dropout" not in text_of(burst, None)


def test_a_dropout_only_the_dish_logged_counts():
    cuts = [("OUTAGE_NO_PINGS", NOW - 5000, 0.8), ("OUTAGE_OBSTRUCTED", NOW - 3000, 0.6)]
    result = run(router_history(lost=[(NOW - 3000, 1)]), dish_history(events=cuts))
    assert (result.brief_dropouts, result.missed_pings) == (2, 0)


def test_longer_gaps_close_together_are_choppy_even_if_the_dish_saw_nothing():
    result = run(router_history(lost=[(NOW - 5000 + 20 * n, 2) for n in range(14)]), dish_history())
    assert result.choppy and result.brief_dropouts and not result.missed_pings


def test_an_older_log_does_not_make_a_clock_look_wrong():
    router = router_history(lost=[(NOW - 5000, 60)], now=NOW)
    logs = read_logs(router, None, NOW + 40, older=["router"])
    assert logs.corrections == [] and logs.lost == read_logs(router, None, NOW).lost
    assert read_logs(router, None, NOW + 40).corrections


def test_very_many_stray_pings_may_be_a_bad_cable():
    """The dish cannot see what is lost between it and the router."""
    result = run(router_history(lost=[(NOW - 5000 + 60 * n, 1) for n in range(40)]), dish_history())
    assert result.brief_dropouts == 40 and result.choppy and not result.missed_pings


@pytest.mark.parametrize(
    ("hour", "at", "likely"), [(17, 0, True), (18, 2000, True), (17, 2000, False), (3, 0, False), (None, 0, False)]
)
def test_a_restart_at_the_update_time(hour, at, likely):
    begin = NOW - 2400 + at  # 17:20, because NOW is 18:00
    dish = dish_history(events=[("OUTAGE_BOOTING", begin, 40)], start=begin)
    logs = read_logs(router_history(lost=[(begin, 57)]), dish, NOW, hour)
    notes = " ".join(report(logs, NOW - 7200, NOW).incidents[0].notes)
    assert ("installs updates around" in notes) is likely and ("not recorded" in notes) is not likely


def test_small_dropouts_do_not_stretch_an_incident():
    lost = [(NOW - 5000 + 60 * n, 2) for n in range(10)] + [(NOW - 4300, 300)]
    result = run(router_history(lost=lost), dish_history())
    assert [item.start for item in result.incidents] == [NOW - 4300 - PING_LAG_S]


def test_missing_values_are_not_loss():
    history = router_history()
    history["pingDropRate"][100:200] = ["NaN"] * 100
    logs = read_logs(history, None, NOW)
    assert logs.lost == [] and sum(b - a for a, b in logs.measured) == 43100


def test_parse_moment():
    def at(*parts):
        return datetime(*parts).timestamp()

    assert parse_moment("13:45", NOW) == at(2026, 1, 15, 13, 45)
    assert parse_moment("1:45 pm", NOW) == at(2026, 1, 15, 13, 45)
    assert parse_moment("1pm", NOW) == at(2026, 1, 15, 13, 0)
    assert parse_moment("12:05am", NOW) == at(2026, 1, 15, 0, 5)
    assert parse_moment("23:00", NOW) == at(2026, 1, 14, 23, 0)  # not yet today, so yesterday
    assert parse_moment("2026-01-14 09:30", NOW) == at(2026, 1, 14, 9, 30)
    for wrong in ("lunch", "25:00", "13pm", "13", ""):
        with pytest.raises(ValueError):
            parse_moment(wrong, NOW)


def test_restart_together_points_to_power():
    begin = NOW - 1800
    router = router_history(events=[("ROUTER_POWER_CYCLE", begin, 0)], hours=0.5)
    dish = dish_history(events=[("OUTAGE_BOOTING", begin + 8, 40)], start=begin + 8)
    text = render.history(run(router, dish), NOW)
    assert "restarted together" in text and "power cut" in text
    assert "The router's pings only go back to" in text.splitlines()[0]


# Each case below made version 1 say something false.


def text_of(router, dish, hours=12, now=NOW):
    return render.history(report(read_logs(router, dish, now), now - hours * 3600, now), now)


def test_a_small_event_before_the_pings_does_not_hide_an_outage():
    router = router_history(lost=[(NOW - 3599, 1200)], hours=1)
    result = run(router, dish_history(events=[("OUTAGE_SKY_SEARCH", NOW - 3603, 3)]), hours=1)
    assert [round(item.no_internet_s) for item in result.incidents] == [1201]  # 1 s before the pings began


def test_heavy_partial_loss_is_an_outage():
    router = router_history()
    router["pingDropRate"] = [0.95] * 43200
    text = text_of(router, dish_history(events=[("OUTAGE_NO_DOWNLINK", NOW - 3000, 600)]))
    assert "12.0 h without internet" in text and "kept reaching Starlink" not in text


def test_a_logged_outage_that_pings_missed_is_still_shown():
    result = run(router_history(), dish_history(events=[("OUTAGE_NO_DOWNLINK", NOW - 3000, 600)]))
    assert [(item.kind, item.no_internet_s) for item in result.incidents] == [("trouble", 0)]


def test_time_lost_is_only_counted_inside_the_period():
    text = text_of(router_history(lost=[(NOW - 14400, 10832)]), dish_history(), hours=1)
    assert "30 s without internet" in text.splitlines()[0]
    assert "30 s in this period, 3.0 h in all" in text


@pytest.mark.parametrize("off", [300, -300])
def test_a_wrong_router_clock_does_not_hide_an_outage(off):
    router = router_history(lost=[(NOW + off - 200, 200)], now=NOW + off)
    text = text_of(router, dish_history(), hours=1)
    assert text.startswith("STILL DOWN") and "clock is 5 min" in text


def test_an_outage_that_is_still_going_says_so():
    text = text_of(router_history(lost=[(NOW - 600, 600)]), dish_history())
    assert text.startswith("STILL DOWN") and "to now:" in text


def test_a_restart_that_emptied_the_pings_has_unknown_downtime():
    router = router_history(hours=0.5, events=[("ROUTER_REBOOT", NOW - 1810, 0)])
    text = text_of(router, dish_history(), hours=1)
    assert "not recorded" in text and "0 s without" not in text


def test_logged_packet_loss_is_not_counted_as_downtime():
    router = router_history(hours=1, events=[("HIGH_DOWNLINK_PACKET_LOSS", NOW - 14400, 7200)])
    result = run(router, dish_history())
    assert [(item.kind, item.no_internet_s, item.confidence) for item in result.incidents] == [("trouble", None, "low")]


def test_one_brief_event_does_not_explain_a_long_outage():
    begin = NOW - 5000
    dish = dish_history(events=[("OUTAGE_OBSTRUCTED", begin, 1), ("OUTAGE_NO_SATS", begin + 1, 590)])
    assert [i.side for i in run(router_history(lost=[(begin, 600)]), dish).incidents] == ["satellite"]
    dish = dish_history(events=[("OUTAGE_OBSTRUCTED", begin, 1)])
    assert [i.side for i in run(router_history(lost=[(begin, 600)]), dish).incidents] == ["starlink"]


def test_two_real_causes_are_both_named():
    begin = NOW - 5000
    dish = dish_history(events=[("OUTAGE_OBSTRUCTED", begin, 400), ("OUTAGE_NO_SATS", begin + 400, 200)])
    item = run(router_history(lost=[(begin, 600)]), dish).incidents[0]
    assert item.side == "obstruction" and any("another cause" in note for note in item.notes)


def test_restarting_the_router_during_an_outage_is_not_the_cause():
    begin = NOW - 5000
    router = router_history(lost=[(begin, 1200)], events=[("ROUTER_REBOOT", begin + 900, 0)])
    item = run(router, dish_history(events=[("OUTAGE_NO_SATS", begin, 1200)])).incidents[0]
    assert item.side == "satellite" and any("after the trouble had begun" in note for note in item.notes)


def test_short_gaps_do_not_blame_starlink():
    begin = NOW - 5000
    item = run(router_history(lost=[(begin + 8 * n, 3) for n in range(20)]), dish_history()).incidents[0]
    assert (item.kind, item.side, item.confidence) == ("unstable", "unknown", "low")


@pytest.mark.parametrize("code", ["OUTAGE_STOWED", "OUTAGE_SLEEPING"])
def test_off_on_purpose_is_not_a_fault(code):
    begin = NOW - 5000
    text = text_of(router_history(lost=[(begin, 1800)]), dish_history(events=[(code, begin, 1800)]))
    assert text.startswith("No fault found") and "on purpose for 30 min" in text


def test_normal_dropouts_are_not_choppy():
    text = text_of(router_history(lost=[(NOW - 3600 * n - 60, 1) for n in range(10)]), dish_history())
    assert "kept reaching Starlink" in text and "rarely noticeable" in text and "choppy" not in text


def test_a_single_long_gap_is_not_called_staying_up():
    text = text_of(router_history(lost=[(NOW - 5000, 9)]), dish_history())
    assert "dropouts below lost 9 s" in text and "kept reaching Starlink" not in text


def test_blank_ping_history_is_not_proof():
    router = router_history()
    router["pingDropRate"] = ["NaN"] * 43200
    assert "not proof" in text_of(router, dish_history())
    router["pingDropRate"] = [0] * 20000 + ["NaN"] * 3200 + [0] * 20000
    assert "not proof" in text_of(router, dish_history()) and "is blank" in text_of(router, dish_history())


def test_repeated_log_lines_are_grouped():
    events = [("ROUTER_PUBLIC_IPV4_CHANGE", NOW - 600 * n, 0) for n in range(1, 11)]
    result = run(router_history(events=events), dish_history())
    assert [(item.what, len(item.at)) for item in result.also_logged] == [("public address changed", 10)]


def test_many_problems_stay_readable():
    router = router_history(lost=[(NOW - 40000 + 2000 * n, 310 + n) for n in range(15)])
    text = text_of(router, dish_history())
    assert "9 shorter problems not shown" in text and len(text.splitlines()) < 40


def slow_samples(slow_from, slow_for, delay, size=43200, usual=20):
    return [delay if slow_from <= n < slow_from + slow_for else usual + n % 7 for n in range(size)]


def test_slow_periods():
    periods, usual = find_slow(slow_samples(20000, 600, 300), NOW)
    assert usual == 23 and len(periods) == 1
    assert periods[0].start == pytest.approx(NOW - 43200 + 20000, abs=30)
    assert periods[0].end - periods[0].start == pytest.approx(600, abs=60)
    assert find_slow(slow_samples(20000, 60, 300), NOW)[0] == []  # too short to matter
    assert find_slow(slow_samples(20000, 600, 80), NOW)[0] == []  # an ordinary busy evening
    assert find_slow(slow_samples(20000, 600, 250, usual=95), NOW)[0] == []  # not far from usual here


def test_slow_periods_are_reported():
    router = router_history()
    size, current = 43200, int(router["current"])
    ordered = slow_samples(20000, 600, 300)
    router["pingLatencyMs"] = ordered[size - current % size :] + ordered[: size - current % size]
    text = text_of(router, dish_history())
    assert "replies were slow for 10 min" in text and "kept reaching Starlink" not in text


@pytest.mark.parametrize("gap", [2, 16, 40])
def test_constant_dropouts_are_quick_to_analyze(gap):
    router = router_history(lost=[(NOW - 43200 + n, 1) for n in range(0, 43000, gap)])
    started = time.monotonic()
    text = text_of(router, dish_history())
    assert time.monotonic() - started < 3 and "kept reaching Starlink" not in text


def test_time_of_day_when_the_clocks_change(monkeypatch):
    monkeypatch.setenv("TZ", "America/Los_Angeles")
    time.tzset()
    try:
        first, second = 1793521800.0, 1793525400.0  # 01:30 PDT, then 01:30 PST, on 2026-11-01
        assert parse_moment("1:30am", second + 5400) == second
        assert parse_moment("1:30am", second + 60) == second
        assert parse_moment("1:30am", second - 60) == first
        assert clock(first, second) == "01:30:00 PDT" and clock(second, second) == "01:30:00"
    finally:
        monkeypatch.undo()
        time.tzset()


def test_other_ways_to_write_a_time():
    assert parse_moment("1.45pm", NOW) == parse_moment("1:45 p.m.", NOW) == parse_moment("13:45", NOW)
    with pytest.raises(ValueError, match="needs a time"):
        parse_moment("2026-01-14", NOW)


def test_gps_time_is_exact():
    # 2026-01-15 17:00:00 UTC is this many seconds after the GPS epoch, including 18 leap seconds.
    item = {"cause": "NO_SATS", "startTimestampNs": str(1452531618 * 10**9), "durationNs": "60000000000"}
    logs = read_logs(None, dish_history(outages=[item]), NOW)
    assert datetime.fromtimestamp(logs.events[0].start).isoformat() == "2026-01-15T17:00:00"


@pytest.mark.parametrize(
    ("total", "words"),
    [(5, "5 s"), (89, "89 s"), (91, "2 min"), (5399, "90 min"), (5401, "1.5 h"), (259200, "3.0 days")],
)
def test_durations(total, words):
    assert duration(total) == words


def test_the_same_short_problem_again_and_again_is_one_entry():
    begins = [NOW - 40000 + 2000 * n for n in range(12)]
    dish = dish_history(events=[("OUTAGE_OBSTRUCTED", begin, 20) for begin in begins])
    text = text_of(router_history(lost=[(begin, 20) for begin in begins] + [(NOW - 5000, 900)]), dish)
    assert "12 times: Something blocked" in text and "typically 20 s each time, 4 min in all" in text
    assert text.count("Likely cause") == 2 and "from the ground" in text


def test_off_on_purpose_right_now():
    router = router_history(lost=[(NOW - 3600, 3600)])
    text = text_of(router, dish_history(events=[("OUTAGE_STOWED", NOW - 3600, 3600)]))
    assert text.startswith("STILL OFF, on purpose") and "Likely cause" not in text


def test_a_period_no_log_reaches_is_unknown():
    logs = read_logs(router_history(hours=2), dish_history(start=NOW - 7200), NOW)
    text = render.history(report(logs, NOW - 40000, NOW - 36400), NOW)
    assert text.startswith("Unknown. The logs have nothing")


def test_real_outages_are_not_hidden_by_harmless_entries():
    causes = ["OBSTRUCTED", "OBSTRUCTED", "NO_SATS", "NO_SATS", "THERMAL_SHUTDOWN", "CABLE_TEST", "ACTUATOR_ACTIVITY"]
    events = [(f"OUTAGE_{cause}", NOW - 30000 + 1000 * n, 400) for n, cause in enumerate(causes)]
    text = text_of(router_history(lost=[(NOW - 9000, 60), (NOW - 6000, 80)]), dish_history(events=events))
    assert "Without internet: 60 s" in text and "Without internet: 80 s" in text


# Found by the second adversarial review.


def sleep_then(*later):
    return dish_history(events=[("OUTAGE_SLEEPING", NOW - 20000, 80), *later])


def test_sleep_does_not_excuse_what_follows_it():
    result = run(router_history(lost=[(NOW - 20000, 400)]), sleep_then())
    assert [item.kind for item in result.incidents] == ["planned", "outage"]
    assert result.incidents[1].no_internet_s == pytest.approx(320, abs=5)
    blocked = sleep_then(("OUTAGE_OBSTRUCTED", NOW - 19860, 600))
    result = run(router_history(lost=[(NOW - 20000, 80), (NOW - 19860, 600)]), blocked)
    assert [item.side for item in result.incidents] == ["dish", "obstruction"]
    assert render.history(result, NOW).startswith("1 problem from")


def test_waking_up_is_part_of_the_sleep():
    dish = sleep_then(("OUTAGE_SKY_SEARCH", NOW - 19920, 40))
    result = run(router_history(lost=[(NOW - 20000, 120)]), dish)
    assert [item.kind for item in result.incidents] == ["planned"]


@pytest.mark.parametrize("restart", [("OUTAGE_BOOTING", NOW - 9900, 60), ("ROUTER_REBOOT", NOW - 9975, 0)])
def test_a_restart_during_an_outage_is_not_its_cause(restart):
    ours = [("OUTAGE_NO_SATS", NOW - 10000, 900)]
    router = [restart] if restart[0].startswith("ROUTER") else []
    dish = ours + ([] if router else [restart])
    result = run(router_history(lost=[(NOW - 10000, 900)], events=router), dish_history(events=dish))
    assert [item.side for item in result.incidents] == ["satellite"]
    assert "after the trouble had begun" in render.history(result, NOW)


def test_a_restart_well_into_the_loss_is_less_certain():
    result = run(router_history(lost=[(NOW - 9000, 200)]), dish_history(events=[("OUTAGE_BOOTING", NOW - 8910, 60)]))
    (item,) = result.incidents
    assert (item.side, item.confidence) == ("dish restart", "medium") and "because of the outage" in " ".join(
        item.notes
    )


def test_a_new_outage_after_a_restart_is_separate():
    dish = dish_history(events=[("OUTAGE_BOOTING", NOW - 9000, 60), ("OUTAGE_OBSTRUCTED", NOW - 8850, 3600)])
    result = run(router_history(lost=[(NOW - 9000, 60), (NOW - 8850, 3600)]), dish)
    assert [(item.kind, item.side) for item in result.incidents] == [
        ("restart", "dish restart"),
        ("outage", "obstruction"),
    ]


def test_a_long_return_after_a_restart_says_what_the_dish_logged():
    dish = dish_history(events=[("OUTAGE_BOOTING", NOW - 9000, 60), ("OUTAGE_OBSTRUCTED", NOW - 8940, 3600)])
    (item,) = run(router_history(lost=[(NOW - 9000, 3660)]), dish).incidents
    assert item.kind == "restart" and any("blocking the dish's view" in note for note in item.notes)


@pytest.mark.parametrize("rate", [0.45, 0.02])
def test_partial_loss_is_not_staying_up(rate):
    router = router_history()
    router["pingDropRate"] = [rate] * 43200
    text = text_of(router, dish_history())
    assert "kept reaching Starlink" not in text and f"{rate:.0%}" in text


def test_many_short_dropouts_are_not_staying_up():
    router = router_history(lost=[(NOW - 43000 + 260 * n, 3) for n in range(160)])
    assert "kept reaching Starlink" not in text_of(router, dish_history())


def test_events_stand_in_for_blank_pings():
    router = router_history()
    size = 43200
    ordered = [0] * size
    ordered[size - 9000 : size - 8390] = ["NaN"] * 610
    split = int(router["current"]) % size
    router["pingDropRate"] = ordered[size - split :] + ordered[: size - split]
    (item,) = run(router, dish_history(events=[("OUTAGE_NO_SATS", NOW - 9000, 600)])).incidents
    assert item.kind == "outage" and item.no_internet_s == pytest.approx(600, abs=5)


def test_a_minute_of_blank_pings_is_not_proof():
    router = router_history()
    router["pingDropRate"][2000:2059] = ["NaN"] * 59
    text = text_of(router, dish_history())
    assert "not proof" in text and "59 s of the router's ping history is blank" in text


def test_partial_logs_are_always_mentioned_first():
    dish = dish_history(events=[("OUTAGE_SLEEPING", NOW - 20000, 600)])
    router = router_history(lost=[(NOW - 20000, 600)])
    assert "pings only go back to" in text_of(router, dish, hours=24).split("\n")[0]
    choppy = router_history(lost=[(NOW - 3000 + 60 * n, 2) for n in range(40)])
    assert "pings only go back to" in text_of(choppy, dish_history(), hours=24).split("\n")[0]


def test_totals_stop_at_the_edge_of_the_period():
    logs = read_logs(router_history(lost=[(NOW - 5000, 14)]), dish_history(), NOW)
    result = report(logs, NOW - 5000 + 10, NOW - 1000)
    assert result.longest_dropout_s == pytest.approx(2, abs=0.1) == result.brief_dropouts_s
    logs = read_logs(router_history(lost=[(NOW - 5000, 100)]), dish_history(), NOW)
    assert not report(logs, NOW - 4900 - PING_LAG_S, NOW - 1000).incidents
    router = router_history()
    size, split = 43200, int(router["current"]) % 43200
    delays = [20] * 10000 + [300] * 3600 + [20] * (size - 13600)
    router["pingLatencyMs"] = delays[size - split :] + delays[: size - split]
    start = NOW - size + 13600 - PING_LAG_S - 25
    text = render.history(report(read_logs(router, dish_history(), NOW), start, start + 3600), NOW)
    assert "60 min" not in text.split("\n")[0]


def test_repeats_only_share_notes_that_fit_them_all():
    begins = [NOW - 9000, NOW - 7000, NOW - 1000]
    events = [("OUTAGE_BOOTING", NOW - 9600, 30), *(("OUTAGE_NO_SATS", begin, 60) for begin in begins)]
    text = text_of(router_history(lost=[(NOW - 9600, 30), *((b, 60) for b in begins)]), dish_history(events=events))
    assert "3 times" in text and "after the dish restarted" not in text


def test_a_blip_after_an_outage_is_not_still_down():
    router = router_history(lost=[(NOW - 114, 100), (NOW - 3, 1)])
    text = text_of(router, dish_history())
    assert "STILL DOWN" not in text and "to now" not in text
    assert "STILL DOWN" in text_of(router_history(lost=[(NOW - 114, 114)]), dish_history())


def test_a_long_outage_after_a_power_cut_is_not_glossed_over():
    router = router_history(lost=[(NOW - 9000, 1900)], events=[("ROUTER_POWER_CYCLE", NOW - 9000, 0)])
    dish = dish_history(events=[("OUTAGE_BOOTING", NOW - 8990, 60)])
    text = text_of(router, dish)
    assert "restarted together, then took 30 min to get back online" in text and "do not say what kept it" in text


def test_heavy_loss_is_not_called_normal():
    router = router_history(lost=[(NOW - 43000 + 260 * n, 3) for n in range(160)])
    assert "normal" not in text_of(router, dish_history())


def test_time_before_the_router_restarted_is_unknown():
    """Seen on a second network: a power cut wiped both logs, so only the end of it was recorded."""
    router = router_history(hours=1, lost=[(NOW - 3600, 63)], events=[("ROUTER_POWER_CYCLE", NOW - 3595, 0)])
    dish = dish_history(start=NOW - 3590, events=[("OUTAGE_BOOTING", NOW - 3590, 40)])
    text = text_of(router, dish)
    assert "at least 63 s without internet" in text and "Without internet: at least 63 s" in text
    assert "may have begun earlier" in text and "restarted together" in text
    assert "at least" not in text_of(router_history(lost=[(NOW - 3600, 63)]), dish_history())


# Found by reading the output as a homeowner and as an agent.


def test_a_restart_does_not_accuse_the_dish(outage):
    text = render.history(run(*outage), NOW)
    assert "Likely cause: dish (" not in text and "does not mean it is faulty" in text


def test_logged_trouble_without_loss_is_not_an_outage():
    events = [("ROUTER_DISH_PING_DROP", NOW - 5000, 60)]
    text = text_of(router_history(events=events), dish_history())
    assert text.startswith("No outage recorded") and "0 s without internet" not in text.split("\n")[0]
    assert "mostly got replies" in text.split("\n")[0]


def test_still_down_says_what_to_do_next():
    lines = text_of(router_history(lost=[(NOW - 900, 900)]), dish_history()).split("\n")
    assert lines[0].startswith("STILL DOWN") and "a restart erases the logs" in lines[1] and "diagnose" in lines[1]


# Found by the third adversarial review.

SLEEP = ("OUTAGE_SLEEPING", NOW - 30000, 3600)


def test_a_sleep_does_not_hide_other_trouble():
    router = router_history(lost=[(NOW - 30000, 3600)])
    split = int(router["current"]) % 43200
    ordered = router["pingDropRate"][split:] + router["pingDropRate"][:split]
    ordered[20000:35000] = [0.45] * 15000
    router["pingDropRate"] = ordered[43200 - split :] + ordered[: 43200 - split]
    first = text_of(router, dish_history(events=[SLEEP])).split("\n")[0]
    assert "data was being lost" in first and "off on purpose for 60 min" in first
    router = router_history(lost=[(NOW - 30000, 3600), *((NOW - 9000 + 60 * n, 4) for n in range(100))])
    first = text_of(router, dish_history(events=[SLEEP])).split("\n")[0]
    assert "choppy" in first and "off on purpose for 60 min" in first


def test_a_sleep_alone_is_not_counted_as_loss():
    text = text_of(router_history(lost=[(NOW - 30000, 3600)]), dish_history(events=[SLEEP]))
    assert text.startswith("No fault found")


def test_a_sleep_elsewhere_keeps_short_cuts_from_the_dish_log():
    cuts = [("OUTAGE_NO_SATS", NOW - 20000 + 40 * n, 4) for n in range(400)]
    assert run(None, dish_history(events=[SLEEP, *cuts])).brief_dropouts == 400


def test_a_fault_after_two_restarts_is_separate():
    a = NOW - 20000
    boots = [("OUTAGE_BOOTING", a, 60), ("OUTAGE_BOOTING", a + 140, 60)]
    router = router_history(lost=[(a, 60), (a + 140, 60), (a + 290, 1800)])
    result = run(router, dish_history(events=[*boots, ("OUTAGE_OBSTRUCTED", a + 290, 1800)]))
    assert [item.side for item in result.incidents] == ["dish restart", "dish restart", "obstruction"]


def test_partial_loss_with_a_logged_fault_is_not_called_harmless():
    router = router_history()
    router["pingDropRate"] = [0.45] * 43200
    text = text_of(router, dish_history(events=[("OUTAGE_NO_SATS", NOW - 9000, 600)]))
    assert "45%" in text.split("\n")[0] and "noticeable" not in text


def test_time_off_on_purpose_is_not_counted_twice():
    a = NOW - 20000
    result = run(None, dish_history(events=[("OUTAGE_OBSTRUCTED", a, 600), ("OUTAGE_STOWED", a + 300, 90)]))
    assert sum(item.no_internet_s for item in result.incidents) == pytest.approx(600, abs=5)


def test_a_restart_during_a_sleep_is_not_a_problem():
    router = router_history(lost=[(NOW - 30000, 3600)], events=[("ROUTER_REBOOT", NOW - 28000, 0)])
    assert "0 s without" not in text_of(router, dish_history(events=[SLEEP])).split("\n")[0]


def test_overheating_during_a_sleep_is_mentioned():
    events = [SLEEP, ("OUTAGE_THERMAL_SHUTDOWN", NOW - 29000, 900)]
    assert "too hot" in text_of(router_history(lost=[(NOW - 30000, 3600)]), dish_history(events=events))


def test_a_short_blank_period_is_not_proof():
    router = router_history()
    split = int(router["current"]) % 43200
    ordered = [0] * 43200
    ordered[20000:20018] = ["NaN"] * 18
    router["pingDropRate"] = ordered[43200 - split :] + ordered[: 43200 - split]
    start = NOW - 43200 + 20000 - PING_LAG_S
    assert "kept reaching Starlink" not in render.history(
        report(read_logs(router, dish_history(), NOW), start, start + 18), NOW
    )


def test_the_dishs_two_lists_are_not_counted_twice():
    begin = NOW - 5000
    item = {
        "cause": "NO_SATS",
        "startTimestampNs": str(int((begin - GPS_TO_UNIX_S) * 1e9)),
        "durationNs": "60000000000",
    }
    logs = read_logs(None, dish_history(events=[("OUTAGE_NO_SATS", begin, 60)], outages=[item]), NOW)
    assert len(logs.events) == 1


def test_thousands_of_events_are_handled_quickly():
    codes = ["OUTAGE_NO_SATS", "OUTAGE_OBSTRUCTED", "OUTAGE_BOOTING", "OUTAGE_SKY_SEARCH"]
    events = [(codes[n % 4], NOW - 43000 + 21 * n, 20) for n in range(2000)]
    begun = time.monotonic()
    text_of(router_history(lost=[(begin, length) for _, begin, length in events]), dish_history(events=events))
    assert time.monotonic() - begun < 2


def test_a_sleep_does_not_hide_a_noticeable_gap():
    router = router_history(lost=[(NOW - 30000, 3600), (NOW - 9000, 11)])
    first = text_of(router, dish_history(events=[SLEEP])).split("\n")[0]
    assert "dropouts below lost 11 s" in first and "off on purpose" in first
