"""Answers that Claude misread when played users asked everyday questions. Each test keeps one of them clear."""

import re

import pytest
from conftest import NOW, dish_history, router_history

from dishdoctor import app, render, server, wifi

DAY = 86_400
LOSS = "HIGH_DOWNLINK_PACKET_LOSS"


def past(hours, dish=(), router=(), **more):
    dish_log = dish_history(events=dish, start=NOW - 8 * DAY)
    logs = {"get_history": router_history(events=router, **more)}, {"get_history": dish_log}
    return render.history(app.look_back(*logs, NOW - hours * 3600, NOW, NOW), NOW)


def test_trouble_that_nobody_measured_is_not_called_no_trouble():
    first = past(24, [(LOSS, NOW - 20 * 3600 + 600 * n, 5) for n in range(5)]).splitlines()[0]
    assert "Other trouble was logged 5 times, which does not show that the internet was gone" in first
    assert "The router's pings only go back to" in first and "kept reaching Starlink" not in first


def test_the_same_trouble_again_and_again_is_one_entry_with_its_times():
    text = past(168, [(LOSS, NOW - 6 * DAY + 3600 * n, 5) for n in range(40)])
    assert text.count("The logs mention this") == 1 and "40 times: The logs mention this" in text
    assert "Each took 5 s from start to end" in text and "The latest 8 began at:" in text and "not shown" not in text


def test_a_week_has_a_line_for_each_day_and_a_short_period_has_none():
    text = past(
        168, [(LOSS, NOW - 3 * DAY, 5), (LOSS, NOW - 3 * DAY + 900, 5), ("OUTAGE_NO_DOWNLINK", NOW - 2 * DAY, 90)]
    )
    table = text[text.index("By day") :].splitlines()[1:9]
    rows = {line[:6]: line[6:].rsplit(None, 3) for line in table}
    assert len(rows) == 8 and rows["Jan 12"][-2] == "2" and rows["Jan 13"][0].split()[0] == "1"
    assert "By day" not in past(24)


def test_every_time_of_a_repeated_log_line_is_shown():
    text = past(6, [(LOSS, NOW - 3600 * n, 5) for n in (1, 2, 3)])
    assert "heavy data loss from the satellite down to the dish, 3 times: 15:00:00 (logged for 5 s)" in text


def test_a_total_below_a_second_is_not_zero():
    assert "0 s in total" not in past(6, [("OUTAGE_NO_PINGS", NOW - 3600, 0.3)])
    assert "under 1 s in total" in past(6, [("OUTAGE_NO_PINGS", NOW - 3600, 0.3)])


def test_the_dishs_log_is_named_when_it_covers_what_the_pings_do_not():
    assert "the dish's own log, which does cover this period" in past(20, [(LOSS, NOW - 15 * 3600, 5)])
    short = {"get_history": router_history()}, {"get_history": dish_history()}  # both reach back 12 hours
    text = render.history(app.look_back(*short, NOW - 20 * 3600, NOW, NOW), NOW)
    assert "does cover this period" not in text and "The dish's log only goes back to" in text


def test_a_long_list_can_be_read_in_parts(monkeypatch):
    reply = {"eventLog": {"events": [{"n": n} for n in range(200)]}}
    monkeypatch.setattr(app, "_fetch", lambda *_: ({"get_history": reply}, "x:1", []))
    first = app.details("dish", "get_history", "eventLog.events")
    assert len(first) == 51 and first[-1].endswith("use path 'eventLog.events.150-199'")
    assert app.details("dish", "get_history", "eventLog.events.150-199")[-1] == {"n": 199}
    assert app.details("dish", "get_history")["eventLog"]["events"][-1].endswith("'eventLog.events.150-199'")
    for wrong in ("0-50", "200-210", "9-3"):
        with pytest.raises(ValueError, match="at most 50"):
            app.details("dish", "get_history", f"eventLog.events.{wrong}")


def test_a_part_of_a_list_still_hides_identifiers(monkeypatch):
    reply = {"clients": [{"macAddress": "aa:bb:cc:dd:ee:01"}] * 5}
    monkeypatch.setattr(app, "_fetch", lambda *_: ({"wifi_get_clients": reply}, "x:1", []))
    assert "aa:bb" not in str(app.details("router", "wifi_get_clients", "clients.1-3"))


def test_impossible_totals_are_not_passed_on():
    shown = app._plausible({"clients": [{"uploadMb": 4_012_135_002, "downloadMb": 41_000}]})
    assert shown == {"clients": [{"uploadMb": "<not plausible>", "downloadMb": 41_000}]}


def test_unnamed_devices_are_counted():
    clients = [{"name": name, "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40} for name in ("", "", "tv")]
    first = render.wifi(wifi.devices(clients)).splitlines()[0]
    assert "3 devices listed. 2 gave the router no name" in first


def test_the_agent_is_told_what_the_numbers_are_not():
    assert "No tool measures speed" in server.INSTRUCTIONS
    assert "not the speed of the connection" in server.details.__doc__


def test_the_blind_spot_is_said_first_and_not_only_at_the_end():
    quiet = past(3).splitlines()
    assert "kept reaching Starlink" in quiet[0] and "only Starlink's side" in quiet[1]
    down = past(3, [("OUTAGE_NO_DOWNLINK", NOW - 5000, 120)], lost=[(NOW - 5000, 120)])
    assert "only Starlink's side" not in down


def test_lost_contact_is_no_bad_cable_when_the_dish_log_is_gone():
    router = {"get_history": router_history(events=[("ROUTER_DISH_PING_DROP", NOW - 40_000, 110)], hours=3)}
    dish = {"get_history": dish_history(start=NOW - 20_000), "get_status": {}}
    (item,) = app.look_back(router, dish, NOW - 43_000, NOW, NOW).incidents
    assert (item.side, item.confidence) == ("unknown", "low")
    assert "cable" not in item.summary and any("restarts looks the same" in note for note in item.notes)
    dish["get_history"] = dish_history(start=NOW - 80_000)  # it was running, and logged nothing
    (item,) = app.look_back(router, dish, NOW - 43_000, NOW, NOW).incidents
    assert item.side == "cable"


def test_seconds_lost_in_bits_are_not_called_one_gap():
    pings = [(NOW - 5000, 1), (NOW - 4998, 2), (NOW - 4995, 2), (NOW - 4992, 1)]  # as measured on 28 December
    text = past(3, [("OUTAGE_NO_PINGS", NOW - 4992, 0.7)], lost=pings)
    assert "(6 s lost, on and off over 9 s, no replies through the satellite)" in text and "longest gap" not in text


def test_a_dish_without_motors_is_not_said_to_turn_by_itself():
    from dishdoctor.diagnose import TURN_DISH

    assert "do not turn by themselves" in TURN_DISH and "Do not climb" in TURN_DISH


def test_band_changes_say_how_many_involve_the_slower_band():
    change = {"clientId": 7, "fromBand": "RF_5GHZ", "toBand": "RF_5GHZ_HIGH"}
    changes = [change] * 9 + [{**change, "toBand": "RF_2GHZ"}] * 3
    events = [
        {"startTimestampNs": str(int((NOW - n) * 1e9)), "clientSwitchingBandMetadata": c} for n, c in enumerate(changes)
    ]
    history = {"eventLog": {"events": events, "currentTimestampNs": str(int(NOW * 1e9))}}
    (item,) = wifi.devices([{"clientId": 7, "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40}], history)
    assert "band 12 times" in item.notes[0] and "3 of them to or from the slower 2.4 GHz" in item.notes[0]
    history["eventLog"]["events"] = [{**event, "clientSwitchingBandMetadata": change} for event in events]
    (item,) = wifi.devices([{"clientId": 7, "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40}], history)
    assert item.notes[0].endswith("always between two 5 GHz bands")


def test_a_computer_missing_from_the_list_is_mentioned():
    client = {"name": "tv", "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40, "ipAddress": "192.168.1.9"}
    assert "the one running dishdoctor, is not in the list" in render.wifi(wifi.devices([client], None, "192.168.68.5"))
    assert "the one running dishdoctor, is not in the list" not in render.wifi(
        wifi.devices([client], None, "192.168.1.9")
    )


def test_a_length_agrees_with_the_times_next_to_it():
    text = past(3, [("OUTAGE_NO_DOWNLINK", NOW - 5000, 132)], lost=[(NOW - 5000, 132)])
    assert "Without internet: 2 min 12 s." in text


def test_one_missed_ping_is_not_the_same_as_none():
    assert re.search(r"Of 10,[78]\d\d pings, all got a reply\.", past(3))
    assert re.search(r"Of 10,[78]\d\d pings, 1 got no reply \(0\.01%\)\.", past(3, lost=[(NOW - 5000, 1)]))


def test_bands_the_router_did_not_record_are_not_guessed():
    events = [
        {"startTimestampNs": str(int((NOW - n) * 1e9)), "clientSwitchingBandMetadata": {"clientId": 7}}
        for n in range(12)
    ]
    history = {"eventLog": {"events": events, "currentTimestampNs": str(int(NOW * 1e9))}}
    (item,) = wifi.devices([{"clientId": 7, "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40}], history)
    assert "12 times" in item.notes[0] and "GHz" not in item.notes[0]


def test_measured_and_unmeasured_trouble_are_not_one_entry():
    from dishdoctor.timeline import Incident

    result = app.look_back({"get_history": router_history()}, {"get_history": dish_history()}, NOW - 9000, NOW, NOW)
    result.incidents = [
        Incident(NOW - 8000 + 900 * n, NOW - 7990 + 900 * n, kind, "unknown", "Same words.", "low", lost, lost)
        for n, (kind, lost) in enumerate([("trouble", None), ("trouble", 0.0)] * 3 + [("restart", 0.0)] * 3)
    ]
    text = render.history(result, NOW)
    assert text.count("3 times: Same words.") == 3


def test_one_lost_ping_in_a_few_minutes_is_not_losing_data():
    first = past(0.05, lost=[(NOW - 60, 1)]).splitlines()[0]
    assert "data was being lost" not in first and "kept reaching Starlink" in first


def test_traffic_of_a_device_that_only_just_joined_is_not_believed():
    client = {"name": "phone", "iface": "RF_5GHZ", "signalStrength": -79, "snr": 9, "associatedTimeS": 3}
    client["rxStats"] = {"throughputMbpsLast15sAvg": 501.0}
    assert "501" not in render.wifi(wifi.devices([client])) and wifi.busiest([client], 20) is None


def test_restarts_are_ruled_out_only_where_a_log_covers_them():
    assert "Neither the router nor the dish restarted" in past(3)
    text = past(3, router=[("ROUTER_REBOOT", NOW - 5000, 0)])
    assert "The dish did not restart" in text and "Neither" not in text


def test_the_reasons_add_up_to_the_number_of_dropouts():
    codes = ["NO_DOWNLINK", "NO_PINGS", "OBSTRUCTED", "NO_SATS", "SKY_SEARCH"]
    text = past(6, [(f"OUTAGE_{code}", NOW - 3000 * (n + 1), 0.4) for n, code in enumerate(codes)])
    assert "Also 5 brief dropouts" in text and "something else (2)" in text


def test_the_first_line_and_the_table_count_the_same_trouble():
    old = [(LOSS, NOW - 2 * DAY + 900 * n, 5) for n in range(3)]
    text = past(72, [*old, (LOSS, NOW - 3600, 5)])
    assert "Other trouble was logged 4 times" in text.splitlines()[0]


def test_pings_that_do_not_reach_the_period_do_not_cover_part_of_it():
    logs = {"get_history": router_history()}, {"get_history": dish_history([(LOSS, NOW - 2 * DAY, 5)], NOW - 8 * DAY)}
    first = render.history(app.look_back(*logs, NOW - 3 * DAY, NOW - DAY, NOW), NOW).splitlines()[0]
    assert "do not go back that far" in first and "only part" not in first


def test_days_before_the_dishs_log_show_no_count_of_dropouts():
    logs = {"get_history": router_history()}, {"get_history": dish_history(start=NOW - 2 * DAY)}
    table = render.history(app.look_back(*logs, NOW - 5 * DAY, NOW, NOW), NOW).split("By day")[1].splitlines()
    assert table[1].split()[-1] == "-" and table[5].split()[-1] == "0"


def test_raw_times_come_with_the_local_time_whichever_clock_they_use():
    from dishdoctor.values import GPS_TO_UNIX_S

    ns = [str(int(moment * 1e9)) for moment in (NOW - 600, NOW - 600 - GPS_TO_UNIX_S)]  # the event log, the outage list
    shown = app._readable({"outages": [{"startTimestampNs": value} for value in ns]}, NOW)
    assert [item["startsAtLocalTime"] for item in shown["outages"]] == ["17:50:00", "17:50:00"]
    assert app._readable({"startTimestampNs": "5"}, NOW) == {"startTimestampNs": "5"}


def test_trouble_while_the_pings_were_answered_is_not_called_unmeasured():
    old = [(LOSS, NOW - 2 * DAY + 900 * n, 5) for n in range(3)]
    text = past(72, [*old, (LOSS, NOW - 3600, 5)])
    assert "Also logged" in text and "nothing measured, including" not in text
    assert "nothing measured" not in text.splitlines()[0]


def test_joined_entries_are_not_added_up_as_time_in_trouble():
    old = [(LOSS, NOW - 2 * DAY + 3000 * n + gap, 5) for n in range(3) for gap in (0, 60)]
    text = past(72, old)
    assert "3 times" in text and "in all" not in text and "can include calm moments" in text


def test_when_every_unanswered_ping_was_a_single_one_it_says_all():
    text = past(1, lost=[(NOW - 3000, 1), (NOW - 2000, 1), (NOW - 1000, 1)])
    assert "All 3 of the router's unanswered pings" in text


def test_a_speed_limit_flag_is_not_given_a_reason():
    client = {
        "name": "phone",
        "iface": "RF_5GHZ",
        "signalStrength": -50,
        "snr": 40,
        "alerts": {"throughputLimited": True},
    }
    assert "does not say why" in render.wifi(wifi.devices([client]))


def test_a_dropout_without_a_logged_reason_says_so():
    """Seen on 30 December: of three dropouts only the longest had no reason, and it was given that of the next one."""
    dish = [("OUTAGE_NO_DOWNLINK", NOW - 6000, 0.4), ("OUTAGE_NO_PINGS", NOW - 2000, 1)]
    text = past(3, dish, lost=[(NOW - 4000, 8), (NOW - 2000, 1)])
    listed = next(line for line in text.splitlines() if "They began at" in line)
    assert "(8 s, the dish logged no reason)" in listed and listed.count("no reason") == 1
    assert "no reason (1)" in text and "something else" not in text
    assert "The longest lost 8 s, at 16:53:18." in text
    gone = {"get_history": router_history([(NOW - 4000, 8)])}, {}  # without the dish's log, nobody knows
    assert "no reason" not in render.history(app.look_back(*gone, NOW - 9000, NOW, NOW), NOW)


def test_heavy_data_loss_is_compared_with_the_pings():
    assert "18 s). The router's pings to Starlink kept getting replies" in past(6, [(LOSS, NOW - 3600, 18)])
    lossy = past(6, [(LOSS, NOW - 3600, 18)], lost=[(NOW - 3595, 1), (NOW - 3590, 1)])
    assert "18 s). 2 of the router's pings to Starlink got no reply meanwhile" in lossy
    assert "meanwhile" not in past(6, router=[("ROUTER_SOFTWARE_UPDATE", NOW - 3600, 5)])


def test_the_older_list_points_to_newer_events_of_the_same_kind():
    old = [(LOSS, NOW - 2 * DAY + 900 * n, 5) for n in range(9)]
    assert 'Newer ones are under "Also logged" below.' in past(72, [*old, (LOSS, NOW - 3600, 5)])
    assert "The latest 8 of these began at" in past(72, [*old, (LOSS, NOW - 3600, 5)])
    assert "Newer ones" not in past(72, old) and "The latest 8 began at" in past(72, old)


def test_an_outage_at_the_start_of_the_dishs_log_has_no_exact_length():
    start = NOW - 3 * DAY
    boot = [("OUTAGE_BOOTING", start, 41)]
    logs = {"get_history": router_history()}, {"get_history": dish_history(boot, start)}
    text = render.history(app.look_back(*logs, NOW - 5 * DAY, NOW, NOW), NOW)
    assert "Without internet: at least 41 s." in text and "The dish's log starts here" in text
    assert "at least 41 s without internet" in text.splitlines()[0]
    later = (
        {"get_history": router_history()},
        {"get_history": dish_history([("OUTAGE_BOOTING", start + 9000, 41)], start)},
    )
    assert "at least" not in render.history(app.look_back(*later, NOW - 5 * DAY, NOW, NOW), NOW)
    begin = NOW - 5000  # the pings go back further, so its real beginning is known
    seen = (
        {"get_history": router_history([(begin - 100, 141)])},
        {"get_history": dish_history([("OUTAGE_BOOTING", begin, 41)], begin)},
    )
    assert "at least" not in render.history(app.look_back(*seen, NOW - 9000, NOW, NOW), NOW)


def test_ipv6_trouble_is_left_out_of_the_count_and_that_is_said():
    old, new = [(LOSS, NOW - 2 * DAY + 900 * n, 5) for n in range(3)], ("ROUTER_POP_IPV6_PING_DROP", NOW - 3600, 16)
    text = past(72, old, router=[new])
    assert "logged 3 times" in text.splitlines()[0] and 'under "Also logged", apart from IPv6.' in text
    assert "apart from IPv6" not in past(72, old)


def test_idle_and_unknown_traffic_are_told_apart():
    idle = {"throughputMbpsLast15sAvg": -5.9e-05}
    client = {"name": "tv", "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40, "associatedTimeS": 900}
    row = render.wifi(wifi.devices([client | {"rxStats": idle, "txStats": idle}])).splitlines()[4]
    assert row.split()[6:8] == ["0.0", "0.0"], row
    assert render.wifi(wifi.devices([client])).splitlines()[4].split()[6:8] == ["-", "-"]


def test_a_missing_computer_is_named_before_the_table():
    client = {"name": "speaker", "iface": "RF_2GHZ", "signalStrength": -35, "snr": 59, "ipAddress": "192.168.1.9"}
    lines = render.wifi(wifi.devices([client], None, "192.168.86.30")).splitlines()
    assert "none of these devices is it" in lines[1] and "speaker" not in lines[1]


def test_the_map_of_the_sky_admits_that_it_has_no_directions(monkeypatch):
    monkeypatch.setattr(app, "_fetch", lambda *_: ({"dish_get_obstruction_map": {"snr": [1.0] * 900}}, "x:1", []))
    assert "no directions" in app.details("dish", "dish_get_obstruction_map")["note"]


def test_the_same_rules_reach_an_agent_that_never_opens_the_skill():
    from pathlib import Path

    skill = " ".join((Path(__file__).parents[1] / "skills/dishdoctor/SKILL.md").read_text().split())
    told = " ".join(server.INSTRUCTIONS.split())
    for rule in (
        "The logs cannot predict",
        "own kind of words",
        "Mobile data uses neither",
        "does not show whether Wi-Fi or Starlink is slow",
        "Do not write that calls, games or work suffered",
    ):
        assert rule in skill and rule in told, rule
