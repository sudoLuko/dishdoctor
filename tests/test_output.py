"""Privacy, parsing, and the terminal and agent layers."""

import asyncio
import json
import subprocess
import sys

import pytest
from conftest import NOW, router_history

from dishdoctor import app, cli, probe, redact, render, server, timeline, wifi
from dishdoctor.client import ALLOWED, DeviceError

SECRETS = {"id": "ut01000000-00000000-00abcdef", "passphrase": "hunter2hunter2", "macWan": "aa:bb:cc:dd:ee:01"}


MAC_PING = """PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=23.547 ms
Request timeout for icmp_seq 1
64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=30.100 ms

--- 1.1.1.1 ping statistics ---
3 packets transmitted, 2 packets received, 33.3% packet loss
"""
LINUX_PING = """PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.
64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=23.5 ms

--- 1.1.1.1 ping statistics ---
2 packets transmitted, 1 received, 50% packet loss, time 1001ms
"""
MAC_EXPIRED = """92 bytes from 100.64.0.1: Time to live exceeded
Vr HL TOS  Len   ID Flg  off TTL Pro  cks      Src      Dst
92 bytes from 100.64.0.1: Time to live exceeded
2 packets transmitted, 0 packets received, 100.0% packet loss
"""
LINUX_EXPIRED = """From 100.64.0.1 icmp_seq=1 Time to live exceeded
From 100.64.0.1 icmp_seq=2 Time to live exceeded
2 packets transmitted, 0 received, +2 errors, 100% packet loss, time 1001ms
"""


def test_ping_output():
    result = probe.parse_ping(MAC_PING, 3)
    assert (result.sent, result.received, result.times_ms) == (3, 2, [23.547, 30.1])
    assert probe.parse_ping(LINUX_PING, 2).loss == 0.5
    assert probe.parse_ping("", 20).loss == 1.0
    assert probe.parse_ping("ping: cannot resolve", 20).median is None


@pytest.mark.parametrize("output", [MAC_EXPIRED, LINUX_EXPIRED])
def test_starlink_gateway_replies(output):
    result = probe.parse_expired(output, 2)
    assert result.loss == 0.0
    other = probe.parse_expired(output.replace("100.64.0.1", "10.0.0.1"), 2)
    assert other.loss == 1.0


def test_wifi_ratings():
    assert [wifi.rate(*pair) for pair in ((-50, 40), (-65, 30), (-72, 25), (-50, 8), (-94, None), (None, None))] == [
        "good", "fair", "weak", "poor", "poor", "unknown",
    ]  # fmt: skip


def test_wifi_list_is_worst_first_and_skips_the_router():
    clients = [
        {"role": "CONTROLLER", "name": "router"},
        {
            "clientId": 1,
            "name": "Laptop",
            "iface": "RF_5GHZ",
            "signalStrength": -50,
            "snr": 40,
            "ipAddress": "192.168.1.2",
        },
        {"clientId": 2, "iface": "RF_2GHZ", "signalStrength": -85, "snr": 5, "ipAddress": "192.168.1.3"},
        {"clientId": 3, "name": "Printer", "iface": "ETH"},
    ]
    listed = wifi.devices(clients, None, "192.168.1.2")
    assert [item.name for item in listed] == ["unnamed", "Laptop", "Printer"]
    assert listed[1].this_computer
    assert "1 of 2 Wi-Fi devices" in render.wifi(listed)


def test_details_hides_and_shortens(monkeypatch):
    reply = {"a": {"b": [SECRETS]}, "samples": list(range(900)), "gaps": ["NaN"] * 50 + [1.0] * 50}
    monkeypatch.setattr(app, "_fetch", lambda *_: ({"get_status": reply}, "x:1", []))
    shown = app.details("dish", "get_status")
    assert shown["samples"] == {"summary_of_list": {"count": 900, "min": 0, "median": 449.5, "max": 899}, "missing": 0}
    assert shown["gaps"]["missing"] == 50
    assert app.details("dish", "get_status", "a.b.0.passphrase") == redact.HIDDEN
    records = {"clients": [{"n": n} for n in range(20)]}
    assert app._shorten(records, 25, 3)["clients"][-1] == "... 17 more. For all, use path 'clients.0-19'"
    with pytest.raises(ValueError, match="Available: a, samples, gaps"):
        app.details("dish", "get_status", "nope")
    for device, request in (("dish", "reboot"), ("router", "dish_stow"), ("toaster", "get_status")):
        with pytest.raises(ValueError):
            app.details(device, request)


def test_router_behind_another_router(monkeypatch):
    monkeypatch.delenv("DISHDOCTOR_ROUTER", raising=False)
    assert app.router_targets("192.168.86.1") == ["192.168.86.1:9000", "192.168.1.1:9000"]
    assert app.router_targets("192.168.1.1") == ["192.168.1.1:9000"]
    monkeypatch.setenv("DISHDOCTOR_ROUTER", "10.0.0.1:9000")
    assert app.router_targets("192.168.1.1") == ["10.0.0.1:9000"]


def test_command_line(monkeypatch, capsys):
    from dishdoctor.timeline import read_logs, report

    result = report(read_logs(router_history(), None, NOW), NOW - 3600, NOW)
    monkeypatch.setattr(app, "what_happened", lambda around, hours: (result, NOW))
    assert cli.main(["what-happened", "--hours", "1"]) == 0
    assert "No outage recorded" in capsys.readouterr().out
    assert cli.main(["what-happened", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["incidents"] == []

    def unreachable():
        raise DeviceError("unreachable", "no answer")

    monkeypatch.setattr(app, "wifi_devices", unreachable)
    assert cli.main(["wifi-devices"]) == 1
    assert "no answer" in capsys.readouterr().err


def test_agent_tools_are_the_four_read_only_ones():
    tools = asyncio.run(server.server.list_tools())
    assert sorted(tool.name for tool in tools) == ["details", "diagnose", "what_happened", "wifi_devices"]
    for tool in tools:
        assert tool.annotations.read_only_hint and not tool.annotations.destructive_hint
    described = json.dumps(next(tool.input_schema for tool in tools if tool.name == "details"))
    assert all(name in described for names in ALLOWED.values() for name in names)


def test_agent_gets_a_plain_message_when_a_tool_fails(monkeypatch):
    def unreachable():
        raise DeviceError("unreachable", "no answer from the router")

    monkeypatch.setattr(app, "wifi_devices", unreachable)
    assert asyncio.run(server.wifi_devices()) == "Could not answer: no answer from the router"


def test_stuck_name_lookup_does_not_block_exit():
    script = (
        "import socket, time\n"
        "from dishdoctor import probe\n"
        "socket.getaddrinfo = lambda *_: time.sleep(30)\n"
        "print(probe.dns_system(timeout=0.2).ok)\n"
    )
    done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10, check=True)
    assert done.stdout.strip() == "False"


def test_download_is_what_the_device_receives():
    client = {"clientId": 1, "name": "Laptop", "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40}
    client |= {"rxStats": {"rateMbpsLast15s": 800}, "txStats": {"rateMbpsLast15s": 90}}
    device = wifi.devices([client])[0]
    assert (device.link_down_mbps, device.link_up_mbps) == (800, 90)


def test_history_json_carries_the_answer(monkeypatch, capsys):
    logs = timeline.read_logs(router_history(lost=[(NOW - 600, 600)]), None, NOW)
    monkeypatch.setattr(app, "what_happened", lambda *_: (timeline.report(logs, NOW - 3600, NOW), NOW))
    assert cli.main(["what-happened", "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["headline"].startswith("STILL DOWN") and shown["down_now"] is True
    assert shown["incidents"][0]["start"] == "2026-01-15T17:49:58+00:00"


def test_interrupting_is_quiet(monkeypatch, capsys):
    def interrupted():
        raise KeyboardInterrupt

    monkeypatch.setattr(app, "diagnose", interrupted)
    assert cli.main(["diagnose"]) == 130
    assert "Traceback" not in capsys.readouterr().err


def test_a_closed_pipe_is_quiet():
    script = "from dishdoctor import app, cli; app.details = lambda *_: ['x' * 99] * 9999; "
    script += "cli.main(['details', 'dish', 'get_status'])"
    done = subprocess.run(["sh", "-c", f'"{sys.executable}" -c "{script}" | head -1'], capture_output=True, text=True)
    assert "Traceback" not in done.stderr and "BrokenPipe" not in done.stderr


def test_the_server_explains_itself_to_a_person(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    assert cli.main(["mcp"]) == 2 and "AI agent" in capsys.readouterr().err


def _switching(times, hours):
    log = router_history(events=[("CLIENT_SWITCHING_BAND", NOW - hours * 3600 + n, 0) for n in range(times)])
    for event in log["eventLog"]["events"]:
        event["clientSwitchingBandMetadata"] = {"clientId": 7}
    client = {"clientId": 7, "name": "Phone", "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40}
    return render.wifi(wifi.devices([client], log))


def test_band_changes_come_with_a_period_and_few_are_no_warning():
    assert "changed Wi-Fi band 30 times in the last 10.0 h" in _switching(30, 10)
    assert "stutter" not in _switching(30, 48)


def test_old_band_changes_do_not_hide_a_bad_hour():
    late = [("CLIENT_SWITCHING_BAND", NOW - 3000 + n, 0) for n in range(300)]
    for early in (NOW - 14 * 86_400, 1000.0):  # the second is a router whose clock was not set yet
        log = router_history(events=[("CLIENT_SWITCHING_BAND", early, 0), *late])
        for event in log["eventLog"]["events"]:
            event["clientSwitchingBandMetadata"] = {"clientId": 7}
        text = render.wifi(wifi.devices([{"clientId": 7, "iface": "RF_5GHZ"}], log))
        assert "changed Wi-Fi band 300 times in the last 24.0 h" in text


def test_both_times_show_their_zone_when_the_clocks_change(monkeypatch):
    import time
    from datetime import datetime

    from dishdoctor.values import period

    monkeypatch.setenv("TZ", "America/Los_Angeles")
    time.tzset()
    try:
        start = datetime(2026, 10, 31, 23).timestamp()
        first, second = start + 2.5 * 3600, start + 3.5 * 3600
        assert period(start, first, second) == "Oct 31 23:00:00 PDT to Nov 01 01:30:00 PDT"
        assert period(start, second, second) == "Oct 31 23:00:00 PDT to Nov 01 01:30:00 PST"
        assert period(second, second + 60, second + 90) == "01:30:00 to 01:31:00"
    finally:
        monkeypatch.undo()
        time.tzset()


def test_a_healthy_answer_says_what_else_was_tested():
    from test_diagnose import evidence

    from dishdoctor.diagnose import judge
    from dishdoctor.probe import Dns
    from dishdoctor.traffic import Traffic

    text = render.diagnosis(judge(evidence(traffic=Traffic(True, True, sign_in_page=False))))
    assert "Also tested and fine: website name lookup (DNS), a secure web connection, no sign-in page" in text
    slow = render.diagnosis(judge(evidence(dns=Dns(True, 1800), traffic=Traffic(True, True))))
    assert "Also tested and fine: a secure web connection" in slow
    assert "Also tested" not in render.diagnosis(judge(evidence(dns=Dns(False))))


def test_history_names_the_cause_of_brief_dropouts_and_a_restriction():
    from conftest import dish_history

    events = [("OUTAGE_OBSTRUCTED", NOW - 3000 + 600 * n, 3) for n in range(4)]
    dish = {"get_history": dish_history(events), "get_status": {"disablementCode": "NO_ACTIVE_ACCOUNT"}}
    router = {"get_history": router_history()}
    text = render.history(app.look_back(router, dish, NOW - 3600, NOW, NOW), NOW)
    assert "Also 4 brief dropouts" in text and "something blocking the dish's view of the sky (4). A blocked" in text
    assert "Starlink restricts this dish now: there is no active Starlink account" in text
    dish["get_history"] = dish_history()
    assert "suspect Wi-Fi" not in render.history(app.look_back(router, dish, NOW - 3600, NOW, NOW), NOW)
    dish["get_status"]["disablementCode"] = "OKAY"
    assert "restricts" not in render.history(app.look_back(router, dish, NOW - 3600, NOW, NOW), NOW)


def test_a_period_that_began_yesterday_dates_both_ends_and_gives_its_length():
    from dishdoctor.values import clock

    now = NOW - NOW % 86_400 + 86_400 * 2 + 3600
    text = render.history(app.look_back({"get_history": router_history()}, {}, now - 86_400, now, now), now)
    assert f"{clock(now - 86_400)} to {clock(now)}" in text
    assert "The period is 24.0 h. Times are local (UTC" in text


def test_history_marks_this_computer():
    clients = [{"clientId": 7, "name": "Mac", "ipAddress": "192.168.1.9"}, {"clientId": 8, "ipAddress": "192.168.1.8"}]
    named = wifi.names(clients, "192.168.1.9")
    assert named["7"].endswith("(this computer)") and "this computer" not in named["8"]


def test_agents_are_given_the_name_of_their_own_tool(monkeypatch):
    from test_diagnose import evidence

    from dishdoctor.diagnose import judge

    monkeypatch.setattr(app, "diagnose", lambda: judge(evidence()))
    text = asyncio.run(server.diagnose())
    assert "`what_happened`" in text and "what-happened" not in text


def test_the_dish_is_only_called_fine_when_it_says_so():
    from test_diagnose import evidence

    from dishdoctor.diagnose import judge

    words = "the dish reports no alerts and no restriction"
    assert words in render.diagnosis(judge(evidence(dish={"disablementCode": "OKAY", "alerts": {}})))
    limited = {"disablementCode": "OKAY", "dlBandwidthRestrictedReason": "OVERAGE_LIMIT"}
    for dish in ({"disablementCode": "OKAY", "alerts": {"motorsStuck": True}}, {"alerts": {}}, None, limited):
        assert words not in render.diagnosis(judge(evidence(dish=dish)))


def test_a_present_outage_is_not_called_an_earlier_problem():
    from test_diagnose import PAST_DISH, evidence

    from dishdoctor.diagnose import judge
    from dishdoctor.probe import Dns
    from dishdoctor.traffic import Traffic

    log = router_history(lost=[(NOW - 2400, 2400)])
    down = {"pings": PAST_DISH, "dns": Dns(False), "dns_direct": Dns(False), "traffic": Traffic(False, False)}
    blocked = {"alerts": {}, "disablementCode": "NO_ACTIVE_ACCOUNT"}
    text = render.diagnosis(judge(evidence(router_history=log, dish=blocked, **down)))
    assert "has been failing since" in text and "Problem in the last hour" not in text and "network." not in text
    assert "has been failing since" in render.diagnosis(judge(evidence(router_history=log, **down)))
    back = render.diagnosis(judge(evidence(router_history=log)))
    assert back.startswith("OK") and "Problem in the last hour" in back and "has been failing" not in back


def history_text(lost, events=(), hours=2):
    from conftest import dish_history

    replies = {"get_history": router_history(lost=lost)}, {"get_history": dish_history(list(events))}
    return render.history(app.look_back(*replies, NOW - 3600 * hours, NOW, NOW), NOW)


def test_brief_dropouts_have_times_so_that_they_can_be_compared_with_a_broken_call():
    from dishdoctor.values import clock

    text = history_text([(NOW - 5000, 9), (NOW - 3000, 6)])
    listed = next(line for line in text.splitlines() if "They began at" in line)
    assert all(f"({n} s, the dish logged no reason)" in listed for n in (9, 6)) and listed.count("(") == 2
    assert clock(NOW - 5000, NOW)[:4] in listed  # the two logs may differ by a second or two
    assert "They began at" in history_text([(NOW - 5000, 9)])  # one alone too


def test_many_brief_dropouts_show_only_the_longest():
    text = history_text([], [("OUTAGE_NO_DOWNLINK", NOW - 6000 + 300 * n, 1 + n % 4) for n in range(20)])
    listed = next(line for line in text.splitlines() if "8 longest" in line)
    assert (
        "The 8 longest" in listed
        and listed.count(" s, no signal") == 8
        and "(4 s, " in listed
        and "(1 s, " not in listed
    )
    assert "Ask about a shorter period" in listed


def test_two_close_outages_say_that_the_internet_was_back_in_between():
    text = history_text([(NOW - 5000, 120), (NOW - 4820, 120)])
    assert text.startswith("1 problem") and text.count("In between, the internet was back:") == 1
    assert "In between" not in history_text([(NOW - 5000, 300)])
    assert "In between" not in history_text([(NOW - 5000, 120), (NOW - 4875, 120)])  # back for only 5 s
    many = history_text([(NOW - 5000 + 60 * n, 20) for n in range(12)])
    assert "came and went" in many and "In between, the internet was back 11 times." in many


def test_a_period_that_cuts_an_incident_still_says_that_it_was_not_solid():
    from conftest import dish_history

    replies = {"get_history": router_history(lost=[(NOW - 5000 + 60 * n, 20) for n in range(6)])}, dish_history()
    text = render.history(app.look_back(replies[0], {"get_history": replies[1]}, NOW - 4900, NOW, NOW), NOW)
    assert "in this period" in text and "the internet was back 5 times" in text


def test_blank_readings_are_not_called_working_internet():
    history = router_history(lost=[(NOW - 5000, 120), (NOW - 4820, 120)])
    size = len(history["pingDropRate"])
    for age in range(4820, 4880):
        history["pingDropRate"][(int(history["current"]) - 1 - age) % size] = "NaN"
    text = render.history(app.look_back({"get_history": history}, {}, NOW - 7200, NOW, NOW), NOW)
    assert "In between" not in text


def test_repeated_outages_each_have_a_time():
    begins = [NOW - 6000 + 1500 * n for n in range(3)]
    text = history_text([(begin, 60) for begin in begins], [("OUTAGE_NO_DOWNLINK", begin, 60) for begin in begins])
    listed = next(line for line in text.splitlines() if "They began at" in line)
    assert "3 times:" in text and listed.count("(60 s)") + listed.count("(61 s)") + listed.count("(62 s)") == 3


def test_download_and_upload_are_shown_apart():
    client = {"clientId": 1, "name": "Mac", "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40}
    client |= {"rxStats": {"throughputMbpsLast15sAvg": 0.6}, "txStats": {"throughputMbpsLast15sAvg": 19.5}}
    head, row = (line for line in render.wifi(wifi.devices([client])).splitlines() if "Band" in line or '"Mac"' in line)
    assert row[: head.index("Down now") + 8].endswith("0.6") and row[: head.index("Up now") + 6].endswith("19.5")


def test_of_equal_dropouts_the_latest_have_times():
    from dishdoctor.values import clock

    text = history_text([], [("OUTAGE_NO_DOWNLINK", NOW - 6000 + 300 * n, 1) for n in range(20)])
    listed = next(line for line in text.splitlines() if "8 longest" in line)
    assert clock(NOW - 300, NOW) in listed and clock(NOW - 6000, NOW) not in listed


def test_the_length_of_a_dropout_never_contradicts_the_total():
    text = history_text([], [("OUTAGE_NO_DOWNLINK", NOW - 6000 + 900 * n, 0.2) for n in range(5)])
    assert "5 brief dropouts, 1 s in total" in text and text.count("(under 1 s, ") == 5 and "(1 s, " not in text
    text = history_text([], [("OUTAGE_NO_DOWNLINK", NOW - 6000 + 1500 * n, 30) for n in range(3)])
    assert "0 s in all" in text and "They began at" in text and "(1 s)" not in text and "under 1 s" not in text


def test_off_on_purpose_in_the_middle_is_not_working_internet():
    lost = [(NOW - 5000, 60), (NOW - 4920, 60), (NOW - 4840, 60)]
    text = history_text(lost, [("OUTAGE_STOWED", NOW - 4920, 60)])
    back = next((line for line in text.splitlines() if "In between" in line), "")
    assert "stowed" in text and back.count(" to ") == 2  # 20 s before it and 20 s after it, never one period across it


def test_many_returns_are_counted_when_the_summary_does_not_tell():
    text = history_text([(NOW - 5000 + 120 * n, 100) for n in range(5)])
    assert "came and went" not in text and "In between, the internet was back 4 times." in text


def test_repeated_outages_that_were_not_solid_say_so():
    begins = [NOW - 6600 + 2100 * n for n in range(3)]
    pieces = [(begin + shift, 60) for begin in begins for shift in (0, 150)]
    text = history_text(pieces, [("OUTAGE_NO_DOWNLINK", begin, length) for begin, length in pieces])
    assert "3 times:" in text and "Not all were solid" in text
    solid = [(begin, 60) for begin in begins]
    assert "Not all" not in history_text(solid, [("OUTAGE_NO_DOWNLINK", begin, 60) for begin, _ in solid])
