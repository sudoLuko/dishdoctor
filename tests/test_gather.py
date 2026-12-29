"""The measuring itself, with a pretend network. A mutation test showed that nothing else covers it."""

import asyncio
import socket
import struct
import threading
import time

import pytest
from conftest import NOW, dish_history, router_history

from dishdoctor import app, probe, server, timeline, wifi
from dishdoctor.client import ALLOWED, DeviceError
from dishdoctor.probe import Dns, Network, Ping, WifiReading
from dishdoctor.traffic import Traffic

ROUTER = {
    "get_status": {"alerts": {}, "id": "router"},
    "wifi_get_clients": {"clients": [{"name": "Laptop", "ipAddress": "192.168.1.20"}]},
    "get_history": {"router": "history"},
    "get_radio_stats": {"radioStats": [{"band": "RF_5GHZ"}]},
}
DISH = {
    "get_status": {"alerts": {}, "id": "dish"},
    "get_diagnostics": {"hardwareSelfTest": "PASSED"},
    "get_history": {"dish": "history"},
}


class World:
    """A pretend home network that records what was done to it."""

    def __init__(self, monkeypatch):
        self.devices = {"192.168.1.1:9000": ROUTER, "192.168.100.1:9200": DISH}
        self.network = Network("192.168.1.1", "en0", "192.168.1.20", wifi=True)
        self.pings, self.log, self.lose, self.hops = [], [], {}, 2
        world = self

        class Device:
            def __init__(self, role, target):
                self.role, self.target = role, target

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def get(self, request):
                assert request in ALLOWED[self.role]
                world.log.append(f"{self.role} {request}")
                if self.target not in world.devices:
                    raise DeviceError("unreachable", f"no answer from {self.target}")
                if request not in world.devices[self.target]:
                    raise DeviceError("unsupported", f"{request} is not supported")
                return world.devices[self.target][request]

        def ping(host, count, _interval):
            world.log.append("short ping" if count == app.EARLY_PINGS else "ping")
            world.pings.append(host)
            lost = world.lose.get(host, 0)
            if count == app.EARLY_PINGS and lost is not None:
                lost = min(lost, count)
            return None if lost is None else Ping(count, count - lost, [5.0] * (count - lost), [True] * count)

        def reading(_interface):
            world.log.append("wifi scan")
            return WifiReading(-50, -90)

        for name in ("DISHDOCTOR_ROUTER", "DISHDOCTOR_DISH"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setattr(app, "Device", Device)
        monkeypatch.setattr(probe, "network", lambda: world.network)
        monkeypatch.setattr(probe, "ping", ping)
        monkeypatch.setattr(probe, "ping_gateway", lambda ttl, count, _interval: Ping(count, count - ttl + 2))
        monkeypatch.setattr(probe, "find_gateway_ttl", lambda: world.log.append("ttl") or world.hops)
        monkeypatch.setattr(probe, "dns_system", lambda: Dns(True, 11))
        monkeypatch.setattr(probe, "dns_direct", lambda server: Dns(True, 22))
        monkeypatch.setattr(probe, "wifi_reading", reading)
        monkeypatch.setattr(app.traffic, "check", lambda: Traffic(True, True))


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch)


def test_everything_measured_arrives(world):
    e = app.gather()
    assert e.router == ROUTER["get_status"] and e.dish == DISH["get_status"]
    assert e.router_history == {"router": "history"} and e.dish_history == {"dish": "history"}
    assert e.dish_diagnostics == {"hardwareSelfTest": "PASSED"}
    assert e.clients == ROUTER["wifi_get_clients"]["clients"] and e.radios == [{"band": "RF_5GHZ"}]
    assert list(e.pings) == ["gateway", "dish", "starlink", "cloudflare", "google"]
    assert set(world.pings) == {"192.168.1.1", "192.168.100.1", "1.1.1.1", "8.8.8.8"} and world.log.count("ping") == 4
    assert {name: result.sent for name, result in e.early.items()} == dict.fromkeys(
        ("gateway", "dish", "cloudflare", "google"), app.EARLY_PINGS
    )
    assert (e.dns.ms, e.dns_direct.ms, e.traffic.works, e.wifi.signal_dbm) == (11, 22, True, -50)
    assert e.problems == []


def test_both_logs_are_read_right_after_the_pings_and_the_wifi_scan_is_last(world):
    app.gather()
    last_ping = len(world.log) - 1 - world.log[::-1].index("ping")
    after = [step for step in world.log[last_ping + 1 :] if step != "short ping"]
    assert sorted(after[:4]) == [f"{device} {what}" for device in DEVICES for what in ("get_history", "get_status")]
    assert after[4:] == ["wifi scan"]


DEVICES = ("dish", "router")


def answers_later(world, monkeypatch, replies):
    """From the first of the main pings on, the dish answers this."""
    real = probe.ping

    def ping(host, count, interval):
        if count != app.EARLY_PINGS:
            world.devices["192.168.100.1:9200"] = replies
        return real(host, count, interval)

    monkeypatch.setattr(probe, "ping", ping)


def test_a_dish_that_comes_back_is_asked_what_happened(world, monkeypatch):
    """Seen on a real recording: the dish restarted, answered pings again, and was never asked."""
    del world.devices["192.168.100.1:9200"]
    booting = DISH | {"get_status": {"outage": {"cause": "BOOTING"}}}
    answers_later(world, monkeypatch, booting)
    world.lose = {"192.168.100.1": 28}
    e = app.gather()
    assert e.dish == booting["get_status"] and e.dish_history and e.dish_diagnostics and not e.cut_off
    assert e.problems == ["The dish did not answer at first, but did later in the test"]


def test_what_the_dish_says_is_from_after_the_pings(world, monkeypatch):
    world.devices["192.168.100.1:9200"] = DISH | {"get_status": {"outage": {"cause": "NO_SATS"}}}
    answers_later(world, monkeypatch, DISH)
    assert app.gather().dish == DISH["get_status"]


def test_a_device_cut_off_during_the_test_keeps_its_older_log(world, monkeypatch):
    world.lose = {"1.1.1.1": 4, "8.8.8.8": 3}
    real, calls = app._both, []

    def both(*args):
        calls.append(args)
        return real(*args) if len(calls) < 3 else (({}, None, []), ({}, None, []))

    monkeypatch.setattr(app, "_both", both)
    e = app.gather()
    assert e.router_history and e.dish_history and e.dish and e.cut_off == ["router", "dish"]


def test_the_web_is_tried_again_even_if_it_worked_at_first(world, monkeypatch):
    world.lose = {"1.1.1.1": 4, "8.8.8.8": 3}
    answers = [Traffic(True, True), Traffic(False)]
    monkeypatch.setattr(app.traffic, "check", lambda: answers.pop(0))
    assert not app.gather().traffic.works


def test_a_slow_test_does_not_make_the_routers_clock_look_wrong(world, monkeypatch):
    """Seen on a real recording: the log was read first, and compared with the time 16 seconds later."""
    clock = {"now": NOW}
    monkeypatch.setattr(app.time, "time", lambda: clock["now"])

    def slow_ping(host, count, _interval):
        clock["now"] = NOW + 16
        return Ping(count, count, [5.0] * count, [True] * count)

    def slow_scan(_interface):
        clock["now"] += 12
        return WifiReading(-50, -90)

    class Live(dict):
        def __getitem__(self, name):
            return router_history(now=clock["now"]) if name == "get_history" else super().__getitem__(name)

    monkeypatch.setattr(probe, "ping", slow_ping)
    monkeypatch.setattr(probe, "wifi_reading", slow_scan)
    world.devices["192.168.1.1:9000"] = Live(ROUTER)
    e = app.gather()
    assert timeline.read_logs(e.router_history, None, e.now).corrections == []


def test_a_starlink_router_behind_another_router(world):
    world.network = Network("192.168.86.1", "en1", "192.168.86.30")
    e = app.gather()
    assert list(e.pings)[:3] == ["gateway", "starlink_router", "dish"] and e.router is not None
    assert {"192.168.86.1", "192.168.1.1"} <= set(world.pings) and "wifi scan" not in world.log


def test_unclear_loss_is_measured_twice(world):
    world.lose = {"1.1.1.1": 4, "8.8.8.8": 3}
    e = app.gather()
    assert {name: result.sent for name, result in e.pings.items()} == dict.fromkeys(e.pings, 80)
    assert e.pings["cloudflare"].received == 72


def test_what_met_a_short_gap_is_tried_again(world, monkeypatch):
    world.lose = {"1.1.1.1": 4, "8.8.8.8": 3}
    lookups = [Dns(False), Dns(True, 12)]
    monkeypatch.setattr(probe, "dns_system", lambda: lookups.pop(0))
    answers = [Traffic(False), Traffic(True, True)]
    monkeypatch.setattr(app.traffic, "check", lambda: answers.pop(0))
    e = app.gather()
    assert e.traffic.works and e.dns.ok and answers == lookups == []


def test_it_keeps_pinging_while_it_waits(world, monkeypatch):
    """Seen on a real network: questions hung for 10 s in a Wi-Fi stall, and no ping was sent in that time."""
    real, short = app._ping_all, []

    def ping_all(targets, hops, count):
        if count == app.EARLY_PINGS:
            short.append(sorted(targets))
        return real(targets, hops, count)

    def slow_lookup():
        while len(short) < 3:
            time.sleep(0.01)
        return Dns(True, 11)

    monkeypatch.setattr(app, "PING_INTERVAL_S", 0.001)
    monkeypatch.setattr(app, "_ping_all", ping_all)
    monkeypatch.setattr(probe, "dns_system", slow_lookup)
    e = app.gather()
    assert len(e.between) == len(short) - 1 >= 3  # two more during the lookup, and at least one after the main pings
    assert all(each == ["cloudflare", "dish", "gateway", "google"] for each in short)


def test_ping_that_gives_up_at_once_is_not_started_over_and_over(world, monkeypatch):
    monkeypatch.setattr(app, "PING_INTERVAL_S", 0.02)  # so a round is worth 0.24 s
    _, rounds = app._ping_meanwhile(lambda: time.sleep(0.6), {"gateway": "192.168.1.1"})
    assert 2 <= len(rounds) <= 4


def test_a_status_from_before_the_pings_is_marked(world, monkeypatch):
    assert app.gather().router_status_is_old is False
    real = app._fetch

    def fetch(role, targets, requests):
        replies, at, problems = real(role, targets, requests)
        if "get_history" in requests:
            replies.pop("get_status", None)
        return replies, at, problems

    monkeypatch.setattr(app, "_fetch", fetch)
    assert app.gather().router_status_is_old is True


def test_one_failed_lookup_is_checked_again(world, monkeypatch):
    lookups = [Dns(False), Dns(True, 12), Dns(True, 12)]
    monkeypatch.setattr(probe, "dns_system", lambda: lookups.pop(0))
    e = app.gather()
    assert e.dns.ok and e.pings["gateway"].sent == 80 and "failed at first" in e.problems[0]
    assert e.dns_failed_first and not app.gather().dns_failed_first


def test_missing_devices_are_reported(world):
    del world.devices["192.168.100.1:9200"]
    e = app.gather()
    assert e.dish is None and e.dish_history is None
    assert e.problems == ["no answer from 192.168.100.1:9200"]
    assert world.log.count("dish get_status") == 1 and "dish get_diagnostics" not in world.log


def test_one_unsupported_request_does_not_lose_the_rest(world):
    world.devices["192.168.1.1:9000"] = {name: ROUTER[name] for name in ("get_status", "get_history")}
    e = app.gather()
    assert e.router and e.router_history and e.clients == [] and len(e.problems) == 2


def test_a_ping_command_that_cannot_run_is_reported(world):
    world.lose = dict.fromkeys(("192.168.1.1", "192.168.100.1", "1.1.1.1", "8.8.8.8"))
    assert any("ping command" in text for text in app.gather().problems)


@pytest.mark.parametrize(("hops", "tailscale", "told"), [(None, True, True), (None, False, False), (2, True, False)])
def test_tailscale_on_linux_is_named_when_it_hides_starlinks_gateway(world, monkeypatch, hops, tailscale, told):
    world.hops = hops
    monkeypatch.setattr(probe, "tailscale_filters", lambda: tailscale)
    assert any("Tailscale" in text for text in app.gather().problems) is told


def test_no_gateway_search_through_a_vpn(world):
    world.network = Network(None, "utun4", vpn=True)
    e = app.gather()
    assert "ttl" not in world.log and "starlink" not in e.pings and "gateway" not in e.pings


def test_other_addresses_can_be_chosen(world, monkeypatch):
    monkeypatch.setenv("DISHDOCTOR_ROUTER", "10.0.0.9:9000")
    world.devices["10.0.0.9:9000"] = ROUTER
    assert app.router_targets("192.168.1.1") == ["10.0.0.9:9000"]
    assert "10.0.0.9" in [app._host(target) for target in app.router_targets(None)]


def test_history_window(world, monkeypatch):
    monkeypatch.setattr(app.time, "time", lambda: NOW)
    world.devices["192.168.1.1:9000"] = ROUTER | {"get_history": router_history()}
    world.devices["192.168.100.1:9200"] = DISH | {"get_history": dish_history()}
    report, _ = app.what_happened(hours=3)
    assert (report.start, report.end) == (NOW - 3 * 3600, NOW)
    report, _ = app.what_happened(around="13:00")
    assert report.end - report.start == 3600
    report, _ = app.what_happened(around="13:00", hours=4)  # was ignored, so an afternoon took five calls
    assert report.end - report.start == 4 * 3600
    report, _ = app.what_happened(around="18:00")  # half an hour after now does not exist yet
    assert (report.start, report.end) == (NOW - 1800, NOW)
    assert app.what_happened(hours=168)[0].start == NOW - 168 * 3600
    for hours in (0, -1, 169):
        with pytest.raises(ValueError):
            app.what_happened(hours=hours)
    with pytest.raises(ValueError, match="future"):
        app.what_happened(around="2026-01-15 19:00")


def test_history_with_nothing_to_read(world):
    world.devices = {}
    with pytest.raises(DeviceError):
        app.what_happened()
    with pytest.raises(DeviceError):
        app.wifi_devices()


def test_ping_table_hides_its_addresses(monkeypatch):
    reply = {"results": {"8.8.4.4": {"target": {"address": "8.8.4.4"}, "dropRate": 0.5}}}
    monkeypatch.setattr(app, "_fetch", lambda *_: ({"get_ping": reply}, "x:1", []))
    assert "8.8.4.4" not in str(app.details("router", "get_ping"))


def test_the_read_only_list_is_exactly_this():
    """Adding a request must be a deliberate act, so it has to be changed here too."""
    both = {"get_status", "get_device_info", "get_history", "get_diagnostics"}
    assert ALLOWED["dish"] == both | {"dish_get_config", "dish_get_obstruction_map"}
    assert ALLOWED["router"] == both | {"get_ping", "get_network_interfaces", "get_radio_stats", "wifi_get_clients"}
    assert set(ALLOWED) == {"dish", "router"}


def test_mcp_tools_say_they_are_read_only():
    tools = asyncio.run(server.server.list_tools())
    assert {tool.name for tool in tools} == {"diagnose", "what_happened", "wifi_devices", "details"}
    for tool in tools:
        assert tool.annotations.read_only_hint is True and tool.annotations.destructive_hint is False


def dns_reply(change):
    """Run a one-shot DNS server on this computer that answers with whatever `change` makes of the question."""
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_socket.bind(("127.0.0.1", 0))

    def answer():
        question, sender = server_socket.recvfrom(1500)
        server_socket.sendto(change(struct.unpack(">H", question[:2])[0]), sender)

    threading.Thread(target=answer, daemon=True).start()
    return server_socket


def header(ident, flags=0x8180, answers=1):
    return struct.pack(">HHHHHH", ident, flags, 1, answers, 0, 0)


@pytest.mark.parametrize(
    ("change", "works"),
    [
        (header, True),
        (lambda ident: header(ident ^ 1), False),
        (lambda ident: header(ident, flags=0x8182), False),
        (lambda ident: header(ident, answers=0), False),
        (lambda ident: header(ident)[:8], False),
    ],
)
def test_only_a_real_dns_answer_counts(monkeypatch, change, works):
    with dns_reply(change) as fake:
        real = socket.socket.connect
        monkeypatch.setattr(probe.socket.socket, "connect", lambda s, _address: real(s, fake.getsockname()))
        assert probe.dns_direct("192.0.2.1", timeout=1.0, tries=1).ok is works


def test_band_switches_are_counted_and_noted():
    def event(client, begin):
        return {"startTimestampNs": str(int(begin * 1e9)), "clientSwitchingBandMetadata": {"clientId": client}}

    history = {"eventLog": {"events": [event(7, NOW - n) for n in range(12)] + [event(8, NOW)]}}
    clients = [{"clientId": n, "name": f"d{n}", "iface": "RF_5GHZ", "signalStrength": -50, "snr": 40} for n in (7, 8)]
    found = {item.name: item for item in wifi.devices(clients, history)}
    assert (found["d7"].band_switches, found["d8"].band_switches) == (12, 1)
    assert "12 times" in found["d7"].notes[0] and found["d8"].notes == []


@pytest.mark.parametrize("path", ["alerts.hot.x", "uptime.x", "name.0"])
def test_a_path_past_a_plain_value_is_explained(monkeypatch, path):
    reply = {"alerts": {"hot": True}, "uptime": 5, "name": "abc"}
    monkeypatch.setattr(app, "_fetch", lambda *_: ({"get_status": reply}, "x:1", []))
    with pytest.raises(ValueError, match="Available: nothing"):
        app.details("dish", "get_status", path)


def test_an_address_without_a_port_gets_the_usual_one(monkeypatch):
    monkeypatch.setenv("DISHDOCTOR_DISH", "10.0.0.5")
    monkeypatch.setenv("DISHDOCTOR_ROUTER", "10.0.0.6")
    assert (app.dish_target(), app.router_targets(None)) == ("10.0.0.5:9200", ["10.0.0.6:9000"])
    monkeypatch.setenv("DISHDOCTOR_DISH", "10.0.0.5:abc")
    with pytest.raises(ValueError, match="DISHDOCTOR_DISH"):
        app.dish_target()


def test_a_cancelled_call_does_not_let_another_overlap():
    running, most = [], []

    def work():
        running.append(1)
        most.append(len(running))
        time.sleep(0.15)
        running.pop()
        return "done"

    async def scenario():
        first = asyncio.create_task(server._answer(work))
        await asyncio.sleep(0.05)
        first.cancel()
        return await server._answer(work)

    assert asyncio.run(scenario()) == "done" and max(most) == 1
