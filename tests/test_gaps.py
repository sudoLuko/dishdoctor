"""Behaviour that deliberately broken code once got past the other tests."""

import socket
import ssl
from contextlib import nullcontext
from datetime import datetime
from types import SimpleNamespace

import grpc
import pytest
from conftest import NOW, dish_history, router_history
from test_diagnose import evidence

from dishdoctor import client, diagnose, redact, render, timeline, traffic
from dishdoctor.blame import Blame, single_gap, weigh
from dishdoctor.diagnose import judge
from dishdoctor.probe import Ping
from dishdoctor.timeline import Event, Logs, parse_moment, read_logs, report
from dishdoctor.traffic import Traffic


def test_a_fault_is_never_printed_as_ok():
    assert render.diagnosis(judge(evidence())).startswith("OK: ")
    broken = judge(evidence(pings={"cloudflare": Ping(20, 0), "google": Ping(20, 0)}))
    assert render.diagnosis(broken).startswith("FAULT: ")


def test_nothing_tested_is_not_reported_as_working():
    result = judge(evidence(pings={"cloudflare": None, "google": None}))
    assert (result.ok, result.area, result.confidence) == (False, "unknown", "low")
    assert result.findings[0].level == "fault"


class Fake:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def close(self):
        return None


@pytest.mark.parametrize(
    ("roots", "real", "verified", "works"), [(9, True, True, True), (9, False, False, False), (0, False, None, True)]
)
def test_an_impostor_site_is_noticed(monkeypatch, roots, real, verified, works):
    class Context:
        verify_mode = ssl.CERT_REQUIRED

        def cert_store_stats(self):
            return {"x509_ca": roots}

        def wrap_socket(self, _raw, server_hostname=None):
            assert server_hostname in ("one.one.one.one", "dns.google")
            if not real and self.verify_mode == ssl.CERT_REQUIRED:
                raise ssl.SSLCertVerificationError("self-signed")
            return Fake()

    monkeypatch.setattr(ssl, "create_default_context", Context)

    def connect(target, timeout):
        assert target[0] in ("1.1.1.1", "8.8.8.8") and target[1] == 443 and timeout == 1
        return Fake()

    monkeypatch.setattr(socket, "create_connection", connect)
    monkeypatch.setattr(traffic, "has_ipv6", lambda: False)
    monkeypatch.setattr(traffic, "_signed_out", lambda _: False)
    result = traffic.check(limit=1)
    assert (result.opened, result.verified, result.works) == (True, verified, works)


@pytest.mark.parametrize("roots", [9, 0])
def test_a_port_that_opens_without_a_handshake_is_not_a_working_site(monkeypatch, roots):
    class Context:
        def cert_store_stats(self):
            return {"x509_ca": roots}

        def wrap_socket(self, _raw, server_hostname=None):
            raise TimeoutError

    monkeypatch.setattr(ssl, "create_default_context", Context)
    monkeypatch.setattr(socket, "create_connection", lambda _target, timeout: Fake())
    monkeypatch.setattr(traffic, "has_ipv6", lambda: False)
    monkeypatch.setattr(traffic, "_signed_out", lambda _: None)
    assert not traffic.check(limit=1).opened


@pytest.mark.parametrize("address", ["8.8.255.1", "203.0.113.255", "255.1.2.3"])
def test_public_addresses_containing_255_are_hidden(address):
    assert redact.text(f"at {address} now") == f"at {redact.HIDDEN} now"
    assert redact.text("build 999.1.2.3") == "build 999.1.2.3"  # not an address, and must not crash


@pytest.mark.parametrize("escaped", ["aa%3Abb%3Acc%3Add%3Aee%3Aff", "8%2E8%2E4%2E4"])
def test_percent_escaped_identifiers_are_hidden(escaped):
    assert redact.text(f"peer {escaped} gone") == f"peer {redact.HIDDEN} gone"


@pytest.mark.parametrize(
    "code",
    [0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0, 0xFE00, 0xFE0F, 0xE0100, 0xE01EF,
     0xE000, 0x0378, 0xD800],
)  # fmt: skip
def test_no_invisible_character_gets_through(code):
    assert redact.text(f"a{chr(code)}b") == "ab"


def gap(*lost):
    return Ping(40, 40 - len(lost), [5.0] * (40 - len(lost)), answered=[n not in lost for n in range(40)])


def test_only_one_short_gap_counts_as_normal():
    assert single_gap([("gateway", gap(3, 4, 5)), ("dish", gap(3, 4, 5))], 0.2) == pytest.approx(0.6)
    assert single_gap([("gateway", gap(2, 3, 4)), ("dish", gap(30, 31, 32))], 0.2) is None  # two separate gaps
    assert single_gap([("gateway", gap(*range(5, 14)))], 0.2) == pytest.approx(1.8)  # under 2.5 s
    assert single_gap([("gateway", gap(*range(5, 20)))], 0.2) is None  # 3 s is too long
    assert single_gap([("gateway", gap(10, 11, 12)), ("dish", gap(30, 31))], 0.2) is None  # the second step counts too


@pytest.mark.parametrize(("lost", "low", "high"), [(12, 0.2, 0.4), (20, 0.4, 0.65)])
def test_the_amount_of_loss_is_not_overstated(lost, low, high):
    result = Ping(40, 40 - lost)
    blame = weigh([(name, result) for name in ("gateway", "dish", "internet")])
    assert blame.step == "gateway" and low <= blame.loss <= high


def test_a_dish_log_that_starts_late_does_not_blame_starlink():
    begin = NOW - 5000
    router = router_history(lost=[(begin, 120)])
    logs = read_logs(router, dish_history(start=begin + 300), NOW)
    item = report(logs, NOW - 43200, NOW).incidents[0]
    assert (item.side, item.confidence) == ("unknown", "low")


def test_the_dish_is_asked_directly_and_never_waited_on_forever(monkeypatch):
    seen = {}

    class Message:
        def __getattr__(self, _):
            return self

        def SetInParent(self):
            return None

    class Stub:
        def __init__(self, _channel):
            return None

        def Handle(self, _message, timeout=None):
            seen["timeout"] = timeout
            raise grpc.RpcError()

    class Reflection:
        def load_protocols(self, *_, **__):
            return None

        def message_class(self, _):
            return Message

        def service_stub_class(self, _):
            return Stub

    class Ready:
        def result(self, timeout):
            seen["ready"] = timeout

    def channel(_target, options=()):
        seen["options"] = dict(options)
        return Fake()

    monkeypatch.setattr(socket, "create_connection", lambda *_, **__: Fake())
    monkeypatch.setattr(grpc, "insecure_channel", channel)
    monkeypatch.setattr(grpc, "channel_ready_future", lambda _: Ready())
    monkeypatch.setattr(client.reflector, "GrpcReflectionClient", Reflection)
    with pytest.raises(client.DeviceError):
        client.Device("dish", "192.168.100.1:9200").get("get_status")
    assert seen["options"]["grpc.enable_http_proxy"] == 0
    assert seen["timeout"] == 6.0 and seen["ready"] == 3.0


@pytest.mark.parametrize(("loss", "words"), [(0.2, "About 20%"), (0.95, "Nothing gets")])
def test_how_much_is_lost_is_worded_truthfully(loss, words):
    assert diagnose._loss_fault(evidence(), Blame("gateway", 0.99, loss))[1].detail.startswith(words)


@pytest.mark.parametrize(("second", "words"), [(None, "router."), ("dish", "router, then between")])
def test_an_unclear_place_names_what_it_can(second, words):
    assert words in diagnose._loss_fault(evidence(), Blame("gateway", 0.5, 0.2, second))[1].detail


def test_an_impostor_verdict_has_a_confidence():
    result = judge(evidence(traffic=Traffic(True, False)))
    assert (result.area, result.confidence) == ("intercepted", "medium")


def test_a_hot_dish_says_so():
    dish = {"disablementCode": "OKAY", "outage": {"cause": "THERMAL_SHUTDOWN"}}
    result = judge(evidence(dish=dish, pings={"cloudflare": Ping(20, 0), "google": Ping(20, 0)}))
    assert (result.area, result.confidence) == ("dish", "high") and "too hot" in result.headline


@pytest.mark.parametrize(("now", "words"), [(True, "right now"), (False, "part of the time")])
def test_blocked_now_is_told_from_blocked_sometimes(now, words):
    dish = {"obstructionStats": {"currentlyObstructed": now, "fractionObstructed": 0.1}}
    assert any(words in item.title for item in judge(evidence(dish=dish)).findings)


def test_ping_times_are_shown_and_the_dish_counts_as_reached():
    assert judge(evidence()).hops[0].median_ms == 5.0
    logs = {"router_history": router_history(), "dish_history": dish_history()}
    assert diagnose._reached(evidence(**logs)) == "dish"
    assert diagnose._reached(evidence(**logs | {"dish_history": None})) == "gateway"  # it was cut off since


def test_a_cable_that_dies_during_the_test_is_not_a_satellite_fault():
    """The dish answered before the pings and not after them. This was blamed on the satellite link."""
    gone = {name: Ping(80, 4) for name in ("dish", "starlink", "cloudflare", "google")}
    result = judge(evidence(pings=gone | {"gateway": Ping(80, 80, [5.0] * 80)}, router_history=router_history()))
    assert (result.ok, result.area) == (False, "dish_link")


def test_a_very_slow_connection_is_not_called_unclear_loss():
    far = Ping(80, 77, [1200.0] * 77)
    few = {"gateway": Ping(80, 79, [5.0] * 79), "dish": Ping(80, 78, [5.0] * 78), "starlink": Ping(80, 77)}
    result = judge(evidence(pings=few | {"cloudflare": far, "google": far}))
    assert not result.ok and result.area in ("busy", "satellite", "internet") and "slow" in result.headline


def test_connections_that_open_but_never_become_secure_do_not_work(monkeypatch):
    def cut_off(*_args, **_kwargs):
        raise ssl.SSLEOFError("cut off during the handshake")

    context = SimpleNamespace(cert_store_stats=lambda: {"x509_ca": 9}, wrap_socket=cut_off)
    monkeypatch.setattr(traffic.ssl, "create_default_context", lambda: context)
    monkeypatch.setattr(traffic.socket, "create_connection", lambda *_args, **_kwargs: nullcontext())
    monkeypatch.setattr(traffic, "has_ipv6", lambda: False)
    monkeypatch.setattr(traffic, "_signed_out", lambda _limit: False)
    found = traffic.check(1)
    assert not found.works
    result = judge(evidence(traffic=found))
    assert not result.ok and "web connections do not" in result.headline


def test_without_pings_the_logged_events_are_what_was_lost():
    events = [("OUTAGE_NO_SATS", NOW - 5000, 10), ("OUTAGE_NO_SATS", NOW - 4940, 10)]
    logs = read_logs(None, dish_history(events=events), NOW)
    start, end = NOW - 5000, NOW - 4930
    assert timeline._explain(start, end, logs.events, logs)[3] == "high"


def test_a_cause_covering_part_of_the_loss_is_less_certain():
    router = router_history(lost=[(NOW - 5000, 200)])
    logs = read_logs(router, dish_history(events=[("OUTAGE_NO_SATS", NOW - 5000, 80)]), NOW)
    item = report(logs, NOW - 43200, NOW).incidents[0]
    assert (item.side, item.confidence) == ("satellite", "medium")


def test_time_since_the_restart():
    logs = Logs(NOW, events=[Event(NOW - 900, NOW - 800, "dish", "BOOTING")])
    assert any("10 min" in note for note in timeline._satellite_notes(NOW - 300, [], logs))


def test_logged_trouble_after_an_outage_is_still_listed():
    router = router_history(lost=[(NOW - 9000, 100)], events=[("HIGH_DOWNLINK_PACKET_LOSS", NOW - 2000, 60)])
    text = render.history(report(read_logs(router, dish_history(), NOW), NOW - 43200, NOW), NOW)
    assert timeline.Event(0, 0, "router", "HIGH_DOWNLINK_PACKET_LOSS").plain in text


def test_a_wifi_band_change_is_not_an_outage():
    logs = read_logs(None, dish_history(events=[("CLIENT_SWITCHING_BAND", NOW - 2000, 60)]), NOW)
    assert report(logs, NOW - 43200, NOW).incidents == []


def test_still_down_after_an_earlier_stretch():
    router = router_history(lost=[(NOW - 120, 40), (NOW - 60, 60)])
    logs = read_logs(router, dish_history(), NOW)
    assert report(logs, NOW - 43200, NOW).incidents[-1].ongoing


def test_present_ping_history_is_not_called_missing():
    logs = read_logs(router_history(), dish_history(), NOW)
    assert "not available" not in render.history(report(logs, NOW - 43200, NOW), NOW)


def test_morning_hours_are_read_as_written():
    assert parse_moment("7am", NOW) == datetime(2026, 1, 15, 7).timestamp()


@pytest.mark.parametrize(
    ("reply", "expected"),
    [({"apiVersion": "5", "id": "7", "getStatus": {"a": 1}}, {"a": 1})],
)
def test_only_the_body_of_a_reply_is_returned(monkeypatch, reply, expected):
    class Stub:
        def Handle(self, _message, timeout=None):
            return None

    class Message:
        def __getattr__(self, _):
            return self

        def SetInParent(self):
            return None

    device = client.Device("dish", "192.168.100.1:9200")
    device._stub, device._request_class = Stub(), Message
    monkeypatch.setattr(client, "MessageToDict", lambda _: reply)
    assert device.get("get_status") == expected


def test_a_request_the_device_does_not_know_is_called_unsupported(monkeypatch):
    def fail(_):
        raise client.reflector.ServiceError("unknown")

    device = client.Device("dish", "192.168.100.1:9200")
    monkeypatch.setattr(device, "_connect", lambda: fail(None))
    with pytest.raises(client.DeviceError) as caught:
        device.get("get_status")
    assert caught.value.kind == "unsupported"


def test_an_event_during_an_outage_is_not_swallowed():
    router = router_history(lost=[(NOW - 9000, 100)], events=[("SOMETHING_ODD", NOW - 8990, 5)])
    text = render.history(report(read_logs(router, dish_history(), NOW), NOW - 43200, NOW), NOW)
    assert "something odd" in text


def test_a_factory_reset_is_a_restart():
    router = router_history(events=[("ROUTER_FACTORY_RESET", NOW - 5000, 0)])
    assert [i.kind for i in report(read_logs(router, dish_history(), NOW), NOW - 43200, NOW).incidents] == ["restart"]


@pytest.mark.parametrize(("address", "public"), [("2001:db8::1", True), ("3fff::1", True), ("fd00::1", False)])
def test_ipv6_is_detected(monkeypatch, address, public):
    class Sock(Fake):
        def connect(self, _):
            return None

        def getsockname(self):
            return (address, 0)

    monkeypatch.setattr(socket, "socket", lambda *_: Sock())
    assert traffic.has_ipv6() is public


def test_no_ipv6_route_means_no_ipv6(monkeypatch):
    def unreachable(*_):
        raise OSError

    monkeypatch.setattr(socket, "socket", unreachable)
    assert traffic.has_ipv6() is False
