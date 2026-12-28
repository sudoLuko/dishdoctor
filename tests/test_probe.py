"""Live checks must stay truthful when the network, or this computer, is in a bad state."""

import http.server
import socket
import threading
import time

import pytest

from dishdoctor import app, probe, traffic
from dishdoctor.client import Device, DeviceError
from dishdoctor.probe import Output
from dishdoctor.values import percentile

REPLY = "64 bytes from 1.1.1.1: icmp_seq={} ttl=57 time={} ms"


def fake_commands(monkeypatch, answers, mac=True):
    """Answer system commands from a dict of 'first words of the command' to output."""

    def run(command, _timeout):
        line = " ".join(command)
        return next((Output(out) for start, out in answers.items() if line.startswith(start)), Output(""))

    monkeypatch.setattr(probe, "_run", run)
    monkeypatch.setattr(probe, "MAC", mac)
    monkeypatch.setattr(probe.sys, "platform", "darwin" if mac else "linux")


def test_system_commands_are_found_without_the_system_folders(monkeypatch):
    monkeypatch.setenv("PATH", "/nowhere")
    assert probe._run(["ping", "-c", "1", "127.0.0.1"], 5).ran


def test_a_missing_command_is_not_a_broken_network(monkeypatch):
    monkeypatch.setattr(probe, "SYSTEM_FOLDERS", "/nowhere")
    monkeypatch.setenv("PATH", "/nowhere")
    assert probe.ping("127.0.0.1") is None
    assert probe.ping_gateway(2) is None


def test_odd_bytes_do_not_crash():
    assert probe._run(["printf", r"\377\376"], 5).ran


def test_warnings_do_not_corrupt_output():
    result = probe._run(["sh", "-c", "echo '{}'; echo careful >&2"], 5)
    assert (result.out, result.err) == ("{}\n", "careful\n")


def test_duplicates_do_not_make_up_for_lost_replies():
    lines = [REPLY.format(seq, 9.0) for seq in range(10) for _ in range(2)]
    result = probe.parse_ping("\n".join([*lines, "20 packets transmitted, 10 packets received"]), 20)
    assert (result.sent, result.received, result.loss) == (20, 10, 0.5)
    assert result.answered == [True] * 10 + [False] * 10


@pytest.mark.parametrize("first", [0, 1])
def test_order_of_answers_on_macos_and_linux(monkeypatch, first):
    monkeypatch.setattr(probe, "MAC", first == 0)
    lines = [REPLY.format(first + place, 9.0) for place in (0, 2, 3)]
    result = probe.parse_ping("\n".join([*lines, "5 packets transmitted"]), 5)
    assert result.answered == [True, False, True, True, False]


def test_pings_that_were_never_sent_are_not_lost():
    lines = [REPLY.format(seq, 9.0) for seq in range(8)]
    assert probe.parse_ping("\n".join(lines), 20).loss == 0


def test_busybox_replies_are_read():
    output = "64 bytes from 1.1.1.1: seq=0 ttl=57 time=12.345 ms\n2 packets transmitted, 1 packets received"
    result = probe.parse_ping(output, 2)
    assert (result.answered, result.times_ms) == ([True, False], [12.345])


def test_only_starlinks_gateway_counts_as_starlink():
    line = "92 bytes from {}: Time to live exceeded\n1 packets transmitted"
    assert probe.parse_expired(line.format("100.64.0.1"), 1).received == 1
    assert probe.parse_expired(line.format("100.100.100.100"), 1).received == 0


def test_p95_is_not_the_worst_value():
    assert percentile([*range(1, 21)], 0.95) == 19
    assert percentile([5], 0.95) == 5


def test_mac_vpn_without_a_plain_route(monkeypatch):
    fake_commands(monkeypatch, {"route": "  interface: utun4\n", "networksetup": "Hardware Port: Wi-Fi\nDevice: en0"})
    found = probe.network()
    assert found.vpn and found.gateway is None and found.interface == "utun4"


def test_mac_vpn_over_wifi(monkeypatch):
    routes = "default            link#20    UCSg    utun4\ndefault            192.168.1.1    UGScIg    en0\n"
    answers = {"route": "  interface: utun4\n", "netstat": routes, "networksetup": "Hardware Port: Wi-Fi\nDevice: en0"}
    fake_commands(monkeypatch, answers)
    found = probe.network()
    assert (found.vpn, found.gateway, found.interface, found.wifi) == (True, "192.168.1.1", "en0", True)


def test_mac_with_only_ipv6(monkeypatch):
    fake_commands(monkeypatch, {"route -n get -inet6": "  gateway: fe80::1%en0\n  interface: en0\n"})
    found = probe.network()
    assert found.interface == "en0" and found.gateway is None


def test_mac_joined_but_never_given_an_address(monkeypatch):
    answers = {"networksetup": "Hardware Port: Wi-Fi\nDevice: en0", "ifconfig en0": "\tinet 169.254.7.7 netmask 0x"}
    fake_commands(monkeypatch, answers)
    found = probe.network()
    assert found.self_assigned and found.wifi and found.interface == "en0"


@pytest.mark.parametrize(
    ("routes", "expected"),
    [
        ("default via 192.168.1.1 dev wlan0 proto dhcp metric 600", ("192.168.1.1", "wlan0", False)),
        ("default dev wg0 scope link", (None, "wg0", True)),
        ("default via 10.9.9.9 dev eth0 linkdown\ndefault via 10.0.0.1 dev eth1", ("10.0.0.1", "eth1", False)),
        ("default proto static\n\tnexthop via 10.0.0.1 dev eth0 weight 1", ("10.0.0.1", "eth0", False)),
        ("", (None, None, False)),
    ],
)
def test_linux_routes(monkeypatch, routes, expected):
    fake_commands(monkeypatch, {"ip -4": routes}, mac=False)
    found = probe.network()
    assert (found.gateway, found.interface, found.vpn) == expected


@pytest.fixture
def silent_port():
    """A device that accepts connections and never says anything."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        yield server.getsockname()[1]


def test_a_silent_device_is_only_waited_for_once(monkeypatch, silent_port):
    asked = []
    monkeypatch.setattr(Device, "get", lambda _self, name: asked.append(name) or _raise("timeout"))
    replies, _, problems = app._fetch("router", [f"127.0.0.1:{silent_port}"], ["get_status", "get_history"])
    assert replies == {} and len(problems) == 1 and asked == ["get_status"]


def _raise(kind):
    raise DeviceError(kind, "x")


def test_a_silent_device_is_given_up_on(silent_port):
    started = time.monotonic()
    with Device("router", f"127.0.0.1:{silent_port}", timeout=1.0) as device, pytest.raises(DeviceError) as caught:
        device.get("get_status")
    assert caught.value.kind == "timeout" and time.monotonic() - started < 4


class Page(http.server.BaseHTTPRequestHandler):
    status = 204

    def do_GET(self):
        type(self).seen = dict(self.headers)
        self.send_response(self.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


@pytest.fixture
def web(monkeypatch):
    """A local stand-in for the test page, and for a site with no valid certificate."""
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_port
        real = traffic.http.client.HTTPConnection
        monkeypatch.setattr(
            traffic.http.client, "HTTPConnection", lambda _h, _p, timeout: real("127.0.0.1", port, timeout=timeout)
        )
        monkeypatch.setattr(traffic, "SITES_V4", (("127.0.0.1", "example.com"),))
        monkeypatch.setattr(traffic, "has_ipv6", lambda: False)
        yield port
        server.shutdown()


@pytest.mark.parametrize(("status", "expected"), [(204, False), (302, True), (200, True), (511, True), (404, None)])
def test_sign_in_page(monkeypatch, web, status, expected):
    monkeypatch.setattr(Page, "status", status)
    assert traffic.check(1.0, web).sign_in_page is expected
    assert set(Page.seen) <= {"Host", "Accept-Encoding"}


def test_ipv6_is_only_judged_where_it_exists(monkeypatch, web):
    assert traffic.check(1.0, web).ipv6 is None
    monkeypatch.setattr(traffic, "has_ipv6", lambda: True)
    monkeypatch.setattr(traffic, "SITES_V6", (("::1", "x"),))
    assert traffic.check(1.0, web).ipv6 is False


def test_traffic_with_no_network(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise OSError("Network is unreachable")

    monkeypatch.setattr(traffic.socket, "create_connection", refuse)
    found = traffic.check(0.5)
    assert not found.works and found.sign_in_page is None


def test_a_wrong_certificate_is_not_working_traffic():
    assert not traffic.Traffic(opened=True, verified=False).works
    assert traffic.Traffic(opened=True, verified=None).works


def test_a_stuck_site_is_given_up_on(silent_port, monkeypatch, web):
    monkeypatch.setattr(traffic, "SITES_V4", (("127.0.0.1", "example.com"),))
    started = time.monotonic()
    found = traffic.check(0.5, silent_port)
    assert time.monotonic() - started < 2 and found.verified is None


def test_pings_travel_like_ordinary_traffic(monkeypatch):
    monkeypatch.setattr(probe, "MAC", True)
    command = probe._ping_command("192.0.2.1", 40, 0.2, 2)
    assert command[command.index("-k") + 1] == "BE" and command[command.index("-m") + 1] == "2"
    monkeypatch.setattr(probe, "MAC", False)
    assert "-k" not in probe._ping_command("192.0.2.1", 40, 0.2, None)
