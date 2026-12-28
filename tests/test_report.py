"""What `dishdoctor report` may contain. It is meant to be posted in public."""

import json
import re
import time

import pytest
from conftest import NOW, dish_history, router_history
from test_diagnose import evidence, good

from dishdoctor import app, cli, render, report
from dishdoctor.client import DeviceError
from dishdoctor.diagnose import ACCOUNT_CODES
from dishdoctor.probe import Network

CLIENTS = [
    {"name": 'Ann\'s "big" TV 10.0.0.7', "ipAddress": "192.168.1.57", "clientId": 7, "macAddress": "aa:bb:cc:dd:ee:01"},
    {"givenName": "Bedroom", "ipAddress": "10.1.2.3", "clientId": 8, "rxStats": {"throughputMbpsLast15sAvg": 95}},
]
DISH = {
    "id": "ut01234567-89abcdef",
    "deviceInfo": {
        "id": "ut01234567-89abcdef",
        "hardwareVersion": "rev4",
        "softwareVersion": "2026.1",
        "countryCode": "US",
    },
    "alerts": {"motorsStuck": True, "roaming": False},
    "popPingLatencyMs": 25.0,
    "somethingNew": "secret-value",
}
SECRET = ("Ann", "Bedroom", "192.168.1.", "10.1.2.3", "10.0.0.7", "aa:bb", "ut0123", "secret-value", '"US"', "UTC")


@pytest.fixture
def home(monkeypatch):
    for name in ("DISHDOCTOR_ROUTER", "DISHDOCTOR_DISH"):
        monkeypatch.delenv(name, raising=False)
    history = router_history(lost=[(NOW - 5000, 60)])
    history["eventLog"]["events"] += [
        {
            "reason": "EVENT_REASON_CLIENT_SWITCHED_BAND",
            "startTimestampNs": str(int((NOW - 900 + n) * 1e9)),
            "clientId": 7,
        }
        for n in range(20)
    ]
    dish = DISH | {"downlinkThroughputBps": 100e6}
    found = evidence(clients=CLIENTS, dish=dish, problems=["no answer from the router at 192.168.1.9:9000"])
    monkeypatch.setattr(app, "gather", lambda: found)
    devices = {"get_history": history, "wifi_get_clients": {"clients": CLIENTS}}, {"get_history": dish_history()}
    seen = app.look_back(*devices, NOW - 43200, NOW, NOW, "192.168.1.57")
    monkeypatch.setattr(app, "what_happened", lambda: (seen, NOW))
    return found


def test_the_ordinary_answers_name_devices_but_the_report_does_not(home):
    ordinary = render.diagnosis(app.judge(home)) + render.history(*app.what_happened())
    assert "192.168.1.9" in ordinary and "UTC" in ordinary and "Bedroom" in ordinary
    text = report.build()
    assert not [word for word in SECRET if word in text]
    assert "motors" in text and "rev4" in text and "2026.1" in text and "60 s" in text


def test_the_measurements_are_complete_enough_to_judge_again(home):
    measured = json.loads(report.build().rpartition("```\n{")[2].join(["{", ""]).rpartition("\n```")[0])
    assert (
        measured["pings"]["main"]["gateway"]["received"] == 20 and len(measured["pings"]["main"]["gateway"]["ms"]) == 20
    )
    assert measured["dish"]["popPingLatencyMs"] == 25.0 and measured["names"]["ok"]


def test_public_text():
    assert report.public('"x 1" at 192.168.86.20, 172.16.0.4') == '"<hidden>" at <home address>, <home address>'
    kept = "the dish at 192.168.100.1:9200, the router at 192.168.1.1:9000, 1.1.1.1 and 8.8.8.8"
    assert report.public(kept) == kept


def test_an_address_set_by_the_user_is_hidden(monkeypatch):
    monkeypatch.setenv("DISHDOCTOR_DISH", "dish.ann-home.example:9201")
    assert "ann-home" not in report.public("no answer from the dish at dish.ann-home.example:9201")


def test_the_command(home, monkeypatch, capsys):
    def none():
        raise DeviceError("unreachable", "no answer from the router at 192.168.1.9:9000")

    monkeypatch.setattr(app, "what_happened", none)
    assert cli.main(["report"]) == 0
    shown = capsys.readouterr()
    assert "Not available: no answer from the router at <home address>:9000" in shown.out
    assert "Nothing was sent" in shown.err and "Nothing was sent" not in shown.out
    monkeypatch.setattr(report.importlib.metadata, "metadata", lambda _: Links())
    assert report.where_to_post() == "https://example.com/new"


class Links:
    def get_all(self, _):
        return [
            "Source, https://example.com",
            "Issues, https://example.com/issues",
            "Wrong answer, https://example.com/new",
        ]


def test_missing_parts_do_not_break_it(home):
    empty = evidence(
        dns=None, dns_direct=None, traffic=None, wifi=None, router=None, dish=None, pings={"gateway": good()}
    )
    shown = report.measurements(empty)
    assert shown["dish"] is False and shown["web"] is None


@pytest.mark.parametrize("zone", ["America/Los_Angeles", "Europe/London", "Australia/Adelaide", "America/Sao_Paulo"])
def test_no_time_zone_is_left_when_the_clocks_change(home, monkeypatch, zone):
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        for change in (1772964000, 1774746000, 1775320000, 1791045000, 1792890000, 1793523600):  # of 2026, in some zone
            seen = app.look_back(
                {"get_history": router_history(lost=[(change - 7200, 14400)], now=change + 9000)}, {}, *look(change)
            )
            text = report.public(render.history(seen, change + 9000))
            assert ":" in text and not re.search(r"\d\d:\d\d:\d\d (?!to\b|\()\S*[A-Z+-]|UTC|[A-Z]{2,3}T\b", text), text
    finally:
        monkeypatch.undo()
        time.tzset()


def look(change):
    return change - 20000, change + 9000, change + 9000


@pytest.mark.parametrize("code", [*ACCOUNT_CODES, "SOMETHING_NEW"])
def test_what_is_wrong_with_the_account_is_not_told(home, code):
    ordinary = render.diagnosis(app.judge(evidence(dish=DISH | {"disablementCode": code})))
    known = ACCOUNT_CODES.get(code, "something new")
    assert known in ordinary, ordinary
    assert known not in report.public(ordinary) and "<account detail>" in report.public(ordinary)


def test_odd_version_text_is_cleaned():
    shown = report._device({"deviceInfo": {"softwareVersion": '2026.1 "Ann" 192.168.4.7'}})
    assert shown["software"] == "2026.1 'Ann' <home address>"


@pytest.mark.parametrize("address", ["fd00::1", "http://192.168.1.1"])
def test_a_wrong_address_is_explained(monkeypatch, capsys, address):
    monkeypatch.setenv("DISHDOCTOR_DISH", address)
    monkeypatch.setattr(app.probe, "network", lambda: Network(None))
    assert cli.main(["report"]) == 1
    assert "DISHDOCTOR_DISH must look like" in capsys.readouterr().err
