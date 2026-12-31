"""Each kind of failure, simulated."""

import random

import pytest
from conftest import NOW, dish_history, router_history

from dishdoctor import recent, render
from dishdoctor.blame import single_gap, weigh
from dishdoctor.diagnose import DISH_SAYS, Evidence, aim_error, judge, needs_more_pings
from dishdoctor.probe import Dns, Network, Ping, WifiReading
from dishdoctor.traffic import Traffic


def good(ms=5.0):
    return Ping(20, 20, [ms] * 20)


def bad(lost=20, ms=5.0):
    return Ping(20, 20 - lost, [ms] * (20 - lost))


def spikes(count, ms):
    return Ping(20, 20, [ms] * (20 - count) + [ms + 180] * count)


def evidence(**changes):
    pings = {
        "gateway": good(),
        "dish": good(),
        "starlink": Ping(20, 20),
        "cloudflare": good(35),
        "google": good(36),
    } | changes.pop("pings", {})
    values = {
        "now": NOW,
        "network": Network("192.168.1.1", "en0", "192.168.1.20", wifi=True),
        "pings": {name: value for name, value in pings.items() if value is not None},
        "dns": Dns(True, 12),
        "dns_direct": Dns(True, 30),
        "wifi": WifiReading(-50, -92),
        "router": {"alerts": {}},
        "dish": {"alerts": {}, "disablementCode": "OKAY"},
    }
    return Evidence(**(values | changes))


ALL_DOWN = {name: bad() for name in ("gateway", "dish", "starlink", "cloudflare", "google")}
PAST_DISH = {name: bad() for name in ("starlink", "cloudflare", "google")}


def test_healthy():
    result = judge(evidence())
    assert result.ok and result.area == "none" and not result.findings


def test_not_connected():
    result = judge(evidence(network=Network(), pings=ALL_DOWN))
    assert (result.ok, result.area) == (False, "local")
    assert "not connected" in result.headline


def test_wifi_losing_packets():
    result = judge(evidence(pings={name: bad(6) for name in ALL_DOWN}))
    assert result.area == "local" and "Wi-Fi" in result.headline and result.confidence == "high"


def test_cable_to_computer():
    network = Network("192.168.1.1", "en5", "192.168.1.20", wifi=False)
    result = judge(evidence(network=network, pings=ALL_DOWN))
    assert result.area == "local" and "Wi-Fi" not in result.headline


def test_dish_unplugged():
    result = judge(evidence(dish=None, pings=PAST_DISH | {"dish": bad()}))
    assert result.area == "dish_link"


def test_satellite_link_down_with_cause():
    dish = {"disablementCode": "OKAY", "outage": {"cause": "NO_SATS"}}
    result = judge(evidence(dish=dish, pings=PAST_DISH))
    assert (result.area, result.confidence) == ("satellite", "high")
    assert "no satellites in view" in result.findings[0].detail


def test_satellite_link_down_when_gateway_was_never_found():
    dish = {"disablementCode": "OKAY", "popPingDropRate": 1}
    result = judge(evidence(dish=dish, pings=PAST_DISH | {"starlink": None}))
    assert (result.area, result.confidence) == ("satellite", "medium")


def test_account_restricted():
    dish = {"disablementCode": "NO_ACTIVE_ACCOUNT"}
    result = judge(evidence(dish=dish, pings=PAST_DISH))
    assert result.area == "account"
    assert sum("restricted this dish" in item.title for item in result.findings) == 1


def test_internet_beyond_starlink():
    result = judge(evidence(pings={"cloudflare": bad(), "google": bad()}))
    assert result.area == "internet"


def test_loss_past_dish_with_no_other_evidence_is_not_blamed_on_anyone():
    result = judge(evidence(pings={"starlink": None, "cloudflare": bad(), "google": bad()}))
    assert (result.area, result.confidence) == ("unknown", "low")


def test_one_site_down_is_not_an_outage():
    result = judge(evidence(pings={"google": bad()}))
    assert result.ok
    assert any("8.8.8.8" in item.title for item in result.findings)


@pytest.mark.parametrize("hop", ["gateway", "dish", "starlink"])
def test_hop_that_ignores_pings_is_not_blamed(hop):
    assert judge(evidence(pings={hop: bad()})).ok


def test_one_lost_ping_is_noise():
    assert judge(evidence(pings={name: bad(1) for name in ALL_DOWN})).ok


def test_dns_broken():
    result = judge(evidence(dns=Dns(False)))
    assert (result.area, result.confidence) == ("dns", "high")
    assert judge(evidence(dns=Dns(False), dns_direct=Dns(False))).confidence == "medium"


def test_dns_is_not_blamed_when_everything_is_down():
    assert judge(evidence(dns=Dns(False), dns_direct=Dns(False), pings=ALL_DOWN)).area == "local"


def test_slow_wifi():
    spiky = {
        "gateway": spikes(5, 5.0),
        "dish": spikes(5, 5.0),
        "cloudflare": spikes(5, 35.0),
        "google": spikes(5, 36.0),
    }
    result = judge(evidence(pings=spiky))
    assert (result.area, result.confidence) == ("local", "medium") and "delay" in result.headline
    steady = {"gateway": good(60), "dish": good(61), "cloudflare": good(95), "google": good(96)}
    assert judge(evidence(pings=steady)).area == "local"


def test_slow_and_spiky_wifi_is_named_even_if_one_site_is_quicker():
    """Seen on a weak signal: the router took 60 ms and 1.1.1.1, whose replies use a faster Wi-Fi lane, only 41 ms."""
    pings = {"gateway": spikes(5, 60), "dish": spikes(5, 58), "cloudflare": spikes(5, 41), "google": spikes(5, 63)}
    result = judge(evidence(pings=pings))
    assert (result.ok, result.area, result.confidence) == (False, "local", "high") and "delay" in result.headline
    wired = Network("192.168.1.1", "en0", "192.168.1.20", wifi=False)
    assert judge(evidence(pings=pings, network=wired)).ok  # a cable has no such lanes
    assert judge(evidence(pings=pings | {"cloudflare": good(41)})).ok
    assert judge(evidence(pings=pings | {"google": spikes(5, 41)})).ok


def test_steady_wifi_delay_is_named_even_if_one_site_is_quick_throughout():
    """Seen on a real network: 704 ms to the router, 31 ms to 1.1.1.1, and "Everything is working right now"."""
    pings = {"gateway": good(704), "dish": good(701), "cloudflare": good(31), "google": good(730)}
    result = judge(evidence(pings=pings))
    assert (result.ok, result.area, result.confidence) == (False, "local", "high") and "delay" in result.headline
    assert "704 ms" in result.findings[0].detail and "faster lane" in result.findings[0].detail
    slow = judge(evidence(pings=pings | {"cloudflare": good(735)}))
    assert slow.area == "local" and "faster lane" not in slow.findings[0].detail
    wired = Network("192.168.1.1", "en0", "192.168.1.20", wifi=False)
    assert judge(evidence(pings=pings, network=wired)).ok  # a cable has no such lanes
    assert judge(evidence(pings=pings | {"dish": good(5)})).ok  # it crossed the Wi-Fi quickly
    assert judge(evidence(pings=pings | {"google": good(35)})).ok
    assert judge(evidence(pings=pings | {"dish": None})).ok  # one slow site and a slow router can be chance
    small = {"gateway": good(60), "dish": good(58), "cloudflare": good(31), "google": good(63)}
    assert judge(evidence(pings=small)).ok


def test_a_router_that_is_only_slow_to_answer_pings_is_not_blamed():
    quick = {"dish": good(5), "cloudflare": good(30), "google": good(31)}
    assert judge(evidence(pings={"gateway": good(60), **quick})).ok
    assert judge(evidence(pings={"gateway": spikes(5, 60), **quick})).ok
    far_spikes = {"dish": None, "cloudflare": spikes(5, 30), "google": spikes(5, 31)}
    assert judge(evidence(pings={"gateway": spikes(5, 60), **far_spikes})).ok


def held(ms, count=11):
    return Ping(20, 20, [4700.0 - 200 * n for n in range(count)] + [ms] * (20 - count))


STALL = {"gateway": held(5.0), "dish": held(6.0), "cloudflare": good(27), "google": held(28.0)}


@pytest.mark.parametrize("changes", [{}, {"dns": Dns(False)}, {"dns": Dns(True, 3966), "router": None, "dish": None}])
def test_wifi_that_holds_data_back_is_named_even_if_one_site_escapes(changes):
    """Seen on a real network: replies from 1.1.1.1 use another Wi-Fi queue, and DNS was blamed instead."""
    result = judge(evidence(pings=STALL, **changes))
    assert (result.ok, result.area, result.confidence) == (False, "local", "high")
    assert "Wi-Fi is holding data back" in result.headline and "4.7 s" in result.findings[0].detail
    assert any("DNS" in item.title for item in result.findings) is (changes.get("dns") == Dns(False))


GONE = {"gateway": bad(), "dish": bad(19), "cloudflare": good(27), "google": bad()}


@pytest.mark.parametrize("changes", [{}, {"router": None, "dish": None}])
def test_a_stall_so_long_that_replies_never_come_is_not_a_dns_fault(changes):
    result = judge(evidence(pings=GONE, dns=Dns(False), **changes))
    assert (result.ok, result.area, result.confidence) == (False, "local", "medium")
    assert "20 of 20 pings to the router" in result.findings[0].detail
    once = judge(evidence(pings=GONE | {"gateway": bad(19)}, dns=Dns(True, 3700), **changes))
    assert (once.area, once.confidence) == ("local", "high")


def test_a_name_that_was_found_later_does_not_clear_a_stall():
    """Seen on a real network: a stall outlasted the test, and it said "this does not look like a Starlink network"."""
    pings = GONE | {"dish": bad()}
    unseen = {"pings": pings, "early": pings, "router": None, "dish": None, "dns": Dns(True, 9)}
    result = judge(evidence(dns_failed_first=True, **unseen))
    assert (result.ok, result.area, result.confidence) == (False, "local", "medium")
    assert "Wi-Fi is holding data back" in result.headline
    assert judge(evidence(**unseen)).ok
    assert judge(evidence(dns_failed_first=True)).ok  # one failed lookup alone is no fault


def test_a_dish_that_opens_and_falls_silent_shows_that_a_stall_is_no_foreign_network():
    """Seen on a real network: names were still known, so only the half-open dish told that something was failing."""
    pings = GONE | {"dish": bad()}
    unseen = {"pings": pings, "early": pings, "router": None, "dish": None, "dns": Dns(True, 5)}
    silent = "the dish at 192.168.100.1:9200 accepted a connection but did not answer"
    result = judge(evidence(problems=[silent], **unseen))
    assert (result.ok, result.area, result.confidence) == (False, "local", "medium")
    for other in (silent.replace("dish", "router"), "no answer from the dish at 192.168.100.1:9200"):
        assert judge(evidence(problems=[other], **unseen)).area == "not_visible"
    assert judge(evidence(problems=[silent], dish=None)).ok  # nothing else is wrong
    lost = unseen | {"pings": {name: bad() for name in GONE}}  # nothing answers, so no lane of the Wi-Fi is to blame
    assert judge(evidence(problems=[silent], **lost)).headline == judge(evidence(**lost)).headline


def test_lost_pings_alone_do_not_make_a_stall():
    """Some networks answer pings from hardly anywhere, although everything works."""
    pings = GONE | {"dish": bad()}
    quiet = judge(evidence(pings=pings, early=pings, router=None, dish=None, dns=Dns(True, 1200)))
    assert quiet.ok and not any("too few to call" in item.title for item in quiet.findings)
    assert judge(evidence(pings=GONE | {"dish": good()}, dns=Dns(False))).area == "dns"


def test_a_stall_in_the_first_seconds_is_seen():
    early = {name: held(ms, 15) for name, ms in (("gateway", 5.0), ("dish", 6.0), ("google", 28.0))}
    for start in (early | {"cloudflare": good(27)}, GONE):
        result = judge(evidence(early=start, dns=Dns(True, 3700)))
        assert (result.ok, result.area) == (False, "local")
        assert "comes and goes" in result.findings[0].detail
        assert judge(evidence(between=[{name: good() for name in GONE}, start], dns=Dns(True, 3700))).area == "local"
    assert judge(evidence(early={name: good() for name in GONE})).findings == []


@pytest.mark.parametrize(("home", "place"), [(good(), "past your router"), (bad(), "between this computer")])
def test_a_gap_in_the_first_seconds_is_mentioned(home, place):
    early = {"gateway": home, "dish": home, "cloudflare": bad(), "google": bad()}
    for result in (judge(evidence(early=early)), judge(evidence(between=[early]))):
        assert result.ok and result.warnings == 1 and place in result.findings[0].title


def test_a_hiccup_of_a_second_or_two_in_a_short_round_is_not_a_fault():
    def round_with(slow):
        times = [1450.0 - 200 * n for n in range(slow)] + [5.0] * (12 - slow)
        return {name: Ping(12, 12, times) for name in ("gateway", "dish", "google")} | {"cloudflare": good(27)}

    assert judge(evidence(between=[round_with(8)])).ok


def test_a_network_that_blocks_ping_has_no_gap_in_the_first_seconds():
    works = {"traffic": Traffic(True, True), "router": None, "dish": None}
    assert judge(evidence(pings=PAST_DISH, early=PAST_DISH, **works)).warnings == 0
    assert judge(evidence(pings=ALL_DOWN, early=ALL_DOWN, **works)).warnings == 0


@pytest.mark.parametrize(
    ("now", "area"),
    [
        ({"dns": Dns(False)}, "dns"),
        ({"traffic": Traffic(False)}, "internet"),
        ({"pings": {"cloudflare": good(400), "google": good(410)}}, "satellite"),
    ],
)
def test_what_is_wrong_now_comes_before_a_stall_that_is_over(now, area):
    result = judge(evidence(early=GONE, **now))
    assert result.area == area and any("holding data back" in item.title for item in result.findings[1:])


def test_names_that_failed_are_looked_up_again():
    assert needs_more_pings(evidence(dns=Dns(False)))
    assert not needs_more_pings(evidence(dns=Dns(False), pings=ALL_DOWN | {"dish": None}, router=None, dish=None))


def test_a_stall_does_not_hide_other_faults():
    restricted = {"alerts": {}, "disablementCode": "DATA_OVERAGE_SANDBOX_POLICY"}
    assert judge(evidence(pings=STALL, traffic=Traffic(False), dish=restricted)).area == "account"
    assert judge(evidence(pings=STALL, traffic=Traffic(True, False))).area == "intercepted"
    young = judge(evidence(pings=STALL, dns=Dns(False), dish={"deviceState": {"uptimeS": "90"}}))
    assert young.area == "local" and any("just restarted" in item.title for item in young.findings)


def test_a_slow_router_and_a_busy_satellite_link_are_not_a_stall():
    far = {name: held(900.0) for name in ("cloudflare", "google")}
    assert judge(evidence(pings={"gateway": held(5.0), "dish": good(), **far})).area == "satellite"


def test_a_stall_needs_more_than_the_routers_own_word():
    assert judge(evidence(pings={"gateway": held(5.0)})).ok
    assert judge(evidence(pings={"gateway": held(5.0)}, dns=Dns(False))).area == "dns"
    assert judge(evidence(pings=STALL | {"gateway": held(5.0, 2)})).area != "local"


@pytest.mark.parametrize("gateway", [good(60), Ping(20, 20, [5.0] * 15 + [180.0] * 5)])
def test_a_router_slow_to_answer_its_own_pings_is_not_a_fault(gateway):
    assert judge(evidence(pings={"gateway": gateway})).ok


def test_one_or_two_slow_replies_are_ordinary():
    pings = {"gateway": spikes(2, 5.0), "cloudflare": spikes(2, 35.0), "google": spikes(2, 36.0)}
    assert judge(evidence(pings=pings)).ok


def test_busy_connection():
    slow = {"cloudflare": good(400), "google": good(410)}
    dish = {"disablementCode": "OKAY", "downlinkThroughputBps": 1e6, "uplinkThroughputBps": 2e7}
    assert judge(evidence(dish=dish, pings=slow)).area == "busy"
    assert judge(evidence(pings=slow)).area == "satellite"


def test_other_network():
    result = judge(evidence(router=None, dish=None, pings={"dish": bad(), "starlink": None}))
    assert result.ok and "does not look like a Starlink network" in result.headline


def test_other_network_with_internet_down_does_not_blame_a_dish():
    pings = {"dish": bad(), "starlink": None, "cloudflare": bad(), "google": bad()}
    result = judge(evidence(router=None, dish=None, pings=pings))
    assert (result.area, result.confidence) == ("unknown", "low")


def test_starlink_behind_another_router():
    network = Network("192.168.86.1", "en1", "192.168.86.30", wifi=False)
    pings = {name: bad() for name in ("starlink_router", "dish", "starlink", "cloudflare", "google")}
    ordered = {"gateway": good(), **pings}
    result = judge(evidence(network=network, dish=None, router=None, pings=ordered))
    assert result.area == "local" and "own router and the Starlink router" in result.headline


def test_warnings_do_not_become_faults():
    dish = {
        "disablementCode": "OKAY",
        "alerts": {"lowerSignalThanPredicted": True, "isHeating": True, "somethingNew": True},
        "obstructionStats": {"fractionObstructed": 0.05},
        "dlBandwidthRestrictedReason": "OVERAGE_LIMIT",
    }
    clients = [{"ipAddress": "192.168.1.20", "signalStrength": -82, "snr": 6}]
    result = judge(evidence(dish=dish, clients=clients))
    text = render.diagnosis(result)
    assert result.ok and "5 problems need a look" in result.headline and result.warnings == 5
    assert "weaker than Starlink expects" in text and "something new" in text and "data limit was reached" in text
    assert "Wi-Fi signal is poor" in text and "heating" not in text.lower()


def test_recent_outage_is_mentioned():
    history = router_history(lost=[(NOW - 1200, 60)])
    dish = dish_history(events=[("OUTAGE_NO_DOWNLINK", NOW - 1200, 60)])
    result = judge(evidence(router_history=history, dish_history=dish))
    assert result.ok and any("last hour" in item.title for item in result.findings)


def test_unreadable_devices_are_admitted():
    text = render.diagnosis(judge(evidence(dish=None)))
    assert "Could not read the status of: dish" in text


def test_aim_error_is_the_true_angle():
    def aim(az, el, want_az, want_el, state="FILTER_CONVERGED"):
        return aim_error(
            {
                "attitudeEstimationState": state,
                "boresightAzimuthDeg": az,
                "boresightElevationDeg": el,
                "desiredBoresightAzimuthDeg": want_az,
                "desiredBoresightElevationDeg": want_el,
            }
        )

    assert aim(0, 0, 10, 0) == pytest.approx(10)
    assert aim(0, 60, 10, 60) == pytest.approx(5, abs=0.05)  # compass degrees shrink higher up
    assert aim(179, 0, -179, 0) == pytest.approx(2)
    assert aim(0, 0, 10, 0, state="FILTER_RESET") is None
    assert aim_error({}) is None


# Version 1 got everything below wrong.

WORKS, DEAD = Traffic(True, True), Traffic(False)


def counts(*lost, sent=40):
    names = ("gateway", "dish", "starlink", "cloudflare", "google")
    return {name: Ping(sent, sent - gone, [9.0] * (sent - gone)) for name, gone in zip(names, lost, strict=True)}


def test_partial_wifi_loss_is_not_blamed_on_the_satellite():
    # Every step loses about 20%, but by chance the dish lost fewer than the router did.
    result = judge(evidence(pings=counts(8, 5, 9, 8, 7)))
    assert result.area == "local"


@pytest.mark.parametrize(
    ("lost", "area"),
    [((0, 0, 9, 8, 10), "satellite"), ((0, 9, 8, 8, 10), "dish_link"), ((0, 0, 0, 8, 10), "internet")],
)
def test_partial_loss_further_along(lost, area):
    assert judge(evidence(pings=counts(*lost))).area == area


def test_an_unclear_place_is_admitted():
    result = judge(evidence(pings=counts(1, 3, 4, 3, 4)))
    assert not result.ok and (result.area, result.confidence) == ("unknown", "low")
    assert "not clear where" in result.headline and "likeliest place" in result.findings[0].detail


def test_silent_router_is_not_blamed_for_a_fault_further_on():
    down = {"cause": "NO_SATS"}
    result = judge(evidence(dish={"disablementCode": "OKAY", "outage": down}, pings=ALL_DOWN | {"dish": good()}))
    assert result.area == "satellite"
    assert judge(evidence(pings={"gateway": bad(), "cloudflare": bad(), "google": bad()})).area == "internet"


def test_a_router_that_answers_requests_is_not_cut_off():
    """The router replied to a request, so the first step cannot be completely dead."""
    assert weigh([(name, bad()) for name in ("gateway", "dish")], reached=None).step == "gateway"
    assert weigh([(name, bad()) for name in ("gateway", "dish")], reached="gateway").step == "dish"


@pytest.mark.parametrize("cause", sorted(DISH_SAYS))
def test_dish_states_are_not_called_a_satellite_fault(cause):
    dish = {"disablementCode": "OKAY", "outage": {"cause": cause}}
    result = judge(evidence(dish=dish, pings=PAST_DISH, traffic=DEAD))
    assert result.headline == DISH_SAYS[cause][1] and result.confidence == "high"


def test_an_outage_without_a_cause_still_counts():
    dish = {"disablementCode": "OKAY", "outage": {}}
    assert judge(evidence(dish=dish, pings=PAST_DISH | {"starlink": None})).area == "satellite"


def test_blocked_ping_is_not_an_outage():
    result = judge(evidence(pings=PAST_DISH, traffic=WORKS))
    assert result.ok and "blocks ping" in result.headline and result.confidence == "medium" and not result.hops
    assert not judge(evidence(pings=PAST_DISH, traffic=DEAD)).ok


ECHOES_GONE = {name: bad() for name in ("gateway", "dish", "cloudflare", "google")}
EARLIER = {name: Ping(12, 7, [6.0] * 7) for name in ECHOES_GONE}
VPN = Network("192.168.1.1", "en0", "192.168.1.20", wifi=True, vpn=True)


def test_ping_replies_lost_on_wifi_are_not_called_blocked():
    result = judge(evidence(pings=ECHOES_GONE, traffic=WORKS, early=EARLIER))
    assert (result.ok, result.area, result.confidence) == (False, "local", "medium")
    assert "Wi-Fi is losing part" in result.headline
    assert judge(evidence(pings=ECHOES_GONE | {"starlink": None}, traffic=WORKS, between=[EARLIER])).area == "local"
    assert judge(evidence(pings={name: bad(19) for name in ECHOES_GONE}, traffic=WORKS)).area == "local"


def test_ping_replies_lost_all_along_on_a_poor_link():
    seen = {
        "traffic": WORKS,
        "router": {"alerts": {}, "popPingLatencyMs": 25.0},
        "wifi": WifiReading(-84, -90),
        "pings": ECHOES_GONE | {"starlink": Ping(80, 72)},
    }
    assert judge(evidence(**seen)).area == "local"
    for change in (
        {"pings": ECHOES_GONE},  # what does not depend on ping is unharmed
        {"wifi": WifiReading(-50, -92)},
        {"router": {"alerts": {}}},  # the loss may be past the router
        {"network": VPN},
        {"network": Network("192.168.1.1", "en5", "192.168.1.20", wifi=False)},
    ):
        assert judge(evidence(**(seen | change))).area != "local", change
    assert "blocks ping" in judge(evidence(**(seen | {"pings": ECHOES_GONE}))).headline


def test_a_stuck_lane_is_found_when_the_urgent_one_drops_out_too():
    """`mini`, 2026-12-26 11:27: only 1.1.1.1 answered, and in the middle of the main pings it paused as well."""
    names = ("gateway", "dish", "google")
    main = {name: Ping(80, 0, []) for name in names} | {"cloudflare": Ping(80, 42, [25.0] * 42), "starlink": None}
    short = {name: Ping(12, 0, []) for name in names} | {"cloudflare": Ping(12, 12, [25.0] * 12)}
    seen = {"pings": main, "router": None, "dish": None, "traffic": WORKS, "dns": Dns(False, None)}
    result = judge(evidence(**seen, early=short, between=[short, short]))
    assert (result.ok, result.area) == (False, "local") and "holding data back" in result.headline
    assert "comes and goes" not in result.findings[0].detail
    assert judge(evidence(**seen)).area == "unknown"  # without the short rounds it stays unclear


def test_what_is_not_lost_ping_replies():
    stall = {name: Ping(20, 9, [3000.0] * 9) for name in ECHOES_GONE} | {"starlink": Ping(20, 18)}
    late = judge(evidence(pings=stall, traffic=WORKS))
    assert late.area == "local" and "losing part" not in late.headline
    order = [False] * 22 + [True] * 18
    drop = {name: Ping(40, 18, [6.0] * 18, order) for name in ECHOES_GONE} | {"starlink": None}
    assert "losing part" not in judge(evidence(pings=drop, traffic=WORKS)).headline
    assert judge(evidence(pings=ECHOES_GONE, traffic=WORKS, early=EARLIER, network=VPN)).ok
    second = ECHOES_GONE | {"starlink_router": good()}
    assert "losing part" not in judge(evidence(pings=second, traffic=WORKS, early=EARLIER)).headline


def test_pings_that_stop_midway_are_not_called_blocked():
    far = {name: bad() for name in ("cloudflare", "google")}
    result = judge(evidence(pings=far, traffic=WORKS, early={"google": Ping(20, 1, [30.0])}))
    assert result.ok and "stopped being answered" in result.headline


def test_pings_without_web_traffic():
    result = judge(evidence(traffic=DEAD))
    assert not result.ok and "web connections do not" in result.headline
    assert judge(evidence(traffic=Traffic(True, False))).area == "intercepted"


def test_sign_in_page():
    result = judge(evidence(traffic=Traffic(True, False, sign_in_page=True)))
    assert (result.area, result.confidence) == ("sign_in", "high")
    assert judge(evidence(traffic=Traffic(True, True, sign_in_page=True))).ok  # the page test alone was tampered with


def test_broken_ipv6_is_a_warning():
    result = judge(evidence(traffic=Traffic(True, True, ipv6=False)))
    assert result.ok and "IPv6" in result.findings[0].title
    assert judge(evidence(traffic=Traffic(True, True, ipv6=None))).warnings == 0


def test_a_working_network_without_a_plain_gateway_is_not_disconnected():
    vpn = Network(None, "utun4", vpn=True)
    assert judge(evidence(network=vpn, pings={"gateway": None})).ok
    assert judge(evidence(network=Network(readable=False), pings={"gateway": None})).ok


def test_joined_without_an_address():
    result = judge(evidence(network=Network(None, "en0", wifi=True, self_assigned=True), pings=ALL_DOWN))
    assert "not given an address" in result.headline


def test_tests_that_could_not_run_are_not_an_outage():
    nothing = dict.fromkeys(ALL_DOWN)
    result = judge(evidence(pings=nothing))
    assert (result.area, result.confidence) == ("unknown", "low") and "could not be tested" in result.headline


def gap(first, length, sent=40):
    answered = [not first <= index < first + length for index in range(sent)]
    return Ping(sent, sum(answered), [30.0] * sum(answered), answered)


def test_one_short_gap_is_normal():
    pings = {"starlink": Ping(40, 32), "cloudflare": gap(10, 8), "google": gap(10, 8)}
    result = judge(evidence(pings=pings))
    assert result.ok and any("one gap of about 1.6 s" in item.title for item in result.findings)
    assert needs_more_pings(evidence(pings=pings))
    assert single_gap([("internet", gap(10, 20))], 0.2) is None  # four seconds is not short
    split = Ping(40, 34, [], [index not in (1, 2, 3, 20, 21, 22) for index in range(40)])
    assert single_gap([("internet", split)], 0.2) is None


def test_more_pings_are_only_sent_when_they_would_help():
    assert not needs_more_pings(evidence())
    assert not needs_more_pings(evidence(router=None, dish=None, pings=ALL_DOWN))
    assert needs_more_pings(evidence(pings=counts(1, 3, 4, 3, 4)))


def test_the_dish_log_is_protected():
    assert "Before restarting" in judge(evidence(pings=PAST_DISH)).findings[0].advice
    silent = evidence(dish=None, pings=PAST_DISH | {"dish": bad()})
    assert "Before restarting" in judge(silent).findings[0].advice


def test_a_young_sky_map_is_not_trusted():
    def blocked(**stats):
        return judge(evidence(dish={"disablementCode": "OKAY", "obstructionStats": stats})).warnings

    assert blocked(fractionObstructed=0.3, validS=600) == 0
    assert blocked(fractionObstructed=0.3, validS=9000) == 1
    assert blocked(fractionObstructed=0.3, validS=600, currentlyObstructed=True) == 1


def test_a_blocked_view_that_costs_nothing_is_only_a_note():
    def found(**stats):
        stats = {"fractionObstructed": 0.021, "validS": 9000} | stats
        return next(i for i in judge(evidence(dish={"obstructionStats": stats})).findings if "blocked" in i.title)

    assert found(timeObstructed=0.00005).level == "note"
    assert found(timeObstructed=0.004).level == found().level == "warning"
    assert found(timeObstructed=0.00005, currentlyObstructed=True).level == "warning"


@pytest.mark.parametrize(("planned", "told"), [(NOW + 3600, True), (NOW - 60, False), (NOW + 30 * 86400, False)])
def test_the_planned_restart_is_mentioned(planned, told):
    dish = {"softwareUpdateState": "REBOOT_REQUIRED", "softwareUpdateStats": {"rebootScheduledUtcTime": str(planned)}}
    text = render.diagnosis(judge(evidence(dish=dish)))
    assert "update waiting" in text and ("Planned for 19:00:00" in text) is told


def test_a_dish_that_just_came_back_is_probably_restarting():
    back = Ping(40, 12, [5.0] * 12, [False] * 28 + [True] * 12)
    down = {"cloudflare": Ping(40, 0, [], [False] * 40), "google": Ping(40, 0, [], [False] * 40), "starlink": None}
    result = judge(evidence(dish=None, traffic=Traffic(False), pings=down | {"dish": back}))
    assert (result.ok, result.area, result.confidence) == (False, "dish", "medium")
    flaky = Ping(40, 12, [5.0] * 12, [False, False, True, False] * 9 + [False, False, True, True])
    result = judge(evidence(dish=None, traffic=Traffic(False), pings=down | {"dish": flaky}))
    assert not result.ok and "restarting" not in result.headline


@pytest.mark.parametrize(("up", "area"), [(24, "dish"), (299, "dish"), (301, "satellite")])
def test_a_dish_that_has_just_started_is_the_reason(up, area):
    """Its status no longer says that it is starting, but it is not back yet."""
    dish = {"disablementCode": "OKAY", "deviceState": {"uptimeS": str(up)}}
    assert judge(evidence(dish=dish, pings=PAST_DISH)).area == area
    assert judge(evidence(dish=dish, pings={"gateway": bad(), **PAST_DISH, "dish": bad()})).area == "local"
    assert judge(evidence(dish=dish, traffic=Traffic(True, True))).ok


def test_pages_come_back_later_than_pings_after_a_restart():
    """Seen in a recording: for 45 seconds pings got through and no page loaded."""
    dish = {"disablementCode": "OKAY", "deviceState": {"uptimeS": "70"}}
    assert judge(evidence(dish=dish, traffic=Traffic(False))).area == "dish"
    assert judge(evidence(dish=dish, dns=Dns(False), traffic=Traffic(True, True))).area == "dish"


def test_a_recent_restart_does_not_hide_another_fault():
    young = {"deviceState": {"uptimeS": "100"}, "disablementCode": "OKAY"}
    names = judge(evidence(dish=young, dns=Dns(False), traffic=Traffic(True, True)))
    assert names.confidence == "medium" and any("DNS" in item.title for item in names.findings)
    assert judge(evidence(dish=young | {"disablementCode": "NO_ACTIVE_ACCOUNT"}, pings=PAST_DISH)).area == "account"
    assert judge(evidence(dish=young, traffic=Traffic(True, False))).area == "intercepted"


def test_delay_does_not_hide_heavy_loss():
    def slow(received):
        return Ping(40, received, [400.0] * received)

    pings = {"gateway": good(), "starlink": Ping(40, 16), "cloudflare": slow(8), "google": slow(8)}
    result = judge(evidence(pings=pings, traffic=Traffic(False), dns=Dns(False), dns_direct=Dns(False)))
    assert not result.ok and "slow" not in result.headline


def test_an_older_log_does_not_show_that_the_dish_answers_now():
    dead = {name: bad() for name in ("dish", "starlink", "cloudflare", "google")}
    changes = {"pings": dead, "dish_history": {}, "router_history": {}}
    assert judge(evidence(cut_off=["dish"], **changes)).area == "dish_link"


def test_hardware_problems():
    checks = {"hardwareSelfTest": "FAILED", "hardwareSelfTestCodes": ["RF_FAULT"]}
    result = judge(evidence(dish_diagnostics=checks, radios=[{"thermalStatus": {"dutyCycle": 60}}]))
    text = render.diagnosis(result)
    assert "hardware test" in text and "cool down" in text and result.warnings == 2
    healthy = evidence(dish_diagnostics={"hardwareSelfTest": "PASSED"}, radios=[{"thermalStatus": {"dutyCycle": 100}}])
    assert judge(healthy).warnings == 0


def test_the_device_using_most_of_the_connection():
    def client(name, down):
        return {"name": name, "role": "CLIENT", "rxStats": {"throughputMbpsLast15sAvg": down}}

    def notes(*clients):
        return [item.title for item in judge(evidence(clients=list(clients))).findings]

    assert notes(client("TV", 40), client("Phone", 5)) == ['"TV" is using 40 of the 45 Mbps being downloaded']
    assert notes(client("TV", 20), client("Phone", 20)) == []
    assert notes(client("TV", 2)) == []


def fifteen_minutes(**failing):
    """The router's 15-second results, with the given series failing for the last two minutes."""
    fields = [f"{place}Ipv{v}PingDropRateLast15s" for place in ("pop", "google", "cloudflare") for v in (4, 6)]
    history = {name: [0] * 60 for name in fields} | {"currentIndex15s": "3625"}
    for name in failing:
        for step in range(8):
            history[f"{name}PingDropRateLast15s"][(3625 - 1 - step) % 60] = 0.5
    return history


@pytest.mark.parametrize(
    ("failing", "words"),
    [
        (["popIpv4", "googleIpv4", "cloudflareIpv4"], "losing 50% of its pings to Starlink"),
        (["googleIpv4", "cloudflareIpv4"], "not Google or Cloudflare"),
        (["popIpv6", "googleIpv6", "cloudflareIpv6"], "losing IPv6 pings"),
        (["googleIpv4"], None),
        ([], None),
    ],
)
def test_the_routers_own_recent_tests(failing, words):
    found = recent.troubles(fifteen_minutes(**dict.fromkeys(failing, True)))
    assert (len(found) == 1 and words in found[0]) if words else found == []


def test_the_routers_dns_test():
    history = fifteen_minutes()
    blank = ["NaN"] * 60
    blank[(3625 - 5) % 60], blank[(3625 - 25) % 60] = 1, 0  # failing now, fine before
    history["dnsResolverDropRate"] = {"lan": {"dropRateLast15s": blank}}
    assert "look up names" in recent.troubles(history)[0]
    blank[(3625 - 5) % 60], blank[(3625 - 25) % 60] = 0, 1
    assert recent.troubles(history) == []


def dish_seconds(loss, seconds=900):
    return {"current": str(seconds), "popPingDropRate": [loss] * seconds}


def test_the_dishs_own_count_separates_satellite_from_beyond():
    unclear = counts(0, 0, 10, 9, 8)
    # In three real troubles of three the dish counted nothing, so its silence only makes the answer less sure.
    clean = evidence(pings=unclear, dish_history=dish_seconds(0))
    assert judge(clean).area in ("satellite", "unknown") and judge(clean).confidence != "high"
    beyond = evidence(pings=counts(0, 0, 0, 9, 8), dish_history=dish_seconds(0))
    assert (judge(beyond).area, judge(beyond).confidence) == ("internet", "high")
    lossy = evidence(pings=unclear, dish_history=dish_seconds(0.25))
    assert (judge(lossy).area, judge(lossy).confidence) == ("satellite", "high")


@pytest.mark.parametrize(
    ("says", "lost", "area"),
    [
        ({"popPingDropRate": 0.5, "popPingLatencyMs": 36}, 8, "satellite"),
        ({"popPingDropRate": 1.0, "popPingLatencyMs": "NaN"}, 20, "satellite"),
        ({"popPingLatencyMs": 435.7}, 8, "unknown"),
        ({"popPingLatencyMs": 30.1}, 20, "internet"),
        ({"popPingLatencyMs": 30.1}, 8, "unknown"),  # one good reading does not rule out loss that comes and goes
        ({}, 20, "unknown"),
        ({"popPingLatencyMs": "NaN"}, 20, "unknown"),
        ({"popPingLatencyMs": 600, "popPingDropRate": 0}, 20, "unknown"),  # slow once is not the same as lossy
    ],
)
def test_the_routers_own_reading_helps_where_starlinks_gateway_cannot_be_tested(says, lost, area):
    pings = {"starlink": None, "cloudflare": bad(lost), "google": bad(lost)}
    result = judge(evidence(pings=pings, router={"alerts": {}} | says))
    assert result.area == area and (area == "unknown" or result.confidence == "medium")
    assert judge(evidence(pings=pings, router={"alerts": {}} | says, cut_off=["router"])).area == "unknown"
    assert judge(evidence(pings=pings, router={"alerts": {}} | says, router_status_is_old=True)).area == "unknown"
    if area == "internet":  # the router's reading says nothing about a VPN's server
        tunnel = Network("192.168.1.1", "en0", "192.168.1.20", wifi=True, vpn=True)
        hidden = judge(evidence(pings=pings, router={"alerts": {}} | says, network=tunnel))
        assert hidden.area == "unknown" and "VPN" in hidden.findings[0].advice


def test_a_slow_reading_from_the_router_means_delay_and_not_loss():
    pings = {"starlink": None} | {name: Ping(40, 30, [400.0] * 30) for name in ("cloudflare", "google")}
    slow = {"alerts": {}, "popPingLatencyMs": 435.7}
    quick_dish = {"popPingLatencyMs": 37}  # seen on a real network: the dish's own pings skip the queue
    assert "slowly" in judge(evidence(pings=pings, router=slow, dish=quick_dish)).headline
    assert judge(evidence(pings=pings, router=slow, dish=quick_dish)).area == "satellite"
    busy = {"current": "900", "downlinkThroughputBps": [90e6] * 900}
    assert judge(evidence(pings=pings, router=slow, dish_history=busy)).area == "busy"


def test_a_busy_link_that_loses_a_few_pings_is_called_busy():
    slow = {name: Ping(40, 33, [400.0] * 33) for name in ("cloudflare", "google")} | {"starlink": Ping(40, 32)}
    busy = {"downlinkThroughputBps": [90e6] * 900}
    assert judge(evidence(pings=slow, dish_history=dish_seconds(0) | busy)).area == "busy"
    assert judge(evidence(pings=slow, dish_history=dish_seconds(0.2) | busy)).area == "satellite"


def test_slow_internet_is_not_blamed_on_a_quick_satellite_link():
    slow = {"cloudflare": good(300), "google": good(310)}
    assert judge(evidence(pings=slow, dish={"popPingLatencyMs": 30})).area == "internet"
    assert judge(evidence(pings=slow, dish={"popPingLatencyMs": 290})).area == "satellite"


def test_a_handover_with_one_stray_loss_is_still_one_gap():
    answered = [index not in (10, 11, 12, 13, 14, 15, 33) for index in range(40)]
    assert single_gap([("internet", Ping(40, 33, [], answered)), ("internet", gap(10, 6))], 0.2) == pytest.approx(1.2)


@pytest.mark.parametrize(
    ("router", "dish", "limited"),
    [
        ("NO_ACTIVE_ACCOUNT", None, True),
        (None, "ACCOUNT_DISABLED", True),
        ("OKAY", "OKAY", False),
        ("UNKNOWN_STATE", "UNKNOWN_STATE", False),
        (None, None, False),
    ],
)
def test_account_codes_from_either_device(router, dish, limited):
    e = evidence(router={"dishDisablementCode": router}, dish={"disablementCode": dish})
    assert (judge(e).warnings == 1) is limited


def flat(ms):
    return {"dish": good(ms), "cloudflare": good(ms + 30), "google": good(ms + 30), "gateway": good(ms)}


@pytest.mark.parametrize(
    ("pings", "dish", "area"),
    [
        (flat(29), {}, "none"),
        (flat(32), {}, "local"),
        ({"cloudflare": good(149), "google": good(300)}, {}, "none"),
        ({"cloudflare": good(152), "google": good(300)}, {}, "satellite"),
        ({"cloudflare": good(200), "google": good(200)}, {"downlinkThroughputBps": 49e6}, "satellite"),
        ({"cloudflare": good(200), "google": good(200)}, {"downlinkThroughputBps": 51e6}, "busy"),
        ({"cloudflare": good(200), "google": good(200)}, {"uplinkThroughputBps": 7.9e6}, "satellite"),
        ({"cloudflare": good(200), "google": good(200)}, {"uplinkThroughputBps": 8.1e6}, "busy"),
    ],
)
def test_limits(pings, dish, area):
    assert judge(evidence(pings=pings, dish=dish)).area == area


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"dish": {"obstructionStats": {"fractionObstructed": 0.021}}}, "view is blocked"),
        ({"dish": {"obstructionStats": {"fractionObstructed": 0.019}}}, None),
        ({"dish": {"softwareUpdateState": "REBOOT_REQUIRED"}}, "update waiting"),
        ({"dish": {"isSnrPersistentlyLow": True}}, "weak for a long time"),
        ({"dish": {"dlBandwidthRestrictedReason": "POLICY_LIMIT"}}, "The plan has a top speed"),
        ({"dns": Dns(True, 1001)}, "names is slow"),
        ({"dns": Dns(True, 999)}, None),
        ({"network": Network("192.168.1.1", "en0", "192.168.1.20", vpn=True)}, "VPN"),
        ({"wifi": WifiReading(-75, -92)}, "Wi-Fi signal is weak"),
    ],
)
def test_things_to_watch(change, words):
    found = [item.title for item in judge(evidence(**change)).findings]
    assert any(words in title for title in found) if words else found == []


@pytest.mark.parametrize(("off", "warned"), [(4.5, False), (5.5, True)])
def test_a_badly_aimed_dish_is_mentioned(off, warned):
    aim = {
        "attitudeEstimationState": "FILTER_CONVERGED",
        "boresightAzimuthDeg": 0,
        "boresightElevationDeg": 60 + off,
        "desiredBoresightAzimuthDeg": 0.001,
        "desiredBoresightElevationDeg": 60,
    }
    assert any("aimed" in item.title for item in judge(evidence(dish={"alignmentStats": aim})).findings) is warned
    assert aim_error(aim | {"attitudeUncertaintyDeg": 11}) is None


def test_what_can_cut_the_connection_is_listed_first():
    alerts = {"mastNotNearVertical": True, "somethingNew": True, "slowEthernetSpeeds100": True}
    checks = {"hardwareSelfTest": "FAILED"}
    found = judge(evidence(dish={"alerts": alerts}, dish_diagnostics=checks)).findings
    assert ["100 Mbps" in found[0].title, "hardware test" in found[1].title] == [True, True]
    assert "Do not climb" in next(item.advice for item in found if "mount" in item.title)
    assert any("does not know this one" in item.title for item in found)


def test_off_on_purpose_does_not_read_as_a_fault():
    dish = {"disablementCode": "OKAY", "outage": {"cause": "SLEEPING"}}
    assert render.diagnosis(judge(evidence(dish=dish, pings=PAST_DISH))).startswith("OFF: ")


def test_the_loss_footnote_needs_loss():
    delay = {"gateway": good(60), "dish": good(61), "cloudflare": good(95), "google": good(96)}
    assert "Loss at one step" not in render.diagnosis(judge(evidence(pings=delay)))
    assert "Loss at one step" in render.diagnosis(judge(evidence(pings=ALL_DOWN)))


# Found by the second adversarial review.


def every(names, answered):
    """The same answers at each of these steps, with the rest of the path following suit."""
    result = Ping(len(answered), sum(answered), [9.0] * sum(answered), answered)
    return dict.fromkeys(names, result)


FAR = ("cloudflare", "google")
WHOLE_PATH = ("gateway", "dish", "starlink", *FAR)
CLEAN = every(WHOLE_PATH, [True] * 80)


@pytest.mark.parametrize("dish", [{"popPingDropRate": 0.1}, {"outage": {}}, {"outage": {"cause": "NO_PINGS"}}])
def test_the_dish_does_not_overrule_clear_pings(dish):
    pings = CLEAN | every(FAR, [index % 3 > 0 for index in range(80)])
    assert judge(evidence(pings=pings, dish=dish)).area == "internet"


def test_the_dish_alone_cannot_make_a_fault():
    history = dish_seconds(0)
    history["popPingDropRate"][-3:] = [1.0] * 3
    assert judge(evidence(pings=CLEAN, dish_history=history)).ok


def test_blocked_ping_does_not_hide_bad_wifi():
    pings = every(("gateway",), [index % 2 > 0 for index in range(80)]) | every(
        ("dish", "starlink", *FAR), [False] * 80
    )
    result = judge(evidence(pings=pings, traffic=WORKS))
    assert not result.ok and result.area == "local"


def test_an_account_code_is_not_blamed_while_the_web_works():
    dish = {"disablementCode": "ROAM_RESTRICTED"}
    lossy_far = CLEAN | every(FAR, [index % 3 > 0 for index in range(80)])
    assert judge(evidence(pings=lossy_far, dish=dish, traffic=WORKS)).area == "internet"
    assert judge(evidence(dish={"disablementCode": "NO_ACTIVE_ACCOUNT"}, traffic=DEAD)).area == "account"
    unknown = judge(evidence(pings=PAST_DISH, dish={"disablementCode": "SOMETHING_NEW"}, traffic=DEAD))
    assert (unknown.area, unknown.confidence) == ("account", "medium")


def test_a_second_fault_is_mentioned():
    wifi = every(WHOLE_PATH, [index % 5 > 0 for index in range(80)])
    both = judge(evidence(pings=wifi, dns=Dns(False), dns_direct=Dns(False)))
    assert both.area == "local" and any("names" in item.title for item in both.findings)
    thirds = every(("gateway", "dish"), [index % 3 > 0 for index in range(80)])
    down = thirds | every(("starlink", *FAR), [False] * 80)
    both = judge(evidence(pings=down, traffic=DEAD))
    assert both.area == "satellite" and any("between this computer and the router" in i.title for i in both.findings)
    assert "not separate" not in render.diagnosis(both)


def test_a_fault_that_ended_during_the_test_is_not_current():
    result = judge(evidence(pings=every(WHOLE_PATH, [index >= 20 for index in range(80)])))
    assert result.ok and result.warnings == 1 and "came back" in result.findings[0].title
    late = every(("gateway", "dish"), [True] * 80) | every(("starlink", *FAR), [index >= 20 for index in range(80)])
    assert "4 s on the satellite link" in judge(evidence(pings=late)).findings[0].title


def test_a_wifi_gap_is_not_called_normal_for_starlink():
    result = judge(evidence(pings=every(WHOLE_PATH, [not 60 <= index < 72 for index in range(80)])))
    assert result.warnings == 1 and "normal" not in result.findings[0].title
    assert "between this computer and the router" in result.findings[0].title


def test_loss_before_the_first_visible_step_is_not_pinned_on_the_cable():
    pings = every(("dish", "starlink", *FAR), [index % 3 > 0 for index in range(80)])
    vpn = Network(None, "wg0", vpn=True)
    result = judge(evidence(network=vpn, pings={"gateway": None} | pings))
    assert (result.area, result.confidence) == ("unknown", "low") and "cable" not in result.findings[0].advice


def test_a_dish_that_answers_some_pings_is_not_called_silent():
    pings = CLEAN | every(("dish", "starlink", *FAR), [index % 3 > 0 for index in range(80)])
    result = judge(evidence(dish=None, pings=pings))
    assert result.area == "dish_link" and "not answering" not in result.headline


def test_huge_ping_counts_do_not_break_the_arithmetic():
    assert weigh([(name, Ping(100_000, 50_000)) for name in ("gateway", "dish", "internet")]).step == "gateway"


def test_a_few_lost_pings_are_mentioned():
    answered = [index not in (3, 30, 61) for index in range(80)]
    result = judge(evidence(pings=CLEAN | every(FAR, answered)))
    assert result.ok and any("too few to call a fault" in item.title for item in result.findings)


def test_one_site_is_only_singled_out_when_the_other_is_clean():
    def sites(first, second):
        pings = CLEAN | every(("cloudflare",), [index % first > 0 for index in range(80)])
        return judge(evidence(pings=pings | every(("google",), [index % second > 0 for index in range(80)])))

    assert not any("Only" in item.title for item in sites(9, 11).findings)
    assert any("Only 1.1.1.1" in item.title for item in sites(5, 1000).findings)


# Found by the third adversarial review.

STRAY = [index not in (3, 30) for index in range(80)]
NOTHING = every(("starlink", *FAR), [False] * 80)


@pytest.mark.parametrize("starlink", [Ping(80, 0), Ping(80, 0, [], [False] * 80)])
def test_stray_losses_do_not_turn_an_outage_into_a_recovery(starlink):
    pings = every(("gateway", "dish"), STRAY) | NOTHING | {"starlink": starlink}
    for changes in ({"traffic": DEAD, "dish": {"outage": {"cause": "NO_SATS"}}}, {"traffic": DEAD}, {}):
        result = judge(evidence(pings=pings, **changes))
        assert not result.ok and result.area == "satellite"


def test_a_total_outage_is_never_ok():
    """Whatever else is going on, nothing getting through must not read as working."""
    rng = random.Random(5)  # noqa: S311
    for _ in range(1500):
        count, dead_from = rng.choice((40, 80)), rng.randrange(4)
        pings = {}
        for index, name in enumerate(WHOLE_PATH):
            chance = 0 if index >= dead_from else rng.choice((1, 1, 0.98, 0.95, 0.7))
            answered = [rng.random() < chance for _ in range(count)]
            pings |= {name: None} if rng.random() < 0.1 else every((name,), answered)
            if name == "starlink" and pings[name]:
                pings[name].answered = None  # expired replies do not say which ping they answer
        changes = {
            "traffic": rng.choice((DEAD, DEAD, None)),
            "router": rng.choice(({"alerts": {}}, None)),
            "dish": rng.choice(({"alerts": {}}, {"outage": {"cause": "NO_SATS"}}, {"popPingDropRate": 1}, None)),
            "network": rng.choice((Network("192.168.1.1", "en0", wifi=True), Network(None, "utun4", vpn=True))),
            "dns": rng.choice((Dns(False), None)),
        }
        case = evidence(pings=pings, **changes)
        if changes["traffic"] or any(name in case.pings for name in FAR):
            assert not judge(case).ok, case


def test_a_vpn_that_hides_every_step_but_the_last():
    vpn = Network(None, "utun4", vpn=True)
    pings = dict.fromkeys(("gateway", "dish", "starlink")) | every(FAR, [index % 5 > 0 for index in range(80)])
    result = judge(evidence(network=vpn, router=None, dish=None, pings=pings))
    assert result.area == "unknown" and "VPN" in result.findings[0].advice


@pytest.mark.parametrize("dish", [{"outage": {"cause": "NO_DOWNLINK"}}, {"alerts": {}}])
def test_a_gap_still_open_at_the_last_ping_is_not_over(dish):
    pings = CLEAN | every(("starlink", *FAR), [index < 68 for index in range(80)])
    result = judge(evidence(pings=pings, dish=dish, traffic=WORKS))
    assert (result.ok, result.area) == (False, "satellite")


def test_failing_web_connections_are_never_ok():
    pings = dict.fromkeys(("starlink", *FAR))
    result = judge(evidence(pings=pings, traffic=DEAD))
    assert (result.ok, result.area, result.confidence) == (False, "unknown", "low")


def test_untested_distance_is_not_called_working():
    result = judge(evidence(pings=dict.fromkeys(("starlink", *FAR)), traffic=WORKS))
    assert result.ok and "could not be tested" in result.headline and result.confidence == "medium"


# Found by played users and a second week of recordings.


def test_a_stall_that_outlasts_the_test_is_not_called_a_foreign_network():
    """Seen in 4 of 151 runs on a stalling Wi-Fi: names, pages and 1.1.1.1 worked, and nothing else answered."""
    pings = GONE | {"dish": bad(), "starlink": None}
    unseen = {"pings": pings, "early": GONE | {"dish": bad()}, "router": None, "dish": None}
    result = judge(evidence(**unseen))
    assert "not look like a Starlink" not in result.headline and result.confidence == "low"
    assert "Wi-Fi may be holding data back" in result.findings[0].title
    assert not any("Only 8.8.8.8" in item.title for item in result.findings)
    stray = judge(evidence(**unseen | {"pings": pings | {"dish": bad(19), "google": bad(19)}}))
    assert "not look like a Starlink" not in stray.headline  # one reply slipped through
    cable = Network("192.168.1.1", "en0", "192.168.1.20", wifi=False)
    assert "not look like a Starlink" in judge(evidence(network=cable, **unseen)).headline


def test_a_far_site_is_not_blamed_while_the_first_step_fails():
    result = judge(evidence(pings=GONE, dns=Dns(False)))
    assert result.area == "local" and not any("at its end" in item.title for item in result.findings)
    assert any("Only 8.8.8.8" in item.title for item in judge(evidence(pings={"google": bad()})).findings)


def test_a_stall_explains_why_one_site_still_answers():
    long = judge(evidence(pings=GONE, dns=Dns(False))).findings[0].detail
    assert "Replies from 1.1.1.1 still came" in long and "calmer moment" not in long
    early = judge(evidence(early=GONE, dns=Dns(True, 3700))).findings[0].detail
    assert "the table shows a calmer moment" in early


def test_a_badly_aimed_dish_is_not_made_to_look_like_the_cause():
    aim = {"attitudeEstimationState": "FILTER_CONVERGED", "boresightAzimuthDeg": 0, "boresightElevationDeg": 80}
    aim |= {"desiredBoresightAzimuthDeg": 0.001, "desiredBoresightElevationDeg": 60}
    dish = {"alignmentStats": aim}
    said = [
        [f.detail for f in judge(evidence(dish=dish, **more)).findings if "aimed" in f.title]
        for more in ({}, {"pings": {"google": bad(2)}})
    ]
    assert "no visible harm" in said[0][0] and said[1] == [""]
