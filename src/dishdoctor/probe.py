"""Live checks from this computer: route, ping, DNS and Wi-Fi. Uses only built-in system tools."""

from __future__ import annotations

import json
import math
import os
import random
import re
import secrets
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .values import percentile

MAC = sys.platform == "darwin"
STARLINK_GATEWAY = "100.64.0.1"  # other addresses in 100.64.0.0/10 may be Tailscale or another provider
FAR_TARGET = "1.1.1.1"
MAX_GATEWAY_HOPS = 6

# Looked up at random, because an answer from a cache would hide a broken DNS server.
DNS_NAMES = ("example.com", "example.net", "example.org", "iana.org", "icann.org", "ietf.org", "w3.org", "kernel.org")
# An app that starts an MCP server may pass on a PATH without the system folders.
SYSTEM_FOLDERS = "/sbin:/usr/sbin:/bin:/usr/bin"

_REPLY = re.compile(r"bytes from [0-9.]+.*?seq=(\d+).*?time[=<]([0-9.]+) ?ms")
_EXPIRED = re.compile(r"from ([0-9.]+).*time to live exceeded", re.IGNORECASE)
_SENT = re.compile(r"(\d+) packets transmitted")
_ANY_SEQ = re.compile(r"seq[= ](\d+)")


class Unsupported(RuntimeError):
    """This operating system is not supported."""


@dataclass
class Ping:
    sent: int
    received: int
    times_ms: list[float] = field(default_factory=list)
    answered: list[bool] | None = None  # in the order sent, when ping's output shows it

    def __add__(self, other: Ping) -> Ping:
        both = None if self.answered is None or other.answered is None else self.answered + other.answered
        return Ping(self.sent + other.sent, self.received + other.received, self.times_ms + other.times_ms, both)

    @property
    def loss(self) -> float:
        return 1 - self.received / self.sent if self.sent else 1.0

    @property
    def median(self) -> float | None:
        return statistics.median(self.times_ms) if self.times_ms else None

    @property
    def p95(self) -> float | None:
        return percentile(self.times_ms, 0.95) if self.times_ms else None


@dataclass
class Network:
    """How this computer reaches the internet."""

    gateway: str | None = None
    interface: str | None = None
    address: str | None = None
    wifi: bool = False
    vpn: bool = False
    self_assigned: bool = False  # joined a network, but was never given an address
    readable: bool = True  # False when the system commands that describe the network could not run


@dataclass
class WifiReading:
    """This computer's own view of its Wi-Fi."""

    signal_dbm: int | None
    noise_dbm: int | None

    @property
    def snr(self) -> int | None:
        if self.signal_dbm is None or self.noise_dbm is None:
            return None
        return self.signal_dbm - self.noise_dbm


@dataclass
class Dns:
    ok: bool
    ms: float | None = None


@dataclass
class Output:
    out: str
    err: str = ""
    ran: bool = True


def _run(command: list[str], timeout: float) -> Output:
    def text(raw: bytes | None) -> str:
        return (raw or b"").decode(errors="replace")

    tool = shutil.which(command[0]) or shutil.which(command[0], path=SYSTEM_FOLDERS)
    if not tool:
        return Output("", f"{command[0]} was not found", ran=False)
    try:
        done = subprocess.run(  # stdin is closed because the MCP server talks to its client over stdin
            [tool, *command[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},  # the replies are read by their English wording
        )
    except subprocess.TimeoutExpired as exc:
        return Output(text(exc.stdout), text(exc.stderr))
    except OSError as exc:
        return Output("", str(exc), ran=False)
    return Output(text(done.stdout), text(done.stderr))


def _ping_command(target: str, count: int, interval: float, ttl: int | None) -> list[str]:
    # On macOS, expired replies do not count as answers, so ping waits for the deadline when a TTL is set.
    # On Linux, a deadline would make ping stop at the first expired reply, so limit the wait per reply instead.
    deadline = str(math.ceil(count * interval) + 1)
    if MAC:
        limit = ["-m", str(ttl)] if ttl else []
        # Without -k BE, macOS sends pings in the fast lane for control traffic. Wi-Fi was seen to hold everything else
        # back for seconds while such pings took 10 ms.
        lane = ["-k", "BE"]
        return ["ping", "-n", *lane, "-c", str(count), "-i", str(interval), "-t", deadline, *limit, target]
    limit = ["-t", str(ttl)] if ttl else []
    return ["ping", "-n", "-c", str(count), "-i", str(interval), "-W", "1", *limit, target]


def _sent(output: str, count: int) -> int:
    """How many pings went out. If ping was cut short there is no summary, so use the last number it mentioned."""
    summary = _SENT.search(output)
    if summary:
        return int(summary.group(1))
    return min(count, max((int(seq) for seq in _ANY_SEQ.findall(output)), default=count - 1) + 1)


def parse_ping(output: str, count: int) -> Ping:
    times: dict[int, float] = {}
    for match in _REPLY.finditer(output):  # a duplicate reply must not make up for a lost one
        times.setdefault(int(match.group(1)), float(match.group(2)))
    sent = max(_sent(output, count), len(times))
    first = 0 if 0 in times or (MAC and sent not in times) else 1  # macOS and busybox count from 0, Linux from 1
    return Ping(sent, len(times), list(times.values()), [seq in times for seq in range(first, first + sent)])


def parse_expired(output: str, count: int) -> Ping:
    """Count replies from Starlink's gateway to pings that were sent with a short TTL."""
    ours = sum(match.group(1) == STARLINK_GATEWAY for match in _EXPIRED.finditer(output))
    sent = _sent(output, count)
    return Ping(sent, min(ours, sent))


def ping(target: str, count: int = 20, interval: float = 0.25) -> Ping | None:
    """Ping one address. None means ping could not run, which says nothing about the network."""
    result = _run(_ping_command(target, count, interval, None), count * interval + 6)
    return parse_ping(result.out, count) if result.ran else None


def find_gateway_ttl() -> int | None:
    """Count the hops to Starlink's gateway. It ignores normal pings but reports expired ones."""

    def probe(ttl: int) -> bool:
        result = _run(_ping_command(FAR_TARGET, 5, 0.25, ttl), 6)  # five, so that a lossy link still shows it
        return parse_expired(result.out, 5).received > 0

    hops = range(1, MAX_GATEWAY_HOPS + 1)
    with ThreadPoolExecutor(len(hops)) as pool:
        for ttl, found in zip(hops, pool.map(probe, hops), strict=True):
            if found:
                return ttl
    return None


def tailscale_filters() -> bool:
    """On Linux, Tailscale drops what Starlink's gateway sends, because both use addresses in 100.64.0.0/10."""
    return not MAC and Path("/sys/class/net/tailscale0").exists()


def ping_gateway(ttl: int, count: int = 20, interval: float = 0.25) -> Ping | None:
    result = _run(_ping_command(FAR_TARGET, count, interval, ttl), count * interval + 6)
    return parse_expired(result.out, count) if result.ran else None


def _mac_network() -> Network:
    result = Network()
    route = _run(["route", "-n", "get", "default"], 5)
    result.readable = route.ran
    found = dict(re.findall(r"^\s*(gateway|interface): (\S+)", route.out, re.MULTILINE))
    if not found:
        six = _run(["route", "-n", "get", "-inet6", "default"], 5).out
        found = dict(re.findall(r"^\s*(interface): (\S+)", six, re.MULTILINE))
    result.gateway, result.interface = found.get("gateway"), found.get("interface")
    if (result.interface or "").startswith(("utun", "ppp", "ipsec")):
        result.vpn = True
        table = _run(["netstat", "-rnf", "inet"], 5).out
        physical = re.search(r"^default\s+(\S+)\s+\S+\s+(en\d+)", table, re.MULTILINE)
        result.gateway = None  # the tunnel's own address is not part of the home network
        if physical:
            result.gateway, result.interface = physical.groups()
    ports = _run(["networksetup", "-listallhardwareports"], 5).out
    wifi = re.search(r"Hardware Port: Wi-Fi\s+Device: (\S+)", ports)
    result.wifi = bool(wifi and wifi.group(1) == result.interface)
    if wifi and not result.interface and "inet 169.254." in _run(["ifconfig", wifi.group(1)], 5).out:
        result.interface, result.wifi, result.self_assigned = wifi.group(1), True, True
    return result


def _linux_network() -> Network:
    result = Network()
    routes = _run(["ip", "-4", "route", "show", "default"], 5)
    result.readable = routes.ran
    lines = routes.out.splitlines() or _run(["ip", "-6", "route", "show", "default"], 5).out.splitlines()
    for line in lines:  # "default via A dev B", "default dev wg0", or "nexthop via A dev B" under a bare "default"
        device = re.search(r"\bdev (\S+)", line)
        if not device or "linkdown" in line:
            continue
        via = re.search(r"\bvia ([0-9.]+)\b", line)
        result.gateway, result.interface = via and via.group(1), device.group(1)
        break
    result.vpn = (result.interface or "").startswith(("tun", "wg", "ppp", "tailscale"))
    result.wifi = (result.interface or "").startswith("wl")
    return result


def network() -> Network:
    """Find the default gateway, and whether it is reached over Wi-Fi or a VPN."""
    if MAC:
        result = _mac_network()
    elif sys.platform.startswith("linux"):
        result = _linux_network()
    else:
        raise Unsupported(f"dishdoctor runs on macOS and Linux, not {sys.platform}")
    if result.gateway and not re.fullmatch(r"[0-9.]+", result.gateway):
        result.gateway = None
    if result.gateway:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe_socket:
            try:  # connecting a UDP socket sends nothing; it only picks the local address
                probe_socket.connect((result.gateway, 9))
                result.address = probe_socket.getsockname()[0]
            except OSError:
                pass
    result.self_assigned = result.self_assigned or (result.address or "").startswith("169.254.")
    return result


def wifi_reading(interface: str | None) -> WifiReading | None:
    """Read Wi-Fi quality. On macOS this scans, which slows pings, so never run it beside them."""
    if not MAC or not interface:
        return None
    try:
        report = json.loads(_run(["system_profiler", "SPAirPortDataType", "-json"], 10).out)
        cards = report["SPAirPortDataType"][0]["spairport_airport_interfaces"]
        link = next(c["spairport_current_network_information"] for c in cards if c.get("_name") == interface)
    except (ValueError, KeyError, IndexError, StopIteration):
        return None
    levels = re.findall(r"-?\d+", link.get("spairport_signal_noise", ""))
    return WifiReading(
        signal_dbm=int(levels[0]) if levels else None,
        noise_dbm=int(levels[1]) if len(levels) > 1 else None,
    )


def dns_system(host: str = "", timeout: float = 4.0) -> Dns:
    """Look a name up the way ordinary apps do."""
    host = host or random.choice(DNS_NAMES)  # noqa: S311 (not a secret)
    took: list[float] = []

    def look_up() -> None:
        started = time.monotonic()
        try:
            socket.getaddrinfo(host, 443)
        except OSError:
            return
        took.append((time.monotonic() - started) * 1000)

    # A lookup cannot be cancelled. A daemon thread lets the program exit while one is still stuck.
    worker = threading.Thread(target=look_up, daemon=True)
    worker.start()
    worker.join(timeout)
    return Dns(True, took[0]) if took else Dns(False)


def dns_direct(server: str, host: str = "", timeout: float = 2.0, tries: int = 2) -> Dns:
    """Ask one DNS server directly, skipping this computer's settings and cache."""
    host = host or random.choice(DNS_NAMES)  # noqa: S311 (not a secret)
    labels = b"".join(bytes([len(part)]) + part.encode() for part in host.split("."))
    for _ in range(tries):
        ident = secrets.randbits(16)
        query = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(timeout)
            started = time.monotonic()
            try:
                client.connect((server, 53))
                client.send(query)
                reply = client.recv(1500)
            except OSError:
                continue
        if len(reply) >= 12:
            got, flags, _, answers = struct.unpack(">HHHH", reply[:8])
            if got == ident and flags & 0x000F == 0 and answers:
                return Dns(True, (time.monotonic() - started) * 1000)
    return Dns(False)
