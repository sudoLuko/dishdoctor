"""Does real web traffic work? Ping alone cannot say: some networks block it, and sign-in pages let it through.

This opens connections to Cloudflare and Google, and fetches one empty page that phones use for the same purpose.
No account, cookie, name or other identifying header is sent.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

LIMIT_S = 3.0
# Addresses rather than names, so that broken DNS does not look like an outage. Two separate companies.
SITES_V4 = (("1.1.1.1", "one.one.one.one"), ("8.8.8.8", "dns.google"))
SITES_V6 = (("2606:4700:4700::1111", "one.one.one.one"), ("2001:4860:4860::8888", "dns.google"))
SIGN_IN_TEST = ("connectivitycheck.gstatic.com", "/generate_204")


@dataclass
class Traffic:
    opened: bool  # at least one site accepted a secure connection over IPv4
    verified: bool | None = None  # it proved to be the real site; None if that could not be judged
    ipv6: bool | None = None  # None when this network does not offer IPv6
    sign_in_page: bool | None = None  # None when the test page did not load at all

    @property
    def works(self) -> bool:
        """Something on this network can accept a connection and pose as any site, so an open port is not enough."""
        return self.opened and self.verified is not False


def _together(jobs: dict[str, Callable[[], Any]], limit: float) -> dict[str, Any]:
    """Run jobs side by side until one shared deadline. A failed or stuck job is left out."""
    done: dict[str, Any] = {}

    def run(key: str, job: Callable[[], Any]) -> None:
        try:
            done[key] = job()
        except (OSError, http.client.HTTPException, ValueError):
            return

    # Daemon threads, so a stuck connection cannot hold the program open.
    threads = [threading.Thread(target=run, args=item, daemon=True) for item in jobs.items()]
    end = time.monotonic() + limit
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0.0, end - time.monotonic()))
    return dict(done)


def _site(address: str, name: str, port: int, limit: float) -> bool | None:
    """Whether the certificate is right, or None if this computer cannot judge it. Raises if the connection fails."""
    context = ssl.create_default_context()
    can_judge = bool(context.cert_store_stats()["x509_ca"])
    if not can_judge:  # this Python has no root certificates, which is not the network's fault
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((address, port), timeout=limit) as raw:
        try:
            with context.wrap_socket(raw, server_hostname=name):
                return True if can_judge else None
        except ssl.SSLCertVerificationError:
            return False


def _opens(address: str, port: int, limit: float) -> bool:
    socket.create_connection((address, port), timeout=limit).close()
    return True


def _signed_out(limit: float) -> bool | None:
    host, path = SIGN_IN_TEST
    connection = http.client.HTTPConnection(host, 80, timeout=limit)
    try:
        connection.request("GET", path)
        status = connection.getresponse().status
    finally:
        connection.close()
    if status == 204:
        return False
    return True if status in (200, 511) or 300 <= status < 400 else None


def has_ipv6() -> bool:
    """Whether this computer has a public IPv6 address. Sends nothing."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect((SITES_V6[0][0], 9))
            return probe.getsockname()[0][:1] in ("2", "3")
    except OSError:
        return False


def check(limit: float = LIMIT_S, port: int = 443) -> Traffic:
    jobs: dict[str, Callable[[], Any]] = {"page": lambda: _signed_out(limit)}
    for address, name in SITES_V4:
        jobs[f"v4 {address}"] = lambda address=address, name=name: _site(address, name, port, limit)
    offers_v6 = has_ipv6()
    if offers_v6:
        for address, _ in SITES_V6:
            jobs[f"v6 {address}"] = lambda address=address: _opens(address, port, limit)
    done = _together(jobs, limit)
    proofs = [value for key, value in done.items() if key.startswith("v4")]
    return Traffic(
        opened=bool(proofs),
        verified=True if True in proofs else False if False in proofs else None,
        ipv6=any(key.startswith("v6") for key in done) if offers_v6 else None,
        sign_in_page=done.get("page"),
    )
