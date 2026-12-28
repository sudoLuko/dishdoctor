"""Read-only client for the local API on a Starlink dish or router.

Every request goes through Device.get(), which refuses anything not in ALLOWED.
The API layout is read from the device itself, so a firmware update that renumbers
or adds fields does not need a new release.
"""

from __future__ import annotations

import os
import socket
from typing import Any

# If a ping command starts while gRPC connects, gRPC's care for forks can freeze everything for a minute.
# Nothing here goes on using gRPC in a forked process, so that care is not needed. It is read during the import.
os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "0")

import grpc
from google.protobuf.json_format import MessageToDict
from yagrc import reflector

from . import redact
from .values import SILENT

SERVICE = "SpaceX.API.Device.Device"
DISH_TARGET = "192.168.100.1:9200"
ROUTER_TARGET = "192.168.1.1:9000"

# Requests that only read, take no arguments, and were seen to work on real hardware.
# Never add a request that sets, starts, clears, resets or tests something.
ALLOWED: dict[str, frozenset[str]] = {
    "dish": frozenset(
        {
            "get_status",
            "get_device_info",
            "get_history",
            "get_diagnostics",
            "dish_get_config",
            "dish_get_obstruction_map",
        }
    ),
    "router": frozenset(
        {
            "get_status",
            "get_device_info",
            "get_history",
            "get_diagnostics",
            "get_ping",
            "get_network_interfaces",
            "get_radio_stats",
            "wifi_get_clients",
        }
    ),
}

_KINDS = {
    grpc.StatusCode.PERMISSION_DENIED: "denied",
    grpc.StatusCode.UNAUTHENTICATED: "denied",
    grpc.StatusCode.UNIMPLEMENTED: "unsupported",
    grpc.StatusCode.UNAVAILABLE: "unreachable",
    grpc.StatusCode.DEADLINE_EXCEEDED: "timeout",
}


_WORDS = {
    "denied": "permission denied",
    "unsupported": "not supported",
    "unreachable": "no connection",
    "timeout": "no reply in time",
    "error": "an error",
}


class NotAllowed(ValueError):
    """The request is not on the read-only list."""


class DeviceError(Exception):
    """A request failed. `kind` is unreachable, timeout, denied, unsupported or error."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


class Device:
    """One dish or router. Blocking; not safe to share between threads."""

    def __init__(self, role: str, target: str, timeout: float = 6.0) -> None:
        if role not in ALLOWED:
            raise ValueError(f"unknown device {role!r}")
        self.role, self.target, self.timeout = role, target, timeout
        self._channel: grpc.Channel | None = None
        self._stub: Any = None
        self._request_class: Any = None

    def __enter__(self) -> Device:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._channel is not None:
            self._channel.close()
        self._channel = self._stub = self._request_class = None

    def get(self, request: str) -> dict[str, Any]:
        """Send one allowed request and return its reply as a plain dict."""
        if request not in ALLOWED[self.role]:
            raise NotAllowed(
                f"{redact.name(request)!r} is not on the read-only list for the {self.role}. "
                f"Allowed: {', '.join(sorted(ALLOWED[self.role]))}"
            )
        try:
            self._connect()
            message = self._request_class()
            getattr(message, request).SetInParent()
            reply = self._stub.Handle(message, timeout=self.timeout)
        except grpc.RpcError as exc:
            self.close()
            code = exc.code() if isinstance(exc, grpc.Call) else None
            kind = _KINDS.get(code, "error")
            said = redact.name(exc.details() if isinstance(exc, grpc.Call) else "", 80)
            reason = f' (it said "{said}")' if said else ""
            raise DeviceError(kind, f"the {self.role} answered {request} with: {_WORDS[kind]}{reason}") from exc
        except (AttributeError, KeyError, reflector.ServiceError) as exc:
            self.close()
            raise DeviceError("unsupported", f"{self.role} does not know {request}") from exc
        except DeviceError:
            raise
        except Exception as exc:  # the device describes its own replies, so a bad description can fail in any way
            self.close()
            message = f"the {self.role} sent something that could not be read ({type(exc).__name__})"
            raise DeviceError("error", message) from None
        for name, value in MessageToDict(reply).items():
            if name != "apiVersion" and isinstance(value, dict):
                return value
        return {}

    def _connect(self) -> None:
        if self._stub is not None:
            return
        host, _, port = self.target.rpartition(":")
        try:  # gRPC can take 20 seconds to give up on a silent address
            socket.create_connection((host, int(port)), timeout=2.5).close()
        except OSError as exc:
            raise DeviceError("unreachable", f"no answer from the {self.role} at {redact.text(self.target)}") from exc
        self._channel = grpc.insecure_channel(
            self.target,
            options=[("grpc.enable_http_proxy", 0), ("grpc.max_receive_message_length", 16 * 1024 * 1024)],
        )
        try:  # the schema request below would wait 10 seconds for a device that accepts and then says nothing
            grpc.channel_ready_future(self._channel).result(timeout=min(3.0, self.timeout))
        except grpc.FutureTimeoutError as exc:
            self.close()
            message = f"the {self.role} at {redact.text(self.target)} {SILENT}"
            raise DeviceError("timeout", message) from exc
        reflection = reflector.GrpcReflectionClient()
        reflection.load_protocols(self._channel, symbols=[SERVICE])
        self._request_class = reflection.message_class("SpaceX.API.Device.Request")
        self._stub = reflection.service_stub_class(SERVICE)(self._channel)
