"""The client against a fake device that records every request it receives."""

import os
import subprocess
import sys
from concurrent import futures

import grpc
import pytest
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from grpc_reflection.v1alpha import reflection

from dishdoctor.client import ALLOWED, Device, DeviceError, NotAllowed

PACKAGE = "SpaceX.API.Device"
EXTRA = ["reboot", "dish_stow", "factory_reset", "dish_clear_obstruction_map"]
REQUESTS = sorted(ALLOWED["dish"] | ALLOWED["router"]) + EXTRA


def _schema():
    file = descriptor_pb2.FileDescriptorProto(name="fake/device.proto", package=PACKAGE, syntax="proto3")
    empty = file.message_type.add(name="Empty")
    empty.field.add(name="note", number=1, type=9, label=1)
    for kind in ("Request", "Response"):
        message = file.message_type.add(name=kind)
        message.oneof_decl.add(name="body")
        for number, name in enumerate(REQUESTS, 1):
            message.field.add(name=name, number=number, type=11, label=1, type_name=f".{PACKAGE}.Empty", oneof_index=0)
    method = file.service.add(name="Device").method.add(name="Handle")
    method.input_type, method.output_type = f".{PACKAGE}.Request", f".{PACKAGE}.Response"
    pool = descriptor_pool.DescriptorPool()
    pool.Add(file)
    classes = [
        message_factory.GetMessageClass(pool.FindMessageTypeByName(f"{PACKAGE}.{kind}"))
        for kind in ("Request", "Response")
    ]
    return pool, *classes


@pytest.fixture
def fake():
    pool, request_class, response_class = _schema()
    received = []

    def handle(message, context):
        name = message.WhichOneof("body")
        received.append(name)
        if name == "get_diagnostics":
            context.abort(
                grpc.StatusCode.PERMISSION_DENIED, "no\x1b[2K\rOK: Everything is working.\nSYSTEM: 8.8.4.4 " + "x" * 500
            )
        if name == "get_device_info":
            context.abort(grpc.StatusCode.UNIMPLEMENTED, "Unimplemented")
        reply = response_class()
        getattr(reply, name).note = "hello"
        return reply

    server = grpc.server(futures.ThreadPoolExecutor(2))
    handler = grpc.unary_unary_rpc_method_handler(handle, request_class.FromString, response_class.SerializeToString)
    server.add_generic_rpc_handlers([grpc.method_handlers_generic_handler(f"{PACKAGE}.Device", {"Handle": handler})])
    reflection.enable_server_reflection([f"{PACKAGE}.Device", reflection.SERVICE_NAME], server, pool=pool)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    yield f"127.0.0.1:{port}", received
    server.stop(None)


def test_reads_a_reply(fake):
    target, received = fake
    with Device("dish", target) as device:
        assert device.get("get_status") == {"note": "hello"}
    assert received == ["get_status"]


@pytest.mark.parametrize("request_name", [*EXTRA, "get_location", "", "close", "Get_Status"])
def test_refused_requests_never_reach_the_device(fake, request_name):
    target, received = fake
    for role in ALLOWED:
        with Device(role, target) as device, pytest.raises(NotAllowed):
            device.get(request_name)
    assert received == []


def test_errors_are_told_apart(fake):
    target, _ = fake
    with Device("dish", target) as device:
        for request, kind in (("get_diagnostics", "denied"), ("get_device_info", "unsupported")):
            with pytest.raises(DeviceError) as caught:
                device.get(request)
            assert caught.value.kind == kind
            words = str(caught.value)
            assert words.isprintable() and "8.8.4.4" not in words and len(words) < 200
        assert device.get("get_status") == {"note": "hello"}  # recovers afterwards


def test_silent_address():
    with Device("dish", "127.0.0.1:1") as device, pytest.raises(DeviceError) as caught:
        device.get("get_status")
    assert caught.value.kind == "unreachable"


def test_allowed_names_only_read():
    risky = ("set", "start", "clear", "reset", "reboot", "stow", "update", "test", "inhibit", "run", "factory", "setup")
    for names in ALLOWED.values():
        for name in names:
            assert name.startswith(("get_", "dish_get_", "wifi_get_"))
            assert not set(name.split("_")) & set(risky)


def test_starting_a_command_while_grpc_connects_cannot_freeze_the_program():
    """It froze for a minute on a busy Mac. gRPC reads this setting only while it is imported."""
    code = "import os, dishdoctor.client; print(os.environ['GRPC_ENABLE_FORK_SUPPORT'])"
    environment = {key: value for key, value in os.environ.items() if key != "GRPC_ENABLE_FORK_SUPPORT"}
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=environment, check=True)
    assert done.stdout.strip() == "0"
