"""The dishdoctor terminal command. It needs no internet."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from datetime import datetime
from typing import Any

from . import __version__, app, render, report
from .client import ALLOWED, DeviceError
from .probe import Unsupported


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dishdoctor",
        description="Find out what is wrong with a Starlink connection. Never changes anything.",
    )
    parser.add_argument("--version", action="version", version=f"dishdoctor {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, words: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=words, description=words)
        command.add_argument("--json", action="store_true", help="print JSON instead of text")
        return command

    add("diagnose", "Find which part is at fault right now (20 to 30 seconds).")
    past = add("what-happened", "Explain earlier problems from the router's and dish's own logs.")
    when = past.add_mutually_exclusive_group()
    when.add_argument("--around", default="", metavar="TIME", help="13:45, 1:45pm or '2026-12-21 13:45'")
    when.add_argument(
        "--hours", type=float, help="how far back to look (default 12, most 168), or with --around how long (default 1)"
    )
    add("wifi-devices", "List devices by Wi-Fi quality, worst first.")
    allowed = "; ".join(f"{device}: {', '.join(sorted(names))}" for device, names in ALLOWED.items())
    raw = add("details", f"Show one raw reply with identifiers hidden. {allowed}")
    raw.add_argument("device", choices=sorted(ALLOWED))
    raw.add_argument("request")
    raw.add_argument("path", nargs="?", default="", help="part of the reply, such as eventLog.events")
    words = "Write a report of a wrong answer, for you to read and post. Sends nothing (about 30 seconds)."
    commands.add_parser("report", help=words, description=words)
    commands.add_parser("mcp", help="Run as an MCP server for AI agents.")
    return parser


def _json(value: Any) -> str:
    """Results as JSON, with times readable and seconds rounded. Field names carry the units."""

    def plain(item: Any, key: str = "") -> Any:
        if dataclasses.is_dataclass(item) and not isinstance(item, type):
            item = {part.name: getattr(item, part.name) for part in dataclasses.fields(item)}
        if isinstance(item, dict):
            return {name: plain(part, name) for name, part in item.items()}
        if isinstance(item, list):
            return [plain(part) for part in item]
        if isinstance(item, float):
            if key in ("start", "end"):
                return datetime.fromtimestamp(item).astimezone().isoformat(timespec="seconds")
            return round(item, 3)
        return item

    return json.dumps(plain(value), indent=2)


def main(argv: list[str] | None = None) -> int:
    try:
        code = _run(_parser().parse_args(argv))
        sys.stdout.flush()
        return code
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:  # the reader, such as `head`, had enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0


def _run(args: argparse.Namespace) -> int:
    if args.command == "mcp":
        if sys.stdin.isatty():
            print(
                "dishdoctor: an AI agent starts this command by itself. See the README for how to add it.",
                file=sys.stderr,
            )
            return 2
        from .server import run

        run()
        return 0
    if args.command == "report":
        try:
            print(report.build())
        except (DeviceError, ValueError, Unsupported) as exc:
            print(f"dishdoctor: {exc}", file=sys.stderr)
            return 1
        where = report.where_to_post()
        print(
            "\nNothing was sent. Names and home addresses are removed, but read it before you share it. "
            + (f"Then post it at {where}" if where else "Then post it on the project's page."),
            file=sys.stderr,
        )
        return 0
    try:
        if args.command == "diagnose":
            result: Any = app.diagnose()
            text = render.diagnosis(result)
        elif args.command == "what-happened":
            result, now = app.what_happened(args.around, args.hours)
            text = render.history(result, now)
            result = {
                "headline": render.history_headline(result, now),
                "down_now": any(item.ongoing for item in result.incidents),
                **vars(result),
            }
        elif args.command == "wifi-devices":
            result = app.wifi_devices()
            text = render.wifi(result)
        else:
            result = app.details(args.device, args.request, args.path)
            text = _json(result)
    except (DeviceError, ValueError, Unsupported) as exc:
        print(f"dishdoctor: {exc}", file=sys.stderr)
        return 1
    print(_json(result) if args.json else text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
