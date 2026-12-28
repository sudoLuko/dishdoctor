"""Remove identifying values, and make text from devices safe to show.

Agents send what they read to an AI provider, so this runs on everything a device says.
Home addresses such as 192.168.1.20 are kept, because they are needed to tell devices apart.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import unquote

HIDDEN = "<hidden>"
LONGEST = 10_000  # characters kept of any one text

# Case matters: "clientId" is an identifier, but "gpsValid" is not.
_KEY = re.compile(
    r"^(id|(?!prodId|vendorId)\w*[a-z0-9]Ids?|generationNumber|serial\w*|"
    r"mac|mac(Address|Wan|Lan)|\w*Mac(Address)?|\w*[bB]ssid|\w*[sS]sid(?!Count)\w*|\w*[nN]etworkName\w*|"
    r"(lat|lon|alt|\w*[lL]atitude|\w*[lL]ongitude|\w*[aA]ltitude)|lla|ecef|location|countryCode|utcOffsetS|"
    r"ned2dishQuaternion|publicIpv[46]|\w*WanAddress(es)?|"
    r"\w*([pP]assword|[pP]assphrase|[pP]sk|[sS]ecret|[tT]oken|[cC]ertificate|[cC]redentials?)|"
    r"key|\w*Key|cert|\w*Cert|\w*Ca|\w*CaBase64)$"
)
_DEVICE_ID = re.compile(r"ut[0-9a-f]{8}-[0-9a-f-]{8,}|Router-[0-9a-f]{8,}", re.IGNORECASE)
_MACS = [
    re.compile(r"(?<![0-9a-f])[0-9a-f]{2}(?:([:\-_. ])[0-9a-f]{2})(?:\1[0-9a-f]{2}){4}(?![0-9a-f])", re.IGNORECASE),
    re.compile(r"(?<![0-9a-f.])[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?![0-9a-f.])", re.IGNORECASE),
    # Twelve plain digits are more likely a byte count, so this form needs a letter.
    # A name may run into it, as in "SonosZP949F3E123456".
    re.compile(r"(?<![0-9a-f])(?=[0-9]*[a-f])[0-9a-f]{12}(?![0-9a-f])", re.IGNORECASE),
    re.compile(
        r"(?<![0-9a-f])(?=[a-f\-:]*[0-9])(?=[0-9\-:]*[a-f])[0-9a-f]{6}[\-:][0-9a-f]{6}(?![0-9a-f])", re.IGNORECASE
    ),
]
_IPV4 = re.compile(r"(?<!\d)\d{1,3}(?:([.\-_])\d{1,3})(?:\1\d{1,3}){2}(?!\d)")
_COLON_RUN = re.compile(r"[0-9a-f:.]{2,}", re.IGNORECASE)
_HOME = [ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]

# Characters that show as nothing but are not in Unicode's "format" or "control" groups.
_BLANKS = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}


def _visible(char: str) -> str:
    code = ord(char)
    if char in "\t\n\r\v\f\x85\u2028\u2029":
        return " "
    if unicodedata.category(char) in ("Cc", "Cf", "Co", "Cn", "Cs") or code in _BLANKS:
        return ""
    if 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF:  # variation selectors can carry hidden data
        return ""
    return char


def _ipv4(match: re.Match[str]) -> str:
    octets = [int(part) for part in re.split(r"[.\-_]", match.group())]
    if max(octets) > 255:
        return match.group()
    address = ipaddress.IPv4Address(bytes(octets))
    return match.group() if any(address in net for net in _HOME) else HIDDEN


def _ipv6(match: re.Match[str]) -> str:
    """Hide anything shaped like IPv6, even local: those can contain a MAC. Leave times such as 12:34:56."""
    run = match.group()
    shaped = "::" in run or run.count(":") >= 7
    return HIDDEN if shaped and any(char.isdigit() for char in run) else run


def text(value: str) -> str:
    """Clean text from a device: one line, no invisible characters, no identifiers."""
    if len(value) > LONGEST:  # cut at a space, so that part of an address is never left behind
        value = value[:LONGEST].rpartition(" ")[0] + " [shortened]"
    value = "".join(map(_visible, value))
    if "%" in value:
        value = "".join(map(_visible, unquote(value)))
    value = _DEVICE_ID.sub(HIDDEN, value)
    for pattern in _MACS:
        value = pattern.sub(HIDDEN, value)
    return _IPV4.sub(_ipv4, _COLON_RUN.sub(_ipv6, value))


def code(value: Any) -> str:
    """A code word such as NO_SATS. Anything else found where a code belongs is not repeated."""
    word = str(value)
    return text(word) if re.fullmatch(r"\w{1,60}", word, re.ASCII) else "unreadable"


def name(value: Any, limit: int = 40) -> str:
    """Make a device name safe to print inside double quotes. Whoever owns the device chose it."""
    # Hide first and shorten second, or the cut could leave part of an address behind.
    return " ".join(text(str(value or "")).replace('"', "'").split())[:limit].strip()


def data(value: Any) -> Any:
    """Clean a whole decoded reply, including its keys."""
    if isinstance(value, dict):
        shown: dict[str, Any] = {}
        for key, item in value.items():
            label = first = name(key, 80)
            number = 1
            while label in shown:  # hiding can make two keys the same, and neither value should vanish
                number += 1
                label = f"{first} {number}"
            shown[label] = HIDDEN if _KEY.match(key) else data(item)
        return shown
    if isinstance(value, list):
        return [data(item) for item in value]
    return text(value) if isinstance(value, str) else value
