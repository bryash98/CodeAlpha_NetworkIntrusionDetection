"""Read Suricata EVE JSON alerts safely.

EVE JSON is one JSON object per line. We only care about ``event_type == "alert"``.
Everything in it can be influenced by an attacker (URLs, user agents, addresses),
so parsing is defensive: bad lines are skipped, never crash the monitor.
"""

import ipaddress
import json
import os
import re
import time
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterator, Optional

SEVERITY_NAMES = {1: "high", 2: "medium", 3: "low"}

_TS = re.compile(
    r"^(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?$"
)


@dataclass(frozen=True)
class Alert:
    time: datetime
    src_ip: str
    src_port: Optional[int]
    dest_ip: str
    dest_port: Optional[int]
    proto: str
    sid: int
    signature: str
    category: str
    severity: int
    action: str = "allowed"

    @property
    def severity_name(self) -> str:
        return SEVERITY_NAMES.get(self.severity, "low")

    def to_dict(self) -> dict:
        data = asdict(self)
        data["time"] = self.time.isoformat()
        data["severity_name"] = self.severity_name
        return data


def parse_timestamp(value: str) -> datetime:
    """Parse Suricata timestamps such as 2026-12-20T15:09:37.123456+0000."""
    match = _TS.match(value or "")
    if not match:
        raise ValueError(f"bad timestamp: {value!r}")
    frac = (match.group("frac") or "0")[:6].ljust(6, "0")
    tz = match.group("tz")
    if tz in (None, "Z"):
        offset = timezone.utc
    else:
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        offset = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
    base = datetime.strptime(match.group("base"), "%Y-%m-%dT%H:%M:%S")
    return base.replace(microsecond=int(frac), tzinfo=offset)


def _port(value) -> Optional[int]:
    return value if isinstance(value, int) and 0 <= value <= 65535 else None


def parse_line(line: str) -> Optional[Alert]:
    """Return an Alert for an EVE alert line, or None for anything else."""
    line = line.strip()
    if not line:
        return None
    try:
        event = json.loads(line)
        if not isinstance(event, dict) or event.get("event_type") != "alert":
            return None
        alert = event["alert"]
        src = str(ipaddress.ip_address(event["src_ip"]))
        dest = str(ipaddress.ip_address(event["dest_ip"]))
        severity = int(alert.get("severity", 3))
        return Alert(
            time=parse_timestamp(event["timestamp"]),
            src_ip=src,
            src_port=_port(event.get("src_port")),
            dest_ip=dest,
            dest_port=_port(event.get("dest_port")),
            proto=str(event.get("proto", "")),
            sid=int(alert.get("signature_id", 0)),
            signature=str(alert.get("signature", "unknown")),
            category=str(alert.get("category", "")),
            severity=severity if severity in SEVERITY_NAMES else 3,
            action=str(alert.get("action", "allowed")),
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def read_alerts(path: str) -> Iterator[Alert]:
    """Yield every alert in an EVE file (batch mode)."""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            alert = parse_line(line)
            if alert:
                yield alert


def follow_lines(
    path: str,
    from_start: bool = False,
    poll: float = 0.5,
    should_stop: Optional[Callable[[], bool]] = None,
    on_idle: Optional[Callable[[], None]] = None,
) -> Iterator[str]:
    """Like ``tail -F``: yield new lines, survive log rotation and truncation."""
    should_stop = should_stop or (lambda: False)
    handle = open(path, "r", encoding="utf-8", errors="replace")
    try:
        if not from_start:
            handle.seek(0, os.SEEK_END)
        inode = os.fstat(handle.fileno()).st_ino
        partial = ""
        while not should_stop():
            chunk = handle.readline()
            if chunk:
                partial += chunk
                if partial.endswith("\n"):
                    yield partial
                    partial = ""
                continue
            if on_idle:
                on_idle()
            time.sleep(poll)
            try:
                stat = os.stat(path)
            except FileNotFoundError:
                continue
            if stat.st_ino != inode or stat.st_size < handle.tell():
                handle.close()  # rotated or truncated: start over on the new file
                handle = open(path, "r", encoding="utf-8", errors="replace")
                inode = os.fstat(handle.fileno()).st_ino
                partial = ""
    finally:
        handle.close()
