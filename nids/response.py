"""Automated response: temporarily block sources that keep triggering alerts.

Safety design
-------------
* DRY-RUN BY DEFAULT. Nothing touches the firewall unless ``enforce=True``.
* Every address is validated with ``ipaddress`` and commands are passed as a list
  (no shell), so alert data can never inject commands.
* Whitelist (CIDRs allowed) plus built-in protection for loopback/multicast addresses.
* Blocks expire after ``ttl`` seconds. Source addresses in TCP SYN floods can be
  spoofed, so permanent blocks would let an attacker lock out legitimate hosts.
"""

import ipaddress
import subprocess
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional

from .parser import Alert

# How many "points" each alert is worth, by Suricata severity (1 = high).
SEVERITY_POINTS = {1: 5, 2: 3, 3: 1}


@dataclass(frozen=True)
class Action:
    kind: str          # "block" or "unblock"
    ip: str
    reason: str
    executed: bool     # True only if the firewall command really ran and succeeded
    dry_run: bool


def _default_runner(cmd: List[str]) -> bool:
    try:
        result = subprocess.run(cmd, check=False, capture_output=True, timeout=10)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class Responder:
    def __init__(
        self,
        threshold: int = 10,
        window: int = 60,
        ttl: int = 3600,
        enforce: bool = False,
        whitelist: Iterable[str] = (),
        runner: Callable[[List[str]], bool] = _default_runner,
        clock: Callable[[], float] = time.time,
    ):
        self.threshold = threshold
        self.window = window
        self.ttl = ttl
        self.enforce = enforce
        self.runner = runner
        self.clock = clock
        self.whitelist = [ipaddress.ip_network(item, strict=False) for item in whitelist]
        self._events: Dict[str, deque] = defaultdict(deque)   # ip -> (timestamp, points)
        self.blocked: Dict[str, float] = {}                   # ip -> time it was blocked

    # ---------- decisions ----------
    def is_protected(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
            return True
        return any(addr in net for net in self.whitelist)

    def score(self, ip: str) -> int:
        return sum(points for _, points in self._events[ip])

    def handle(self, alert: Alert) -> Optional[Action]:
        """Feed one alert; returns an Action when this alert causes a block."""
        ip = alert.src_ip
        if self.is_protected(ip) or ip in self.blocked:
            return None
        now = alert.time.timestamp()
        events = self._events[ip]
        events.append((now, SEVERITY_POINTS.get(alert.severity, 1)))
        while events and events[0][0] < now - self.window:
            events.popleft()
        total = self.score(ip)
        if total >= self.threshold:
            reason = f"score {total} >= {self.threshold} in {self.window}s (last: {alert.signature})"
            return self._block(ip, reason)
        return None

    def expire(self) -> List[Action]:
        """Remove blocks older than ttl. Call regularly."""
        now = self.clock()
        actions = []
        for ip, blocked_at in list(self.blocked.items()):
            if now - blocked_at >= self.ttl:
                actions.append(self._unblock(ip, f"block expired after {self.ttl}s"))
        return actions

    # ---------- firewall ----------
    @staticmethod
    def command(op: str, ip: str) -> List[str]:
        addr = ipaddress.ip_address(ip)          # raises ValueError on anything odd
        tool = "ip6tables" if addr.version == 6 else "iptables"
        flag = "-I" if op == "add" else "-D"
        return [tool, flag, "INPUT", "-s", str(addr), "-j", "DROP"]

    def _block(self, ip: str, reason: str) -> Action:
        executed = self.enforce and self.runner(self.command("add", ip))
        self.blocked[ip] = self.clock()
        self._events.pop(ip, None)
        return Action("block", ip, reason, executed, not self.enforce)

    def _unblock(self, ip: str, reason: str) -> Action:
        executed = self.enforce and self.runner(self.command("del", ip))
        self.blocked.pop(ip, None)
        return Action("unblock", ip, reason, executed, not self.enforce)

    def release_all(self) -> List[Action]:
        """Remove every block we added (call on shutdown)."""
        return [self._unblock(ip, "monitor stopped") for ip in list(self.blocked)]
