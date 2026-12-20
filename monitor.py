#!/usr/bin/env python3
"""
Real-time alert monitor for Suricata (EVE JSON) with automated response.

    python3 monitor.py --eve /var/log/suricata/eve.json --follow          # watch live, dry-run
    sudo python3 monitor.py --eve /var/log/suricata/eve.json --follow --enforce
    python3 monitor.py --eve sample/eve_sample.json                       # analyse a file once

Without --follow the file is analysed once and NOTHING is ever blocked, so replaying
old logs can never touch your firewall.
"""

import argparse
import os
import signal
import sys
from collections import Counter

from nids.parser import Alert, follow_lines, parse_line, read_alerts
from nids.response import Action, Responder

COLORS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m"}
RESET = "\033[0m"


def colorize(text: str, level: str, enabled: bool) -> str:
    return f"{COLORS.get(level, '')}{text}{RESET}" if enabled else text


def format_alert(alert: Alert, color: bool) -> str:
    stamp = alert.time.astimezone().strftime("%H:%M:%S")
    src = f"{alert.src_ip}:{alert.src_port}" if alert.src_port is not None else alert.src_ip
    dst = f"{alert.dest_ip}:{alert.dest_port}" if alert.dest_port is not None else alert.dest_ip
    level = alert.severity_name.upper()
    line = f"[{stamp}] {level:<6} {alert.signature}  {src} -> {dst} ({alert.proto})"
    return colorize(line, alert.severity_name, color)


def format_action(action: Action) -> str:
    mode = "DRY-RUN" if action.dry_run else ("DONE" if action.executed else "FAILED")
    return f"    >> RESPONSE {action.kind.upper()} {action.ip} [{mode}] {action.reason}"


class Stats:
    def __init__(self):
        self.total = 0
        self.by_severity = Counter()
        self.by_source = Counter()
        self.by_signature = Counter()

    def add(self, alert: Alert):
        self.total += 1
        self.by_severity[alert.severity_name] += 1
        self.by_source[alert.src_ip] += 1
        self.by_signature[alert.signature] += 1

    def print_summary(self):
        print("\n" + "=" * 64)
        print(f"Total alerts: {self.total}")
        if self.total:
            sev = ", ".join(f"{k}={v}" for k, v in self.by_severity.most_common())
            print(f"By severity : {sev}")
            print("Top sources :", ", ".join(f"{ip}({n})" for ip, n in self.by_source.most_common(5)))
            print("Top rules   :")
            for sig, n in self.by_signature.most_common(5):
                print(f"   {n:>5}  {sig}")
        print("=" * 64)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Suricata EVE alert monitor with automated response.")
    p.add_argument("--eve", default="/var/log/suricata/eve.json", help="path to eve.json")
    p.add_argument("--follow", action="store_true", help="keep watching the file for new alerts")
    p.add_argument("--from-start", action="store_true", help="with --follow, process existing lines first")
    p.add_argument("--enforce", action="store_true",
                   help="really run iptables (needs root; only works with --follow). Default is dry-run")
    p.add_argument("--threshold", type=int, default=10,
                   help="block when a source reaches this score (high=5, medium=3, low=1 points per alert)")
    p.add_argument("--window", type=int, default=60, help="scoring window in seconds")
    p.add_argument("--ttl", type=int, default=3600, help="unblock after this many seconds")
    p.add_argument("--whitelist", default="", help="comma separated IPs/CIDRs that are never blocked")
    p.add_argument("--min-severity", type=int, choices=(1, 2, 3), default=3,
                   help="only show alerts at least this severe (1 = high only)")
    p.add_argument("--no-color", action="store_true")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color
    whitelist = [item.strip() for item in args.whitelist.split(",") if item.strip()]

    enforce = args.enforce and args.follow
    if args.enforce and not args.follow:
        print("Note: --enforce is ignored without --follow (file analysis never blocks).", file=sys.stderr)
    if enforce and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("--enforce needs root (it edits firewall rules). Re-run with sudo.", file=sys.stderr)
        return 1

    try:
        responder = Responder(args.threshold, args.window, args.ttl, enforce, whitelist)
    except ValueError as exc:
        print(f"Invalid whitelist entry: {exc}", file=sys.stderr)
        return 1

    stats = Stats()
    stop = {"flag": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))

    def process(alert: Alert):
        if alert.severity > args.min_severity:
            return
        stats.add(alert)
        print(format_alert(alert, color), flush=True)
        action = responder.handle(alert)
        if action:
            print(format_action(action), flush=True)

    def on_idle():
        for action in responder.expire():
            print(format_action(action), flush=True)

    try:
        if args.follow:
            mode = "ENFORCING" if enforce else "dry-run"
            print(f"Watching {args.eve} ({mode}, block at score {args.threshold}/{args.window}s). Ctrl+C to stop.")
            for line in follow_lines(args.eve, args.from_start, should_stop=lambda: stop["flag"], on_idle=on_idle):
                alert = parse_line(line)
                if alert:
                    process(alert)
        else:
            for alert in read_alerts(args.eve):
                process(alert)
    except FileNotFoundError:
        print(f"File not found: {args.eve}", file=sys.stderr)
        return 1
    finally:
        if args.follow:  # remove any firewall rules we added; file analysis never adds real ones
            for action in responder.release_all():
                print(format_action(action))

    stats.print_summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())
