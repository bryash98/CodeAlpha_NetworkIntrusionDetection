#!/usr/bin/env python3
"""
Generate realistic *sample* Suricata EVE alerts so you can try the monitor and the
dashboard without running a sensor. Nothing here touches the network.

    python3 simulate.py                          # write sample/eve_sample.json (about 1 hour of alerts)
    python3 simulate.py --live live_eve.json     # append alerts slowly, to demo `monitor.py --follow`

Addresses come from the documentation ranges (RFC 5737), so they never belong to real hosts.
"""

import argparse
import json
import os
import random
import sys
import time
from datetime import datetime, timedelta, timezone

# (sid, signature, category, severity, protocol, destination port)
# The sids/messages match rules/local.rules.
SIGNATURES = [
    (1000001, "LOCAL Possible TCP SYN port scan", "Attempted Information Leak", 2, "TCP", None),
    (1000002, "LOCAL SSH brute force attempt", "Attempted Administrator Privilege Gain", 1, "TCP", 22),
    (1000003, "LOCAL ICMP flood", "Attempted Denial of Service", 2, "ICMP", None),
    (1000004, "LOCAL SQL injection attempt (UNION SELECT)", "Web Application Attack", 1, "TCP", 80),
    (1000005, "LOCAL Cross-site scripting attempt (script tag)", "Web Application Attack", 1, "TCP", 80),
    (1000006, "LOCAL Directory traversal attempt", "Web Application Attack", 1, "TCP", 80),
    (1000007, "LOCAL Scanner user-agent: sqlmap", "Web Application Attack", 1, "TCP", 80),
    (1000009, "LOCAL Telnet connection attempt (cleartext protocol)", "Potential Corporate Privacy Violation", 1, "TCP", 23),
    (1000011, "LOCAL Outbound IRC connection (possible botnet C2)", "A Network Trojan was detected", 1, "TCP", 6667),
]

# Each attacker favours a couple of techniques, like in real life.
ATTACKERS = {
    "203.0.113.45": [1000001, 1000002],
    "198.51.100.23": [1000004, 1000005, 1000006, 1000007],
    "192.0.2.77": [1000003],
    "203.0.113.200": [1000009],
}
VICTIMS = ["10.0.0.5", "10.0.0.8", "10.0.0.20"]
BY_SID = {s[0]: s for s in SIGNATURES}


def make_event(when: datetime, src: str, sid: int, rng: random.Random) -> dict:
    _, signature, category, severity, proto, dport = BY_SID[sid]
    event = {
        "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0000",
        "flow_id": rng.randrange(10**14, 10**15),
        "in_iface": "eth0",
        "event_type": "alert",
        "src_ip": src,
        "dest_ip": rng.choice(VICTIMS),
        "proto": proto,
        "alert": {
            "action": "allowed", "gid": 1, "signature_id": sid, "rev": 1,
            "signature": signature, "category": category, "severity": severity,
        },
    }
    if proto != "ICMP":
        event["src_port"] = rng.randrange(1024, 65535)
        event["dest_port"] = dport or rng.choice([21, 25, 80, 443, 3306, 3389, 8080])
    return event


def generate(minutes: int = 60, seed: int = 7, end: datetime = None):
    rng = random.Random(seed)
    end = end or datetime.now(timezone.utc).replace(tzinfo=timezone.utc)
    start = end - timedelta(minutes=minutes)
    events = []
    # Quiet background noise from a handful of random hosts.
    for _ in range(minutes * 2):
        when = start + timedelta(seconds=rng.uniform(0, minutes * 60))
        src = f"192.0.2.{rng.randrange(100, 250)}"
        events.append(make_event(when, src, rng.choice([1000001, 1000009, 1000007]), rng))
    # Bursts from the main attackers.
    for src, sids in ATTACKERS.items():
        burst_start = start + timedelta(seconds=rng.uniform(0, minutes * 60 * 0.7))
        for _ in range(rng.randrange(25, 60)):
            when = burst_start + timedelta(seconds=rng.uniform(0, 300))
            events.append(make_event(when, src, rng.choice(sids), rng))
    events.sort(key=lambda e: e["timestamp"])
    return events


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Create sample EVE alerts for testing the NIDS tools.")
    p.add_argument("-o", "--output", default=os.path.join("sample", "eve_sample.json"))
    p.add_argument("--minutes", type=int, default=60, help="time span of the sample")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--live", metavar="FILE", help="append one alert every --delay seconds instead")
    p.add_argument("--delay", type=float, default=1.0)
    args = p.parse_args(argv)

    if args.live:
        rng = random.Random(args.seed)
        print(f"Appending alerts to {args.live} every {args.delay}s (Ctrl+C to stop)")
        try:
            with open(args.live, "a", encoding="utf-8") as handle:
                while True:
                    src = rng.choice(list(ATTACKERS))
                    sid = rng.choice(ATTACKERS[src])
                    when = datetime.now(timezone.utc)
                    handle.write(json.dumps(make_event(when, src, sid, rng)) + "\n")
                    handle.flush()
                    time.sleep(args.delay)
        except KeyboardInterrupt:
            return 0

    events = generate(args.minutes, args.seed)
    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    print(f"Wrote {len(events)} sample alerts to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
