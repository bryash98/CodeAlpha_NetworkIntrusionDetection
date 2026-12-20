import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dashboard  # noqa: E402
import monitor  # noqa: E402
import simulate  # noqa: E402
from nids.parser import parse_line, parse_timestamp, read_alerts  # noqa: E402
from nids.response import Responder  # noqa: E402


def eve_line(src="203.0.113.9", sev=1, sig="LOCAL SSH brute force attempt", ts="2026-12-20T15:09:37.123456+0000"):
    return json.dumps({
        "timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 4444,
        "dest_ip": "10.0.0.5", "dest_port": 22, "proto": "TCP",
        "alert": {"signature_id": 1000002, "signature": sig, "category": "Attempted Administrator Privilege Gain",
                  "severity": sev, "action": "allowed"},
    })


# ---------------- parser ----------------
def test_parse_valid_alert():
    alert = parse_line(eve_line())
    assert alert.src_ip == "203.0.113.9" and alert.dest_port == 22
    assert alert.severity_name == "high" and alert.sid == 1000002
    assert alert.time == datetime(2026, 12, 20, 15, 9, 37, 123456, tzinfo=timezone.utc)


@pytest.mark.parametrize("line", [
    "", "not json", "[]", '{"event_type": "flow"}',
    '{"event_type": "alert", "alert": {}}',
    json.dumps({"event_type": "alert", "timestamp": "2026-12-20T15:09:37+0000", "src_ip": "999.1.1.1",
                "dest_ip": "10.0.0.1", "alert": {}}),
])
def test_bad_lines_are_skipped_not_fatal(line):
    assert parse_line(line) is None


def test_timestamp_variants():
    assert parse_timestamp("2026-12-20T10:00:00Z").hour == 10
    ist = parse_timestamp("2026-12-20T15:30:00.5+05:30")
    assert ist.astimezone(timezone.utc).hour == 10 and ist.microsecond == 500000
    with pytest.raises(ValueError):
        parse_timestamp("yesterday")


def test_unknown_severity_defaults_to_low():
    assert parse_line(eve_line(sev=9)).severity == 3


# ---------------- responder ----------------
def make_responder(**kw):
    calls = []
    kw.setdefault("runner", lambda cmd: calls.append(cmd) or True)
    return Responder(**kw), calls


def burst(responder, src, n, start=None, sev=1):
    start = start or datetime(2026, 12, 20, 15, 0, 0, tzinfo=timezone.utc)
    action = None
    for i in range(n):
        ts = (start + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S") + "+0000"
        alert = parse_line(eve_line(src=src, sev=sev, ts=ts))
        action = responder.handle(alert) or action
    return action


def test_dry_run_never_calls_firewall():
    responder, calls = make_responder(threshold=10, enforce=False)
    action = burst(responder, "203.0.113.9", 2)          # 2 high alerts = 10 points
    assert action.kind == "block" and action.dry_run and not action.executed
    assert calls == []


def test_enforce_runs_safe_iptables_command():
    responder, calls = make_responder(threshold=10, enforce=True)
    action = burst(responder, "203.0.113.9", 2)
    assert action.executed and not action.dry_run
    assert calls == [["iptables", "-I", "INPUT", "-s", "203.0.113.9", "-j", "DROP"]]


def test_ipv6_uses_ip6tables():
    assert Responder.command("add", "2001:db8::1")[0] == "ip6tables"


def test_command_rejects_injection():
    with pytest.raises(ValueError):
        Responder.command("add", "1.2.3.4; rm -rf /")


def test_low_severity_needs_many_alerts():
    # A low-severity alert is worth 1 point, so 9 of them stay under a threshold of 10...
    responder, _ = make_responder(threshold=10)
    assert burst(responder, "203.0.113.9", 9, sev=3) is None
    # ...and the 10th alert inside the same window triggers the block.
    responder2, _ = make_responder(threshold=10)
    assert burst(responder2, "203.0.113.10", 10, sev=3).kind == "block"


def test_window_expires_old_points():
    responder, _ = make_responder(threshold=10, window=60)
    t0 = datetime(2026, 12, 20, 15, 0, 0, tzinfo=timezone.utc)
    assert burst(responder, "203.0.113.9", 1, start=t0) is None            # 5 points
    assert burst(responder, "203.0.113.9", 1, start=t0 + timedelta(minutes=5)) is None  # old points dropped


def test_whitelist_and_loopback_never_blocked():
    responder, calls = make_responder(threshold=5, enforce=True, whitelist=["203.0.113.0/24"])
    assert burst(responder, "203.0.113.9", 5) is None
    assert burst(responder, "127.0.0.1", 5) is None
    assert calls == []


def test_block_expires_after_ttl():
    now = {"t": 1000.0}
    responder, calls = make_responder(threshold=5, enforce=True, ttl=600, clock=lambda: now["t"])
    burst(responder, "203.0.113.9", 1)
    assert "203.0.113.9" in responder.blocked
    now["t"] += 599
    assert responder.expire() == []
    now["t"] += 2
    actions = responder.expire()
    assert [a.kind for a in actions] == ["unblock"] and not responder.blocked
    assert calls[-1][1] == "-D"


def test_already_blocked_ip_is_not_blocked_twice():
    responder, calls = make_responder(threshold=5, enforce=True)
    burst(responder, "203.0.113.9", 3)
    assert len(calls) == 1


# ---------------- simulator, monitor, dashboard ----------------
def test_simulated_alerts_are_parseable(tmp_path):
    path = tmp_path / "eve.json"
    assert simulate.main(["-o", str(path), "--minutes", "30"]) == 0
    alerts = list(read_alerts(str(path)))
    assert len(alerts) > 100
    known_sids = set(simulate.BY_SID)
    assert {a.sid for a in alerts} <= known_sids


def test_simulator_sids_exist_in_rules_file():
    rules = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules", "local.rules")).read()
    for sid in simulate.BY_SID:
        assert f"sid:{sid};" in rules


def test_monitor_batch_mode_summarises_and_never_blocks(tmp_path, capsys):
    path = tmp_path / "eve.json"
    simulate.main(["-o", str(path)])
    assert monitor.main(["--eve", str(path), "--enforce", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Total alerts:" in out and "RESPONSE BLOCK" in out and "[DRY-RUN]" in out


def test_monitor_missing_file(capsys):
    assert monitor.main(["--eve", "/nonexistent/eve.json"]) == 1


def test_monitor_rejects_bad_whitelist(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("")
    assert monitor.main(["--eve", str(path), "--whitelist", "not-an-ip"]) == 1


def test_dashboard_is_script_injection_safe(tmp_path):
    evil = "</script><script>alert(1)</script>"
    path = tmp_path / "eve.json"
    path.write_text(eve_line(sig=evil) + "\n")
    summary = dashboard.build_summary(list(read_alerts(str(path))))
    html = dashboard.render_html(summary)
    assert "</script><script>alert(1)" not in html
    assert "\\u003c/script\\u003e" in html
    assert "innerHTML" not in html


def test_dashboard_summary_numbers(tmp_path):
    path = tmp_path / "eve.json"
    simulate.main(["-o", str(path)])
    alerts = list(read_alerts(str(path)))
    summary = dashboard.build_summary(alerts)
    assert summary["total"] == len(alerts)
    assert sum(summary["severity"].values()) == len(alerts)
    assert sum(t["count"] for t in summary["timeline"]) == len(alerts)
    assert len(summary["recent"]) == 25


def test_dashboard_handles_no_alerts(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text("")
    out = tmp_path / "d.html"
    assert dashboard.main(["--eve", str(path), "-o", str(out)]) == 0
    assert "NIDS Dashboard" in out.read_text()
