# CodeAlpha_NetworkIntrusionDetection

**CodeAlpha Cyber Security Internship - Task 4: Network Intrusion Detection System**

A network-based IDS built on [Suricata](https://suricata.io/), plus Python tools that
monitor alerts in real time, respond automatically, and visualise what was detected.

```
 network traffic --> Suricata (rules/local.rules) --> eve.json
                                                        |
                          +-----------------------------+----------------------+
                          v                                                    v
                    monitor.py                                          dashboard.py
          live alerts + automated response                      HTML dashboard (charts)
          (temporary iptables blocks)
```

## Task requirements -> where they are

| Requirement | Implementation |
|---|---|
| Set up a network-based IDS (Snort/Suricata) | Suricata, config in `config/suricata-snippet.yaml` |
| Configure rules and alerts | 11 custom rules in `rules/local.rules` |
| Monitor traffic continuously | `monitor.py --follow` tails `eve.json` live |
| Response mechanisms | `nids/response.py`: scoring + temporary firewall blocks |
| Visualise detected attacks | `dashboard.py` builds a self-contained HTML dashboard |

## Detection rules

| SID | Detects | Severity |
|---|---|---|
| 1000001 | TCP SYN port scan (20 SYNs from one source in 10 s) | medium |
| 1000002 | SSH brute force (5 SYNs to port 22 in 60 s) | high |
| 1000003 | ICMP flood (50 echo requests in 5 s) | medium |
| 1000004 | SQL injection (`UNION SELECT` in URI) | high |
| 1000005 | Cross-site scripting (`<script` in URI) | high |
| 1000006 | Directory traversal (`../` in URI) | high |
| 1000007 / 8 | Scanner user agents: sqlmap, Nikto | high |
| 1000009 | Telnet (cleartext protocol) | high |
| 1000010 | SYN flood (200 SYNs to one host in 5 s) | medium |
| 1000011 | Outbound IRC (possible botnet C2) | high |

Thresholds are starting points. Tune them to your network to cut false positives.

## 1. Install and configure Suricata (Ubuntu/Debian)

```bash
sudo apt install suricata
sudo suricata-update                              # community rules
sudo cp rules/local.rules /etc/suricata/rules/local.rules
```

Merge `config/suricata-snippet.yaml` into `/etc/suricata/suricata.yaml` (set `HOME_NET`, the
interface, add `local.rules` under `rule-files`, make sure the `eve-log` alert output is on). Then:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml   # test the configuration and rules
sudo systemctl restart suricata
sudo tail -f /var/log/suricata/eve.json           # alerts appear here
```

The rules use Suricata 6/7 syntax. Snort 3 uses a different rule format.

## 2. Monitor alerts and respond

```bash
python3 monitor.py --eve /var/log/suricata/eve.json --follow              # watch live (dry-run)
sudo python3 monitor.py --eve /var/log/suricata/eve.json --follow --enforce \
     --threshold 10 --window 60 --ttl 3600 --whitelist 192.168.1.1,10.0.0.0/24
```

**How the response works:** every alert gives its source address points (high = 5, medium = 3,
low = 1). When a source reaches `--threshold` points within `--window` seconds, it is blocked with
`iptables -I INPUT -s <ip> -j DROP` (`ip6tables` for IPv6) and unblocked after `--ttl` seconds.

Safety built in:

- **Dry-run by default.** Without `--enforce` nothing touches your firewall; it only prints what it would do.
- **File analysis never blocks.** `--enforce` only works with `--follow`, so replaying an old log can't change firewall rules.
- **Whitelist + protected ranges.** Whitelisted IPs/CIDRs, loopback and multicast are never blocked.
- **Temporary blocks.** Attackers can spoof source addresses (especially in SYN floods) to trick an IDS into blocking innocent hosts, so blocks expire.
- **No shell, validated input.** Addresses are validated and commands are passed as lists, so alert data cannot inject commands.
- Blocks are removed when the monitor stops.

## 3. Visualise attacks

```bash
python3 dashboard.py --eve /var/log/suricata/eve.json -o dashboard.html
```

Open `dashboard.html` in a browser: totals by severity, alerts over time, top triggered rules,
top source addresses and the most recent alerts. Alert text can be attacker-controlled, so the page
renders it with `textContent` and embeds data as escaped JSON (covered by a test).

## Try it without a sensor

```bash
python3 simulate.py                                  # writes sample/eve_sample.json (documentation IP ranges only)
python3 monitor.py --eve sample/eve_sample.json
python3 dashboard.py --eve sample/eve_sample.json -o dashboard.html

# demo live mode: run these in two terminals
python3 monitor.py --eve live_eve.json --follow --from-start
python3 simulate.py --live live_eve.json
```

## Testing against your own lab

Only test on networks you own or have written permission to test. From a second lab machine you can
trigger rules with ordinary tools, for example `nmap -sS <sensor-network>` for the port-scan rule or a
few `curl "http://<web-host>/?id=1 UNION SELECT 1"` requests for the SQL injection rule, then watch
`eve.json` and `monitor.py`.

## Project layout

```
rules/local.rules              Suricata detection rules
config/suricata-snippet.yaml   settings to merge into suricata.yaml
nids/parser.py                 safe EVE JSON parsing, log following (rotation-aware)
nids/response.py               scoring + temporary blocking
monitor.py                     live monitor / one-shot analysis
dashboard.py                   HTML dashboard generator
simulate.py                    sample alert generator
sample/eve_sample.json         ready-made sample alerts
tests/test_nids.py             26 tests (pytest)
```

## Tests

```bash
pip install -r requirements.txt
pytest -q
```

The Python tools are covered by tests. The Suricata rules themselves need a Suricata install to
validate, so run `sudo suricata -T -c /etc/suricata/suricata.yaml` after copying them.

## Limitations

- Signature-based: it catches known patterns, not novel attacks. Encrypted (HTTPS) payloads are not
  inspected by the HTTP rules unless you add TLS inspection.
- Thresholds need tuning per network.
- The automatic response blocks by source IP only, and is a first line of defence, not a replacement for a firewall policy.
