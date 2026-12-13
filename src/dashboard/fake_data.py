"""Fake data for building and testing the dashboard with no AWS access.

Everything here is invented: documentation-range IPs (RFC 5737), made-up group names, and numbers
shaped like the real reports. It is used by `dashboard_server.py --source fake` and by the tests.
"""

import json
import random
from datetime import datetime, timedelta, timezone

import stores

GROUPS = [
    ("g-0", "Cloud-hosted HTTPS SYN scanners", "mass_port_scanner", 4, 0.31),
    ("g-1", "Telnet and SSH sweepers", "broad_port_sweeper", 4, 0.22),
    ("g-2", "Residential botnet propagation", "botnet_propagation", 5, 0.05),
    ("g-3", "Research scanners (published ranges)", "research_scanner", 1, 0.14),
    ("g-4", "Background internet noise", "background_noise", 2, 0.17),
    ("g-5", "UDP and ICMP probers", "udp_icmp_prober", 3, 0.06),
    ("g-6", "Web path scanners", "web_scanner", 3, 0.03),
    ("g-7", "MCP reconnaissance from cloud hosts", "mcp_reconnaissance", 4, 0.02),
]


def _iso(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def make_reports(end_day, days=21, seed=7):
    """One monitoring report per day, with a new-pattern burst on day -9 and a quiet last day."""
    rng = random.Random(seed)
    reports = {}
    for offset in range(days - 1, -1, -1):
        day = end_day - timedelta(days=offset)
        total = int(rng.gauss(21000, 1800))
        burst = offset == 9
        weights = [w * rng.uniform(0.85, 1.15) for *_, w in GROUPS]
        if burst:
            weights[7] *= 12
        scale = total / sum(weights)
        counts = {gid: max(1, int(w * scale)) for (gid, *_), w in zip(GROUPS, weights)}
        blocked = sum(n for (gid, _, _, level, _), n in zip(GROUPS, counts.values()) if level >= 4)
        psi = round(rng.uniform(0.02, 0.12) + (2.4 if burst else 0), 3)
        surges = [{"group": "g-7", "ip_days": counts["g-7"], "usual": 430, "share": round(counts["g-7"] / sum(counts.values()), 4),
                   "name": GROUPS[7][1], "threat_level": 4, "attacker_type": "mcp_reconnaissance"}] if burst else []
        report = {
            "event_date": day.isoformat(), "model_version": "v3", "ip_days": sum(counts.values()),
            "group_counts": counts,
            "group_names": {gid: {"name": name, "threat_level": level, "attacker_type": kind} for gid, name, kind, level, _ in GROUPS},
            "threat_counts": {}, "action_counts": {},
            "blocked_share": round(blocked / sum(counts.values()), 4), "unusual_share": round(rng.uniform(0.002, 0.006), 4),
            "mcp_ip_days": int(counts["g-7"] * 0.8),
            "grading_only_greynoise": {"bad_blocked": round(rng.uniform(0.78, 0.88), 4), "benign_blocked": round(rng.uniform(0.02, 0.06), 4),
                                       "bad_ip_days": 300, "benign_ip_days": 3500},
            "drift": {"status": "ok", "history_days": 7, "psi": psi, "level": "major" if burst else "stable",
                      "surges": surges, "new_pattern_alert": burst},
            "history_only": False,
        }
        if burst:
            report["campaign_briefs"] = [{"facts": {
                "group": "g-7", "name": GROUPS[7][1], "summary": "Probes MCP endpoints from cloud hosts, lists tools, never authenticates",
                "ip_days_today": counts["g-7"], "usual_ip_days": 430,
                "top_networks": [{"name": "Example Cloud Hosting", "ip_days": 120}, {"name": "Sample Compute Ltd", "ip_days": 64}],
                "top_countries": [{"name": "NL", "ip_days": 90}], "network_types": [{"name": "hosting", "ip_days": 170}],
                "model_actions": {"block": counts["g-7"]}},
                "brief": ("A group the model calls MCP reconnaissance grew about ten-fold overnight. Its members "
                          "come from a few cloud hosting networks, open MCP paths and list tools without logging in. "
                          "The model blocks them. Worth checking whether the owner of the MCP server expects any of this traffic.")}]
        reports[day.isoformat()] = report
    return reports


class DictReports:
    def __init__(self, reports):
        self._reports = reports

    def get(self, day):
        return self._reports.get(day)


def make_events(store, now, seed=11):
    """A busy day on the gateway: a staged attack, scanners, legitimate clients, and a review item."""
    rng = random.Random(seed)
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    n = 0

    def event(moment, ip, kind, **fields):
        nonlocal n
        n += 1
        store.log_event({"ts": _iso(moment), "event_date": moment.strftime("%Y-%m-%d"), "request_id": f"fake{n:05d}",
                         "ip": ip, "method": fields.pop("method", "POST"), "path": fields.pop("path", "/mcp"), "type": kind, **fields})

    def decision(group, kind, level, action, conf, notify="none", auto=True, reasons=(), decided_by="group_model", unusual=55.0):
        return {"attacker_group": group, "attacker_type": kind, "threat_level": level, "confidence": conf, "unusualness": unusual,
                "action": action, "notify": notify, "auto": auto, "reasons": list(reasons), "model_version": "v3",
                "decided_by": decided_by, "found": True}

    elapsed = max(int((now - start).total_seconds()), 600)
    scanner = decision(GROUPS[7][1], "mcp_reconnaissance", 4, "block", 0.94, "mcp_owner",
                       reasons=["probed MCP on 3 paths", "behaves like group g-7"], unusual=87.5)
    # a staged attack: probe, blocked within seconds, exploit refused
    for i in range(14):
        ip = f"203.0.113.{10 + i}"
        t0 = start + timedelta(seconds=rng.randint(60, max(elapsed - 60, 61)))
        event(t0, ip, "decision", path="/sse", method="GET", decision=scanner, enforced_action="block")
        event(t0 + timedelta(seconds=rng.uniform(0.3, 2.5)), ip, "blocked", path="/messages/", decision=scanner, cached=True, status=403)
        store.put_decision(ip, scanner, 86400)
        if i % 3 == 0:
            event(t0 + timedelta(seconds=rng.uniform(4, 30)), ip, "payload_block", path="/mcp", status=403, rule="command_injection", classes=["command_injection"])
    sweep = decision(GROUPS[1][1], "broad_port_sweeper", 4, "block", 0.88, reasons=["many ports, no data"])
    for i in range(9):
        ip = f"198.51.100.{20 + i}"
        t0 = start + timedelta(seconds=rng.randint(30, max(elapsed - 30, 31)))
        event(t0, ip, "decision", path="/", method="GET", decision=sweep, enforced_action="block")
        event(t0 + timedelta(seconds=1), ip, "blocked", path="/", method="GET", decision=sweep, cached=False, status=403)
        store.put_decision(ip, sweep, 86400)
    limited = decision(GROUPS[6][1], "web_scanner", 3, "rate_limit", 0.71, "security_team_digest", reasons=["probes many web paths"])
    for i in range(6):
        ip = f"192.0.2.{40 + i}"
        t0 = start + timedelta(seconds=rng.randint(30, max(elapsed - 30, 31)))
        event(t0, ip, "decision", path="/admin", method="GET", decision=limited, enforced_action="rate_limit")
        event(t0 + timedelta(seconds=2), ip, "rate_limited", path="/admin", method="GET", decision=limited, status=429)
    research = decision(GROUPS[3][1], "research_scanner", 1, "allow", 0.97, "mcp_owner",
                        reasons=["owner model: research scanner network"], decided_by="owner_model_override")
    event(start + timedelta(seconds=elapsed // 2), "198.51.100.200", "decision", path="/mcp", decision=research, enforced_action="allow")
    for i in range(30):                    # the legitimate authenticated client
        event(start + timedelta(seconds=rng.randint(0, elapsed)), "192.0.2.10", "served", status=200)
    odd = decision(GROUPS[5][1], "udp_icmp_prober", 3, "monitor", 1.0, "analyst_review",
                   reasons=[f"behaves like group '{GROUPS[5][1]}' (threat 3/5, 100% match)",
                            "more unusual than 99.8% of attackers seen in training"], unusual=99.8)
    odd.update(group="g-5", group_summary="Sends UDP datagrams and ICMP pings to many ports, mostly from hosting networks; "
                                          "rarely follows up with a request.")
    odd_evidence = {"f_sessions": 300, "f_distinct_dst_ports": 289, "f_share_udp": 1.0, "f_share_other_ports": 1.0,
                    "f_mean_src_ttl": 128, "f_mean_bytes": 540, "f_active_span_s": 24, "f_http_sessions": 0}
    for i in range(2):
        ip = f"203.0.113.{200 + i}"
        t0 = start + timedelta(seconds=rng.randint(60, max(elapsed - 60, 61)))
        flood = [{"ts": (t0 + timedelta(seconds=k // 12)).strftime("%H:%M:%S"), "proto": "udp", "src_port": rng.randint(1024, 65000),
                  "dst_port": rng.randint(20000, 65000), "ttl": 128, "ja4t": None, "packets": 1, "bytes": 540, "data_bytes": 512,
                  "flags": None, "requests": []} for k in range(25)]
        event(t0, ip, "decision", path="-", method="SCAN", decision=odd, enforced_action="monitor")
        event(t0, ip, "review_queued", path="-", method="SCAN", decision=odd, enforced_action="monitor", evidence=odd_evidence,
              sessions={"total": 300, "rows": sorted(flood, key=lambda r: r["ts"], reverse=True)})
    # a block the model was not sure enough about to enforce on its own
    unsure = decision(GROUPS[0][1], "mass_port_scanner", 4, "block", 0.62, "security_team_digest", auto=False,
                      reasons=[f"behaves like group '{GROUPS[0][1]}' (threat 4/5, 62% match)",
                               "match 62% is below the auto-block bar 80%; waiting for a human"], unusual=88.0)
    unsure.update(group="g-0", group_summary="Cloud-hosted machines sending bare SYN packets to HTTPS and other common ports, "
                                            "from many source ports.")
    ip = "203.0.113.210"
    t0 = start + timedelta(seconds=elapsed // 3)
    event(t0, ip, "decision", path="/", method="GET", decision=unsure, enforced_action="monitor")
    event(t0, ip, "review_queued", path="/", method="GET", decision=unsure, enforced_action="monitor",
          evidence={"f_sessions": 12, "f_distinct_dst_ports": 3, "f_share_tcp": 1.0, "f_share_syn_only": 0.83, "f_share_port_443": 0.5,
                    "f_share_other_ports": 0.5, "f_mean_src_ttl": 54, "f_tcp_window": 29200, "f_http_sessions": 2,
                    "f_distinct_http_paths": 2, "f_active_span_s": 5400, "org": "Example Cloud Hosting Ltd"},
          sessions={"total": 12, "rows": [
              {"ts": "07:25:11", "proto": "tcp", "src_port": 51822, "dst_port": 80, "ttl": 54, "ja4t": "29200_2-4-8-1-3_1460_7",
               "packets": 6, "bytes": 612, "data_bytes": 214, "flags": "SYN 1 ACK 3 PSH 1 FIN 1",
               "requests": [{"method": "GET", "path": "/", "ua": "Mozilla/5.0 zgrab/0.x", "type": None, "bytes": 0, "body": None}]},
              {"ts": "07:25:09", "proto": "tcp", "src_port": 51810, "dst_port": 443, "ttl": 54, "ja4t": "29200_2-4-8-1-3_1460_7",
               "packets": 1, "bytes": 60, "data_bytes": 0, "flags": "SYN 1", "requests": []},
              {"ts": "07:10:15", "proto": "tcp", "src_port": 40220, "dst_port": 80, "ttl": 54, "ja4t": "29200_2-4-8-1-3_1460_7",
               "packets": 7, "bytes": 934, "data_bytes": 402, "flags": "SYN 1 ACK 4 PSH 1 FIN 1",
               "requests": [{"method": "POST", "path": "/api/v1/login", "ua": "python-requests/2.31", "type": "application/json", "bytes": 38,
                             "body": "{\"user\": \"admin\", \"password\": \"[redacted in demo data]\"}"}]}]})
    event(start + timedelta(seconds=elapsed - 5), "203.0.113.99", "score_timeout")
    return store


def build(now=None, seed=7):
    """(store, reports, scenarios) for a fake deployment at `now`."""
    now = now or datetime.now(timezone.utc)
    store = stores.MemoryStore(clock=lambda: now.timestamp())
    make_events(store, now, seed + 4)
    reports = DictReports(make_reports(now.date(), seed=seed))
    return store, reports, fake_scenarios


def fake_scenarios():
    rows = [(1, "Probe then exploit, same IP", "Blocked at reconnaissance; the exploit is refused", True),
            (2, "Probe from IP A, exploit from IP B", "Blocked as the same group", True),
            (3, "Direct exploit, never seen before", "Refused", True),
            (4, "Legitimate authenticated client", "Never blocked", True),
            (5, "Known research scanner", "Allowed; owner notified", True),
            (6, "Unknown, very unusual behavior", "Sent to a human", False),
            (7, "Knock and leave (SYN probes only)", "Blocked on the connection pattern alone", True)]
    return [{"scenario": n, "name": name, "expected": expected, "actual": "(fake data)", "passed": ok, "note": ""} for n, name, expected, ok in rows]
