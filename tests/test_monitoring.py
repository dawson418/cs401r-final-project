"""Unit tests for the daily drift / new-pattern monitor. No AWS access needed."""

import importlib.util
import json
import os
import pathlib

import drift

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-2")

QUIET = {"cloud_sweepers": 600, "research": 3000, "ssh_bots": 400, "web_probers": 2000}


def load_monitor_handler():
    path = pathlib.Path(__file__).resolve().parents[1] / "src" / "monitoring" / "handler.py"
    spec = importlib.util.spec_from_file_location("monitoring_handler", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_quiet_days_are_stable():
    today = {g: int(n * 1.05) for g, n in QUIET.items()}
    result = drift.check_day(today, [QUIET] * 7)
    assert result["status"] == "ok"
    assert result["level"] == "stable"
    assert not result["new_pattern_alert"]
    assert result["surges"] == []


def test_campaign_burst_raises_new_pattern_alert():
    burst = dict(QUIET, new_campaign=16000)
    result = drift.check_day(burst, [QUIET] * 7)
    assert result["new_pattern_alert"]
    assert result["level"] == "major"
    assert result["surges"][0]["group"] == "new_campaign"


def test_one_burst_day_in_history_does_not_hide_the_next():
    # Median baseline: a single earlier spike day must not become "normal".
    history = [QUIET] * 6 + [dict(QUIET, new_campaign=16000)]
    result = drift.check_day(dict(QUIET, new_campaign=16000), history)
    assert result["new_pattern_alert"]


def test_small_growth_is_not_a_surge():
    today = dict(QUIET, ssh_bots=550)  # +150 IP-days, below the +200 floor
    assert drift.check_day(today, [QUIET] * 7)["surges"] == []


def test_needs_history_and_data():
    assert drift.check_day(QUIET, [QUIET] * 2)["status"] == "warming_up"
    assert drift.check_day({}, [QUIET] * 7)["status"] == "no_data"


def test_psi_is_zero_for_identical_mix():
    mix = drift.shares(QUIET)
    assert abs(drift.psi(mix, mix)) < 1e-12


def test_model_input_keeps_only_features_and_types_numbers():
    handler = load_monitor_handler()
    row = {"source_ip": "203.0.113.7", "f_sessions": "12", "f_mean_src_ttl": "", "ctx_org": "Example",
           "ctx_is_vpn": "0", "gn_classification": "malicious", "ip_day_id": "x", "event_date": "2026-12-01"}
    assert handler.model_input(row) == {"source_ip": "203.0.113.7", "f_sessions": 12.0, "f_mean_src_ttl": None,
                                        "ctx_org": "Example", "ctx_is_vpn": 0.0}


def _campaign_day():
    rows, decisions = [], []
    for i in range(30):
        member = i < 20
        rows.append({"source_ip": f"198.51.100.{i}", "ctx_org": "Example Hosting" if member else "Other ISP",
                     "ctx_country_code": "TR" if member else "US", "ctx_network_type": "hosting",
                     "f_sessions": "1", "f_distinct_dst_ports": "1", "f_share_port_443": "1", "f_share_syn_only": "1",
                     "f_mcp_sessions": "0", "f_http_sessions": "0", "gn_classification": "malicious"})
        decisions.append({"group": "s1-4" if member else "s1-9", "attacker_group": "Hosting HTTPS SYN Scanners",
                          "group_summary": "bare SYNs to 443", "attacker_type": "mass_port_scanner",
                          "threat_level": 4, "action": "block" if member else "allow", "decided_by": "group_model"})
    return rows, decisions


def test_surge_facts_describe_the_group_without_ips_or_greynoise():
    import campaign
    rows, decisions = _campaign_day()
    facts = campaign.surge_facts({"group": "s1-4", "ip_days": 20, "usual": 2, "share": 0.67}, rows, decisions)
    assert facts["top_networks"] == [{"name": "Example Hosting", "ip_days": 20}]
    assert facts["model_actions"] == {"block": 20}
    assert facts["behavior_medians"]["share_port_443"] == 1.0
    text = json.dumps(facts)
    assert "198.51.100" not in text and "malicious" not in text and "gn_" not in text


class _FailingBedrock:
    def converse(self, **_):
        raise RuntimeError("throttled")


class _FakeSns:
    def __init__(self):
        self.sent = []

    def publish(self, **kwargs):
        self.sent.append(kwargs)


def test_brief_failure_does_not_break_monitoring_and_backfills_do_not_email():
    handler = load_monitor_handler()
    rows, decisions = _campaign_day()
    handler.bedrock = _FailingBedrock()
    handler.sns = _FakeSns()
    handler.ALERT_TOPIC_ARN = "arn:aws:sns:us-east-2:000000000000:test"
    result = {"surges": [{"group": "s1-4", "ip_days": 20, "usual": 2, "share": 0.67}]}
    briefs = handler.campaign_briefs(handler.date(2026, 12, 8), rows, decisions, result)
    assert briefs[0]["error"].startswith("RuntimeError") and "brief" not in briefs[0]
    report = {"drift": {"psi": 1.2, "level": "major"}, "ip_days": 30, "campaign_briefs": briefs}
    assert handler.send_alert(handler.date(2026, 12, 8), report)
    body = handler.sns.sent[0]["Message"]
    assert "no AI brief" in body and "198.51.100" not in body
