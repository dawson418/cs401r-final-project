"""Unit tests for the daily drift / new-pattern monitor. No AWS access needed."""

import importlib.util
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
