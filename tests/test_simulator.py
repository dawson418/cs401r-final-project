"""The scenario suite itself must pass against the gateway with the fake scorer, in-process and over HTTP."""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "simulator"))
import run_scenarios  # noqa: E402

import local_server  # noqa: E402


def by_number(results):
    return {r["scenario"]: r for r in results}


def test_the_six_gateway_scenarios_pass_in_process_and_the_knock_scenario_is_skipped(capsys):
    assert run_scenarios.main([]) == 0
    out = capsys.readouterr().out
    assert out.count("| PASS |") == 6 and "FAIL" not in out
    assert out.count("| SKIPPED |") == 1          # scenario 7 needs a real host, raw sockets and root


def test_the_exploit_in_scenario_1_is_stopped_by_the_model_not_the_backstop():
    args = run_scenarios.argparse.Namespace(scorer="fake", endpoint="x", timeout=2, row_defaults=None)
    net = run_scenarios.build_inprocess(args, "tok")
    result = run_scenarios.scenario_1(net)
    assert result["passed"] and result["stopped_by_actual"] == "ML"


def test_scenarios_over_http_with_ip_spoofing_pass():
    gateway = local_server.make_gateway("http-tok", research_ips="198.51.100.0/24")
    httpd = local_server.make_server(gateway, port=0, trust_demo_ip_header=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        net = run_scenarios.Http(f"http://127.0.0.1:{httpd.server_address[1]}", spoof_header=True)
        results = by_number(run_scenarios.run_all(net, "http-tok", run_scenarios.RESEARCH_IP))
    finally:
        httpd.shutdown()
    assert [r["passed"] for n, r in results.items() if n <= 6] == [True] * 6, results
    assert results[7]["passed"] is None      # needs root, raw SYNs and the measured-values front end


def test_without_spoofing_the_multi_ip_scenarios_are_skipped_not_failed():
    gateway = local_server.make_gateway("http-tok")
    httpd = local_server.make_server(gateway, port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        net = run_scenarios.Http(f"http://127.0.0.1:{httpd.server_address[1]}", spoof_header=False)
        results = by_number(run_scenarios.run_all(net, "http-tok", None))
    finally:
        httpd.shutdown()
    assert results[2]["passed"] is None and results[5]["passed"] is None


# ── scenario 7 and the real-host transport ───────────────────────────────────
class StubNet:
    """Stands in for Http against the measured-values front end."""

    def __init__(self, before=None, after=None, can_reset=True, can_spoof=True):
        self.can_reset, self.can_spoof, self.decisions, self.resets = can_reset, can_spoof, [before, after], []
        self.asked = []

    def source_for(self, ip):
        return "10.2.0.5"

    def whoami(self, ip):
        return "198.51.100.77"

    def reset(self, ip, org=None, target=None):
        self.resets.append((ip, org, target))
        return True

    def decision(self, ip, target=None):
        self.asked.append((ip, target))
        return self.decisions.pop(0) if len(self.decisions) > 1 else self.decisions[0]


BLOCK5 = {"action": "block", "threat_level": 5, "attacker_type": "botnet_propagation"}


def test_knock_scenario_passes_when_a_source_that_sent_no_request_ends_up_blocked():
    net = StubNet(before=None, after=BLOCK5)
    calls = []
    result = run_scenarios.scenario_7(net, "203.0.113.10", wait_s=3, sender=lambda s, t, ports: calls.append((s, t, ports)) or 30,)
    assert result["passed"] is True and calls == [("10.2.0.5", "203.0.113.10", run_scenarios.KNOCK_PORTS)]
    assert len(net.resets) == 2                      # a clean start and a clean-up
    # the question is asked from the other address and names the probing source, never from the source itself
    assert {ip for ip, _ in net.asked} == {run_scenarios.ATTACKER_B} and {t for _, t in net.asked} == {"198.51.100.77"}


def test_knock_scenario_fails_without_a_block_or_with_a_decision_that_was_already_there():
    assert run_scenarios.scenario_7(StubNet(None, None), "x", 3, lambda *a: 1)["passed"] is False
    assert run_scenarios.scenario_7(StubNet(None, {"action": "monitor", "threat_level": 2}), "x", 3, lambda *a: 1)["passed"] is False
    assert run_scenarios.scenario_7(StubNet(BLOCK5, BLOCK5), "x", 3, lambda *a: 1)["passed"] is False


def test_knock_scenario_is_skipped_without_root_a_target_or_a_resettable_host():
    def no_root(*a):
        raise PermissionError
    assert run_scenarios.scenario_7(StubNet(), "x", 3, no_root)["passed"] is None
    assert run_scenarios.scenario_7(StubNet(), None, 3)["passed"] is None
    assert run_scenarios.scenario_7(StubNet(can_reset=False), "x", 3, lambda *a: 1)["passed"] is None
    assert run_scenarios.scenario_7(StubNet(can_spoof=False), "x", 3, lambda *a: 1)["passed"] is None


REVIEW = {"action": "monitor", "review": True, "threat_level": 2, "attacker_group": "UDP ICMP Random Port Prober",
          "unusualness": 99.87, "notify": "analyst_review", "attacker_type": "udp_icmp_prober"}


def test_unusual_behavior_scenario_passes_when_the_model_asks_for_a_person_instead_of_blocking():
    net = StubNet(before=None, after=REVIEW)
    calls = []
    result = run_scenarios.scenario_6(net, "203.0.113.10", wait_s=3, sender=lambda s, t: calls.append((s, t)) or 300)
    assert result["passed"] is True and calls == [("10.2.0.5", "203.0.113.10")] and len(net.resets) == 2
    assert {ip for ip, _ in net.asked} == {run_scenarios.ATTACKER_B}
    # a low-confidence block is also "not auto-blocked, queued for a person"
    low_block = {"action": "monitor", "review": True, "threat_level": 4, "attacker_type": "port_scanner", "confidence": 0.6}
    assert run_scenarios.scenario_6(StubNet(None, low_block), "x", 3, lambda *a: 1)["passed"] is True


def test_unusual_behavior_scenario_fails_on_a_block_a_missing_review_or_an_old_decision():
    assert run_scenarios.scenario_6(StubNet(None, BLOCK5), "x", 3, lambda *a: 1)["passed"] is False
    assert run_scenarios.scenario_6(StubNet(None, {"action": "monitor", "review": False, "threat_level": 2,
                                                   "attacker_type": "udp_icmp_prober", "notify": "none"}), "x", 3, lambda *a: 1)["passed"] is False
    assert run_scenarios.scenario_6(StubNet(None, None), "x", 3, lambda *a: 1)["passed"] is False
    assert run_scenarios.scenario_6(StubNet(REVIEW, REVIEW), "x", 3, lambda *a: 1)["passed"] is False


def test_unusual_behavior_scenario_is_skipped_without_root_or_a_resettable_host():
    def no_root(*a):
        raise PermissionError
    assert run_scenarios.scenario_6(StubNet(), "x", 3, no_root)["passed"] is None
    assert run_scenarios.scenario_6(StubNet(can_reset=False), "x", 3, lambda *a: 1)["passed"] is None
    assert run_scenarios.scenario_6(StubNet(can_spoof=False), "x", 3, lambda *a: 1)["passed"] is None


def test_second_source_address_is_used_only_for_attacker_b():
    net = run_scenarios.Http("http://127.0.0.1:9", False, sources=["10.2.0.5", "10.2.0.6"], token="t")
    assert net.can_spoof and net.can_reset
    assert net.source_for(run_scenarios.ATTACKER_B) == "10.2.0.6"
    assert net.source_for(run_scenarios.ATTACKER_A) == net.source_for(run_scenarios.ODD_IP) == "10.2.0.5"
    assert not run_scenarios.Http("http://127.0.0.1:9", False, sources=["10.2.0.5"], token="t").can_spoof


def test_simulator_reset_call_reaches_the_front_end_and_pins_the_stand_in_org():
    import frontend_server, enforcement, scoring, stores
    from flow_tracker import FlowTracker
    gateway = enforcement.Gateway(stores.MemoryStore(), scoring.FakeScorer(), enforcement.Settings(token="tok"))
    front = frontend_server.FrontEnd(gateway, FlowTracker({"192.0.2.10"}))
    httpd = frontend_server.make_frontend_server(front, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        net = run_scenarios.Http(f"http://127.0.0.1:{httpd.server_address[1]}", False, sources=["127.0.0.1"], token="tok",
                                 stand_in_org="Censys, Inc.")
        assert net.reset("203.0.113.9", org="Censys, Inc.")
        assert front.resolver.lookup("127.0.0.1") == "Censys, Inc."
        assert net.reset("203.0.113.9") and front.resolver.lookup("127.0.0.1") is None
        bad = run_scenarios.Http(net.base_url, False, sources=["127.0.0.1"], token="wrong")
        assert bad.reset("203.0.113.9") is False
    finally:
        httpd.shutdown()


def test_decision_call_shows_the_callers_cached_decision_and_needs_the_token():
    import frontend_server, enforcement, scoring, stores
    from flow_tracker import FlowTracker
    store = stores.MemoryStore()
    gateway = enforcement.Gateway(store, scoring.FakeScorer(), enforcement.Settings(token="tok"))
    front = frontend_server.FrontEnd(gateway, FlowTracker({"192.0.2.10"}))
    httpd = frontend_server.make_frontend_server(front, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        net = run_scenarios.Http(f"http://127.0.0.1:{httpd.server_address[1]}", False, sources=["127.0.0.1"], token="tok")
        assert net.decision("x") is None
        store.put_decision("127.0.0.1", {"action": "block", "threat_level": 5, "attacker_type": "botnet_propagation"}, 100)
        shown = net.decision("x")
        assert shown["action"] == "block" and shown["threat_level"] == 5 and shown["review"] is False
        store.put_decision("127.0.0.1", {"action": "monitor", "threat_level": 2, "attacker_type": "udp_icmp_prober",
                                         "attacker_group": "G", "unusualness": 99.9, "notify": "analyst_review"}, 100)
        shown = net.decision("x")
        assert shown["review"] is True and shown["notify"] == "analyst_review" and shown["unusualness"] == 99.9
        assert run_scenarios.Http(net.base_url, False, sources=["127.0.0.1"], token="bad").decision("x") is False
    finally:
        httpd.shutdown()


def test_demo_calls_can_name_another_address_and_whoami_reports_the_caller():
    import frontend_server, enforcement, scoring, stores
    from flow_tracker import FlowTracker
    store = stores.MemoryStore()
    gateway = enforcement.Gateway(store, scoring.FakeScorer(), enforcement.Settings(token="tok"))
    front = frontend_server.FrontEnd(gateway, FlowTracker({"192.0.2.10"}))
    httpd = frontend_server.make_frontend_server(front, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        net = run_scenarios.Http(f"http://127.0.0.1:{httpd.server_address[1]}", False, sources=["127.0.0.1"], token="tok")
        assert net.whoami("x") == "127.0.0.1"
        store.put_decision("203.0.113.9", {"action": "block", "threat_level": 5, "attacker_type": "botnet_propagation"}, 100)
        assert net.decision("x", target="203.0.113.9")["action"] == "block"
        assert net.decision("x") is None                                  # the caller's own address has none
        assert net.reset("x", target="203.0.113.9") and net.decision("x", target="203.0.113.9") is None
        assert net.decision("x", target="not an address") is False        # bad input is refused, not guessed at
    finally:
        httpd.shutdown()
