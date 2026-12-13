import enforcement
import scan_watcher
import scoring
import stores
import syn_parser
from flow_tracker import FlowTracker
from packet_fixtures import LINUX, MSS_ONLY, ipv4_syn

HOST = "192.0.2.10"
SCANNER, OTHER = "5.6.7.8", "9.10.11.12"
RST_ACK = 0x14
T = 1_786_000_000.0


class FakeRunner:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, check=False):
        self.calls.append(argv)


class BlockEverything:
    """A scorer that returns a high-confidence block, to exercise the watcher's rules."""

    def __init__(self):
        self.calls = 0

    def score(self, row):
        self.calls += 1
        return {"action": "block", "auto": True, "attacker_type": "mass_port_scanner", "threat_level": 4,
                "confidence": 0.95, "notify": "none", "found": True, "attacker_group": "test group"}


def setup(mode="log", scorer=None, allowlist=(), **kwargs):
    store = stores.MemoryStore()
    settings = enforcement.Settings(token="t", allowlist=tuple(allowlist))
    gateway = enforcement.Gateway(store, scorer or BlockEverything(), settings, clock=lambda: T)
    tracker = FlowTracker({HOST})
    runner = FakeRunner()
    watcher = scan_watcher.ScanWatcher(gateway, tracker, type("R", (), {"lookup": lambda self, ip: None})(),
                                       scan_watcher.FirewallBlocker(runner), mode=mode, local_ips={HOST},
                                       clock=lambda: T, **kwargs)
    return watcher, tracker, store, runner


def scan(tracker, ip, n=1, ts=T):
    for i in range(n):
        tracker.observe(syn_parser.parse_ip_packet(ipv4_syn(src=ip, dst=HOST, sport=40000 + i, dport=22 + i, options=LINUX)), ts)
        tracker.observe(syn_parser.parse_ip_packet(ipv4_syn(src=HOST, dst=ip, sport=22 + i, dport=40000 + i, flags=RST_ACK)), ts)


def event_types(store):
    return [e["type"] for e in store.events(stores.utc_day(T), limit=1000)]


def test_log_mode_scores_and_records_but_changes_nothing():
    watcher, tracker, store, runner = setup("log")
    scan(tracker, SCANNER, 3)
    assert watcher.tick() == 1
    assert runner.calls == []
    assert "would_block" in event_types(store) and "firewall_block" not in event_types(store)
    assert store.get_decision(SCANNER)["action"] == "block"


def test_enforce_mode_adds_the_address_to_the_firewall_set_without_a_shell():
    watcher, tracker, store, runner = setup("enforce")
    scan(tracker, SCANNER, 3)
    watcher.tick()
    assert runner.calls == [["nft", "add", "element", "inet", "swarmwatch", "blocked", "{ 5.6.7.8 timeout 86400s }"]]
    assert "firewall_block" in event_types(store)


def test_off_mode_does_nothing():
    watcher, tracker, store, runner = setup("off")
    scan(tracker, SCANNER)
    assert watcher.tick() == 0 and store.get_decision(SCANNER) is None


def test_a_fresh_decision_is_not_scored_again():
    scorer = BlockEverything()
    watcher, tracker, store, runner = setup("log", scorer)
    scan(tracker, SCANNER)
    watcher.tick()
    watcher.tick()
    assert scorer.calls == 1


def test_protected_addresses_are_never_scored_or_blocked():
    watcher, tracker, store, runner = setup("enforce", allowlist=[__import__("ipaddress").ip_network("9.10.11.0/24")])
    scan(tracker, "10.0.0.5")       # private
    scan(tracker, OTHER)            # allowlisted
    scan(tracker, "127.0.0.1")
    assert watcher.tick() == 0 and runner.calls == []


def test_hourly_cap_limits_blocks():
    watcher, tracker, store, runner = setup("enforce", max_blocks_per_hour=2)
    for i in range(4):
        scan(tracker, f"5.6.7.{10 + i}")
    watcher.tick()
    assert len(runner.calls) == 2
    assert event_types(store).count("block_skipped_cap") == 2


def test_only_automatic_decisions_are_enforced():
    class Unsure(BlockEverything):
        def score(self, row):
            return {**super().score(row), "auto": False}
    watcher, tracker, store, runner = setup("enforce", Unsure())
    scan(tracker, SCANNER)
    watcher.tick()
    assert runner.calls == []                       # policy() turns an unsure block into monitor + human review


def test_scoring_failure_for_one_visitor_does_not_stop_the_rest():
    class Flaky(BlockEverything):
        def score(self, row):
            if row["source_ip"] == SCANNER:
                raise scoring.ScoreError("boom")
            return super().score(row)
    watcher, tracker, store, runner = setup("log", Flaky())
    scan(tracker, SCANNER)
    scan(tracker, "5.6.7.99")
    assert watcher.tick() == 1


def test_blocker_refuses_anything_that_is_not_a_plain_ipv4_address():
    blocker = scan_watcher.FirewallBlocker(FakeRunner())
    for bad in ("1.2.3.4; reboot", "1.2.3.0/24", "::1", "evil"):
        try:
            blocker.block(bad, 60)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")


def test_setup_commands_keep_the_brace_block_as_one_argument():
    runner = FakeRunner()
    scan_watcher.FirewallBlocker(runner).setup()
    assert runner.calls[1] == ["nft", "add", "set", "inet", "swarmwatch", "blocked", "{ type ipv4_addr; flags timeout; }"]
    assert runner.calls[0] == ["nft", "add", "table", "inet", "swarmwatch"]
