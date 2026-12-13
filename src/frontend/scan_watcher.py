"""Score visitors who connect and leave without ever sending a request, and optionally block them.

The HTTP path only sees visitors who complete a connection and ask for something. A port scanner that sends a
SYN and goes away never reaches it, but the capture still saw it, and the model's strongest results are on
exactly this traffic. Every few seconds `tick()` scores each IP-day the tracker has seen and has no fresh
decision for, using the same row builder and the same `Gateway` caching, policy and event log as the HTTP path.

What happens to a block decision is set by `mode`:
  off      nothing is scored here
  log      (default) score and record decisions; a block is logged as "would_block" and nothing is changed
  enforce  also add the address to the firewall block list, with an expiry

Guard rails (they apply to every block, whatever the mode): addresses on the allowlist, anything that is not a
publicly routable address (private, loopback, link-local), and this host's own addresses are never scored or blocked; at most `max_blocks_per_hour` blocks are made; only
decisions the model marked as automatic (confidence above the auto-block threshold) are enforced.
"""

import ipaddress
import json
import os
import logging
import subprocess
import time
import uuid

import enforcement
import scoring
import stores

LOG = logging.getLogger(__name__)
NFT_SETUP = (
    "nft add table inet swarmwatch",
    "nft add set inet swarmwatch blocked { type ipv4_addr; flags timeout; }",
    "nft add chain inet swarmwatch input { type filter hook input priority -10; }",
    "nft add rule inet swarmwatch input ip saddr @blocked drop",
)


class NullBlocker:
    def block(self, ip, ttl_s):
        pass

    def unblock(self, ip):
        pass


class FirewallBlocker:
    """Adds addresses to an nftables set whose rule drops them. Commands are run without a shell."""

    def __init__(self, runner=subprocess.run):
        self.runner = runner

    def setup(self):
        for command in NFT_SETUP:
            self.runner(_argv(command), check=True)

    def block(self, ip, ttl_s):
        ip = str(ipaddress.IPv4Address(ip))   # raises on anything that is not a plain IPv4 address
        self.runner(["nft", "add", "element", "inet", "swarmwatch", "blocked", f"{{ {ip} timeout {int(ttl_s)}s }}"],
                    check=True)

    def unblock(self, ip):
        ip = str(ipaddress.IPv4Address(ip))
        self.runner(["nft", "delete", "element", "inet", "swarmwatch", "blocked", f"{{ {ip} }}"], check=True)


def _argv(command):
    """Split an nft command into arguments, keeping a { ... } block as one argument."""
    head, _, rest = command.partition("{")
    if not rest:
        return head.split()
    return head.split() + ["{" + rest]


class ScanWatcher:
    def __init__(self, gateway, tracker, resolver, blocker=None, mode="log", local_ips=(), max_blocks_per_hour=20,
                 max_scores_per_tick=20, recent_s=3600, clock=time.time):
        self.gateway, self.tracker, self.resolver = gateway, tracker, resolver
        self.blocker, self.mode = blocker or NullBlocker(), mode
        self.local_ips, self.max_blocks, self.max_scores, self.recent_s, self.clock = (
            set(local_ips), max_blocks_per_hour, max_scores_per_tick, recent_s, clock)
        self.blocks = []   # timestamps of blocks made, for the hourly cap

    def protected(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return ip in self.local_ips or not address.is_global or self.gateway._allowlisted(ip)

    def tick(self):
        """Score what is due. Returns the number of IP-days scored."""
        if self.mode == "off":
            return 0
        now = self.clock()
        scored = 0
        for ip, day in reversed(self.tracker.ip_days()):   # most recently active first
            if scored >= self.max_scores:
                break
            if self.protected(ip):
                continue
            row = self.tracker.row_for(ip, day, org=self.resolver.lookup(ip))
            if row is None:
                continue
            decision = self.gateway.store.get_decision(ip)
            if decision is not None and not enforcement.is_stale(decision, row):
                continue
            if os.environ.get("LOG_ROWS") == "1":   # diagnostics: feature values only, never the address
                LOG.info("watcher row: %s", json.dumps({k: v for k, v in row.items() if k not in ("source_ip", "ip")}, sort_keys=True))
            ctx = {"ip": ip, "method": "SCAN", "path": "-", "request_id": uuid.uuid4().hex[:12], "now": now, "day": day}
            try:
                decision = self.gateway.scorer.score(row)
            except (scoring.ScoreTimeout, scoring.ScoreError) as exc:
                LOG.warning("scan scoring failed for one visitor: %s", type(exc).__name__)
                continue
            scored += 1
            action = self.gateway.apply_decision(ctx, decision, row)
            if action == "block":
                self._block(ctx, ip, decision)
        return scored

    def _block(self, ctx, ip, decision):
        if self.protected(ip):
            self.gateway._event(ctx, "block_skipped_protected", decision=decision)
            return
        self.blocks = [t for t in self.blocks if ctx["now"] - t < 3600]
        if self.mode != "enforce":
            self.gateway._event(ctx, "would_block", decision=decision)
        elif len(self.blocks) >= self.max_blocks:
            self.gateway._event(ctx, "block_skipped_cap", decision=decision)
        else:
            self.blocker.block(ip, self.gateway.settings.block_ttl_s)
            self.blocks.append(ctx["now"])
            self.gateway._event(ctx, "firewall_block", decision=decision)
