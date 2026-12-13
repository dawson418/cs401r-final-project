"""Gateway enforcement (docs/SPLIT.md task D4): the layer in front of the demo MCP server.

For every request, in order:

  1. Count what this source IP has done today (the "live activity" the model scores).
  2. Authenticated clients and allowlisted IPs skip the model, so a legitimate client is never blocked.
  3. Everyone else: look up the cached decision for the IP; if there is none, score the IP's live
     activity with the model. A slow endpoint (cold start) never holds the request up: the request goes
     through as "monitor" and scoring finishes in the background (`defer`).
  4. Apply the decision: allow / monitor pass; rate_limit throttles; an automatic block is refused with
     403; a block that needs a human (auto = false) passes but lands in the review queue.
  5. Payload check (payload_check.py): obvious command injection, path traversal and SSRF are refused
     and logged as labeled examples.
  6. Hand the request to the demo MCP server (mcp_server.py), which requires authentication.

Every step that matters writes an event to the store; the dashboard reads those.

Caching: a block is remembered for `block_ttl_s` (default 24 hours) and answered without calling the model.
Every other decision is remembered only briefly (`soft_ttl_s`, default 60 s), and is scored again as soon as
the visitor's MCP activity changes or its request count doubles, because live behavior changes within a
session: the first request of a reconnaissance sequence looks harmless.
"""

import ipaddress
import json
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass, field

import mcp_server
import payload_check
import scoring
import stores

LOG = logging.getLogger(__name__)

KNOWN_ATTACKER_TYPES = {
    "research_scanner", "background_noise", "mass_port_scanner", "broad_port_sweeper", "udp_icmp_prober",
    "web_scanner", "credential_bruteforce", "botnet_propagation", "mcp_reconnaissance", "exploitation_attempt",
    "new_pattern",
}
MCP_PATH = re.compile(r"^/(api/)?(mcp|sse|messages)", re.IGNORECASE)
_METHOD = {name: re.compile(r'"method"\s*:\s*"' + re.escape(name) + '"')
           for name in ("initialize", "tools/list", "tools/call")}


@dataclass
class Settings:
    token: str = ""
    allowlist: tuple = ()
    block_ttl_s: int = 86400
    soft_ttl_s: int = 60
    rate_limit: int = 20
    rate_window_s: int = 60
    docs_root: str = mcp_server.DEFAULT_DOCS_ROOT
    row_defaults: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls, token, env=None):
        env = os.environ if env is None else env
        networks = tuple(ipaddress.ip_network(x.strip(), strict=False)
                         for x in env.get("ALLOWLIST_CIDRS", "").split(",") if x.strip())
        return cls(token=token, allowlist=networks,
                   block_ttl_s=int(env.get("BLOCK_TTL_S", 86400)), soft_ttl_s=int(env.get("SOFT_TTL_S", 60)),
                   rate_limit=int(env.get("RATE_LIMIT", 20)), rate_window_s=int(env.get("RATE_WINDOW_S", 60)),
                   row_defaults=json.loads(env.get("ROW_DEFAULTS_JSON") or "{}"))


@dataclass
class Response:
    status: int
    headers: dict
    body: bytes

    def json(self):
        return json.loads(self.body) if self.body else None


def build_feature_row(ip, day, counters, defaults=None):
    """Turn live gateway activity into a feature-set-v3 row (see src/features/ip_daily_features_v3.sql).

    Only features a gateway can observe are filled in. TTL, TCP fingerprint, source-port behavior and
    network-owner features are invisible behind API Gateway; they stay absent, and the endpoint counts
    absent features as 0. `defaults` (settings.row_defaults) can supply stand-in values under the row.
    """
    n = max(counters["requests"], 1)
    row = {
        "source_ip": ip, "event_date": day,
        "f_sessions": counters["requests"],
        "f_active_span_s": round(max(counters["last_seen"] - counters["first_seen"], 0.0), 1),
        "f_distinct_dst_ports": 1, "f_share_port_443": 1.0, "f_share_tcp": 1.0,
        "f_share_with_data": counters["with_body"] / n,
        "f_mean_bytes": counters["body_bytes"] / n, "f_total_data_bytes": counters["body_bytes"],
        "f_http_sessions": counters["requests"], "f_tls_sessions": counters["requests"],
        "f_distinct_http_paths": counters["distinct_paths"], "f_distinct_user_agents": counters["distinct_agents"],
        "f_mcp_sessions": counters["mcp_requests"], "f_mcp_initialize": counters["mcp_initialize"],
        "f_mcp_tools_list": counters["mcp_tools_list"], "f_mcp_tools_call": counters["mcp_tools_call"],
    }
    return {**(defaults or {}), **row}


MCP_BASIS_KEYS = ("f_mcp_sessions", "f_mcp_initialize", "f_mcp_tools_list", "f_mcp_tools_call")
VOLUME_BASIS_KEYS = ("f_sessions", "f_distinct_http_paths")
BASIS_KEYS = MCP_BASIS_KEYS + VOLUME_BASIS_KEYS


# What a person reviewing a decision is shown about the source's behavior. Counts, shares and network values only: no
# addresses, no request text, no credentials. It is logged with the review_queued event.
EVIDENCE_KEYS = (
    "f_sessions", "f_active_span_s", "f_distinct_dst_ports", "f_share_tcp", "f_share_udp", "f_share_icmp", "f_share_syn_only",
    "f_share_with_data", "f_share_telnet", "f_share_ssh", "f_share_rdp", "f_share_sip", "f_share_database", "f_share_port_443",
    "f_share_web_alt_ports", "f_share_mcp_ports", "f_share_other_ports", "f_http_sessions", "f_distinct_http_paths",
    "f_mcp_sessions", "f_mean_src_ttl", "f_tcp_window", "f_src_port_spread", "f_mean_packets", "f_mean_bytes")


def evidence(row):
    out = {k: round(float(row[k]), 3) for k in EVIDENCE_KEYS if isinstance(row.get(k), (int, float)) and not isinstance(row.get(k), bool)}
    if isinstance(row.get("ctx_org"), str) and row["ctx_org"]:
        out["org"] = row["ctx_org"][:80]
    return out


def is_stale(decision, row):
    """A non-block decision is out of date once the visitor's MCP activity changed or its volume doubled."""
    basis = decision.get("_basis")
    if not basis or policy(decision)[0] == "block":
        return False
    if any(row.get(k, 0) != basis.get(k, 0) for k in MCP_BASIS_KEYS):
        return True
    return any(row.get(k, 0) > 2 * max(basis.get(k, 0), 1) for k in VOLUME_BASIS_KEYS)


def policy(decision):
    """Turn a model decision into (action to enforce, needs human review).

    Unknown attacker types and unknown actions are never enforced automatically (docs/SPLIT.md section 6).
    """
    action, auto = decision.get("action", "allow"), decision.get("auto", True)
    if decision.get("attacker_type") not in KNOWN_ATTACKER_TYPES and decision.get("found", True):
        return "monitor", True
    if action not in ("allow", "monitor", "rate_limit", "block"):
        return "monitor", True
    if action in ("block", "rate_limit") and not auto:
        return "monitor", True
    return action, (not auto) or decision.get("notify") == "analyst_review"


class Gateway:
    def __init__(self, store, scorer, settings, defer=None, clock=time.time, row_source=None, session_source=None):
        self.store, self.scorer, self.settings, self.defer, self.clock = store, scorer, settings, defer, clock
        # row_source(ip, day, counters) -> feature row, or None to fall back to the counters-only row. The
        # front end (src/frontend) supplies rows built from measured packets and connections.
        self.row_source = row_source
        # session_source(ip, day) -> {"total": n, "rows": [...]}: plain session rows for a person reviewing a decision
        self.session_source = session_source

    # ── main entry ──────────────────────────────────────────────────────────
    def handle(self, ip, method, path, headers, body, request_id=None):
        now = self.clock()
        ctx = {"ip": ip, "method": method, "path": path, "request_id": request_id or uuid.uuid4().hex[:12],
               "now": now, "day": stores.utc_day(now)}
        headers = {str(k).lower(): v for k, v in (headers or {}).items()}
        body = body if isinstance(body, (bytes, bytearray)) else (body or "").encode()
        text = body.decode("utf-8", errors="replace")
        authenticated = mcp_server.authenticate(headers, self.settings.token)

        is_mcp = bool(MCP_PATH.match(path)) or "jsonrpc" in text
        deltas = {"requests": 1, "with_body": 1 if body else 0, "body_bytes": len(body),
                  "mcp_requests": 1 if is_mcp else 0,
                  "mcp_initialize": 1 if _METHOD["initialize"].search(text) else 0,
                  "mcp_tools_list": 1 if _METHOD["tools/list"].search(text) else 0,
                  "mcp_tools_call": 1 if _METHOD["tools/call"].search(text) else 0}
        agent = headers.get("user-agent", "")
        counters = self.store.bump_activity(ip, ctx["day"], deltas, paths=[path], agents=[agent] if agent else [])

        if not authenticated and not self._allowlisted(ip):
            refused = self._enforce(ctx, counters)
            if refused:
                return refused

        findings = payload_check.check_payload(body) if body else []
        if findings:
            self._event(ctx, "payload_block", status=403, **payload_check.summarize(findings))
            return self._refuse(403, ctx)

        status, response_headers, response_body = mcp_server.handle_http(
            method, path, bytes(body), authenticated=authenticated, docs_root=self.settings.docs_root)
        if status == 401:
            self._event(ctx, "auth_denied", status=401)
        elif authenticated:
            self._event(ctx, "served", status=status)
        return Response(status, response_headers, response_body)

    # ── decisions ───────────────────────────────────────────────────────────
    def apply_decision(self, ctx, decision, row):
        """Cache a freshly scored decision and log it. Also used when background scoring finishes."""
        action, review = policy(decision)
        ttl = self.settings.block_ttl_s if action == "block" else self.settings.soft_ttl_s
        decision = {**decision, "_basis": {k: row.get(k, 0) for k in BASIS_KEYS}}
        self.store.put_decision(ctx["ip"], decision, ttl)
        self._event(ctx, "decision", decision=decision, enforced_action=action)
        if review:
            extra = {}
            if self.session_source:
                try:
                    extra["sessions"] = self.session_source(ctx["ip"], ctx["day"])
                except Exception:  # a missing detail must not stop the review item
                    LOG.exception("could not read session rows")
            self._event(ctx, "review_queued", decision=decision, enforced_action=action, evidence=evidence(row), **extra)
        return action

    def _enforce(self, ctx, counters):
        ip = ctx["ip"]
        row = (self.row_source(ip, ctx["day"], counters) if self.row_source else None) \
            or build_feature_row(ip, ctx["day"], counters, self.settings.row_defaults)
        decision = self.store.get_decision(ip)
        if decision is not None and is_stale(decision, row):
            decision = None
        scored = decision is None
        if scored:
            try:
                decision = self.scorer.score(row)
            except scoring.ScoreTimeout:
                self._event(ctx, "score_timeout")
                if self.defer:
                    self.defer(ip, row)
                return None  # let it through as "monitor"; the next request is enforced from the cache
            except scoring.ScoreError as exc:
                self._event(ctx, "score_error", error=str(exc))
                return None
            action = self.apply_decision(ctx, decision, row)
        else:
            action = policy(decision)[0]

        if action == "block":
            self._event(ctx, "blocked", decision=decision, cached=not scored, status=403)
            return self._refuse(403, ctx)
        if action == "rate_limit" and self.store.rate_hit(ip, self.settings.rate_window_s) > self.settings.rate_limit:
            self._event(ctx, "rate_limited", decision=decision, status=429)
            return self._refuse(429, ctx, {"retry-after": str(self.settings.rate_window_s)})
        return None

    # ── helpers ─────────────────────────────────────────────────────────────
    def _allowlisted(self, ip):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.settings.allowlist)

    @staticmethod
    def _refuse(status, ctx, extra=None):
        # Deliberately uninformative: the caller learns nothing about why or how the model decided.
        message = {403: "forbidden", 429: "too many requests"}.get(status, "refused")
        headers = {"content-type": "application/json", **(extra or {})}
        return Response(status, headers, json.dumps({"error": message, "request_id": ctx["request_id"]}).encode())

    def _event(self, ctx, kind, decision=None, **fields):
        event = {"ts": stores.utc_iso(ctx["now"]), "event_date": ctx["day"], "request_id": ctx["request_id"],
                 "ip": ctx["ip"], "type": kind, "method": ctx["method"], "path": ctx["path"], **fields}
        if decision:
            event["decision"] = {k: decision.get(k) for k in (
                "attacker_group", "attacker_type", "threat_level", "confidence", "unusualness", "action", "notify",
                "auto", "reasons", "model_version", "decided_by", "found")}
            event["decision"].update({k: decision[k] for k in ("group", "group_summary") if decision.get(k)})
        try:
            self.store.log_event(event)
        except Exception:  # logging must never take the gateway down
            LOG.exception("could not write event")
