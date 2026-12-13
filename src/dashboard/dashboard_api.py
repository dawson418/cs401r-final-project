"""Dashboard backend (docs/SPLIT.md task D7): turns the gateway's event log and the daily monitoring
reports into the JSON the four screens draw.

It is plain functions over two small interfaces, so the same code runs against fake data, the local
gateway, or the deployed tables:

  store    the gateway store (src/gateway/stores.py): events(day, limit), get_decision(ip),
           delete_decision(ip), log_event(event)
  reports  .get(day) -> the monitoring report dict for that UTC day (src/monitoring/handler.py), or None
  scenarios  a function returning the latest scenario-suite results (a list), or None

Nothing here holds an attacker identifier longer than the request: IPs come from the event log and are
shown only to the people who run the dashboard.
"""

import ipaddress
import time
from datetime import date, datetime, timedelta, timezone

EVENT_LIMIT = 1000
REVIEW_VERDICTS = {"approve": "review_approved", "undo": "review_undone"}
# docs/SPLIT.md section 6: what each threat level does
LEVEL_ACTION = {1: "allow", 2: "monitor", 3: "rate_limit", 4: "block", 5: "block"}
STOPPED = {"blocked", "payload_block", "rate_limited"}
HARMLESS_BLOCKED_TARGET = 0.10      # CLAUDE.md quality bar
BLOCK_COVERAGE_TARGET = 0.70


def _day(value):
    return value.isoformat() if isinstance(value, date) else value


def _clock_day(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")


def _parse_ts(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def valid_ip(text):
    try:
        return str(ipaddress.ip_address((text or "").strip()))
    except ValueError:
        return None


def _decision_view(decision):
    if not decision:
        return None
    keys = ("attacker_group", "attacker_type", "threat_level", "confidence", "unusualness", "action", "notify",
            "auto", "reasons", "model_version", "decided_by", "found")
    return {k: decision.get(k) for k in keys if k in decision}


def _event_view(event):
    view = {k: event.get(k) for k in ("ts", "request_id", "ip", "type", "method", "path", "status") if k in event}
    if event.get("decision"):
        view["decision"] = _decision_view(event["decision"])
    for key in ("reviewer", "verdict", "rule", "classes", "error"):
        if key in event:
            view[key] = event[key]
    return view


class Dashboard:
    def __init__(self, store, reports, scenarios=None, clock=time.time, since=None):
        """`since` (epoch seconds) hides every event logged before it, so a demo can start from a blank page. It does
        not delete anything: the daily reports are unaffected and the event log keeps its history."""
        self.store, self.reports, self.scenarios, self.clock, self.since = store, reports, scenarios, clock, since

    # ── helpers ─────────────────────────────────────────────────────────────
    def today(self):
        return _clock_day(self.clock())

    def _events(self, day):
        events = self.store.events(day, limit=EVENT_LIMIT)
        if self.since is None:
            return events
        return [e for e in events if _parse_ts(e["ts"]).timestamp() >= self.since]

    def _latest_report(self, days_back=14):
        today = datetime.fromtimestamp(self.clock(), timezone.utc).date()
        for offset in range(days_back):
            day = today - timedelta(days=offset)
            report = self.reports.get(day.isoformat())
            if report and not report.get("history_only"):
                return report
        return None

    def _open_reviews(self, events):
        resolved = {e["request_id"] for e in events if e.get("type") in REVIEW_VERDICTS.values()}
        return [e for e in events if e.get("type") == "review_queued" and e["request_id"] not in resolved]

    # ── screen 1: overview ──────────────────────────────────────────────────
    def overview(self, day=None):
        day = day or self.today()
        events = self._events(day)
        by_type = {}
        for e in events:
            by_type[e.get("type")] = by_type.get(e.get("type"), 0) + 1
        decisions = [e for e in events if e.get("type") == "decision"]
        scored_ips = {e["ip"] for e in decisions}
        stopped = [e for e in events if e.get("type") in STOPPED]
        blocked_ips = {e["ip"] for e in events if e.get("type") in ("blocked", "payload_block")}
        groups_live = {e["decision"]["attacker_group"] for e in decisions
                       if e.get("decision") and e["decision"].get("attacker_group")}
        report = self._latest_report()
        hourly = [{"hour": h, "stopped": 0, "passed": 0} for h in range(24)]
        for e in events:
            kind = e.get("type")
            if kind not in STOPPED and kind not in ("served", "decision"):
                continue
            hour = _parse_ts(e["ts"]).hour
            if kind in STOPPED:
                hourly[hour]["stopped"] += 1
            elif kind == "served":
                hourly[hour]["passed"] += 1
        return {
            "day": day,
            "tiles": {
                "visitors_scored": len(scored_ips),
                "attacker_groups_live": len(groups_live),
                "requests_refused": len(stopped),
                "attackers_stopped": len(blocked_ips),
                "legitimate_served": by_type.get("served", 0),
                "review_queue": len(self._open_reviews(events)),
                "scoring_failures": by_type.get("score_error", 0) + by_type.get("score_timeout", 0),
            },
            "hourly": hourly,
            "honeypot": None if not report else {
                "event_date": report["event_date"], "ip_days": report["ip_days"],
                "groups": len(report["group_counts"]), "blocked_share": report["blocked_share"],
                "model_version": report["model_version"],
                "new_pattern_alert": bool(report["drift"].get("new_pattern_alert")),
                "drift_level": report["drift"].get("level"),
            },
            "note": ("Counts come from the gateway's event log for this UTC day. The log records decisions and "
                     "refusals, not every request, so 'visitors scored' is the number of distinct sources the model "
                     "decided on." + ("" if self.since is None else
                                      f" Showing activity since {datetime.fromtimestamp(self.since, timezone.utc):%H:%M} UTC; "
                                      "earlier events are hidden, not deleted.")),
        }

    # ── screen 2: attacker groups ───────────────────────────────────────────
    def groups(self):
        report = self._latest_report()
        if not report:
            return {"event_date": None, "groups": [], "briefs": [], "live": self._live_groups(self.today())}
        counts, names = report["group_counts"], report["group_names"]
        total = sum(counts.values()) or 1
        surging = {s["group"]: s for s in report["drift"].get("surges", [])}
        rows = []
        for gid, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            meta = names.get(gid, {})
            level = meta.get("threat_level")
            rows.append({"group": gid, "name": meta.get("name", gid), "attacker_type": meta.get("attacker_type"),
                         "threat_level": level, "ip_days": n, "share": round(n / total, 4),
                         "response": LEVEL_ACTION.get(level, "monitor"),
                         "surging": gid in surging, "usual_ip_days": surging.get(gid, {}).get("usual")})
        briefs = self._recent_briefs()
        return {"event_date": report["event_date"], "model_version": report["model_version"], "ip_days": report["ip_days"],
                "groups": rows, "briefs": briefs, "live": self._live_groups(self.today())}

    def _recent_briefs(self, days=14):
        """New-pattern briefs from the last `days` daily reports, newest first."""
        today = datetime.fromtimestamp(self.clock(), timezone.utc).date()
        out = []
        for offset in range(days):
            day = (today - timedelta(days=offset)).isoformat()
            for b in (self.reports.get(day) or {}).get("campaign_briefs", []):
                if b.get("facts"):
                    out.append({"day": day, "group": b["facts"]["group"], "name": b["facts"].get("name"), "text": b.get("brief"),
                                "facts": {k: b["facts"].get(k) for k in (
                                    "summary", "ip_days_today", "usual_ip_days", "top_networks", "top_countries",
                                    "network_types", "model_actions")}})
        return out

    def _live_groups(self, day):
        seen = {}
        for e in self._events(day):
            d = e.get("decision")
            if e.get("type") != "decision" or not d:
                continue
            entry = seen.setdefault(d.get("attacker_group") or "unnamed", {
                "name": d.get("attacker_group"), "attacker_type": d.get("attacker_type"),
                "threat_level": d.get("threat_level"), "ips": set()})
            entry["ips"].add(e["ip"])
        return sorted(({**{k: v for k, v in g.items() if k != "ips"}, "visitors": len(g["ips"])}
                       for g in seen.values()), key=lambda g: -g["visitors"])

    # ── screen 3: live feed, review queue, lookup ───────────────────────────
    def feed(self, day=None, limit=60):
        events = self._events(day or self.today())[:max(1, min(int(limit), 300))]
        return {"events": [_event_view(e) for e in events]}

    def review_queue(self, day=None):
        events = self._events(day or self.today())
        return {"items": [_event_view(e) for e in self._open_reviews(events)]}

    def lookup(self, ip_text):
        ip = valid_ip(ip_text)
        if not ip:
            return 400, {"error": "not an IP address"}
        today = self.today()
        yesterday = _day(datetime.fromtimestamp(self.clock(), timezone.utc).date() - timedelta(days=1))
        history = [e for day in (today, yesterday) for e in self._events(day) if e.get("ip") == ip]
        return 200, {"ip": ip, "cached_decision": _decision_view(self.store.get_decision(ip)),
                     "events": [_event_view(e) for e in history[:50]],
                     "note": None if history or self.store.get_decision(ip) else
                     "No gateway activity for this address in the last two UTC days."}

    def review(self, request_id, ip_text, verdict, reviewer):
        """Approve keeps the model's decision. Undo drops the cached decision so the next request is scored again."""
        ip = valid_ip(ip_text)
        if verdict not in REVIEW_VERDICTS or not ip or not request_id:
            return 400, {"error": "need request_id, a valid ip, and verdict approve or undo"}
        open_ids = {e["request_id"] for e in self._open_reviews(self._events(self.today()))}
        if request_id not in open_ids:
            return 404, {"error": "no open review item with that id"}
        now = self.clock()
        if verdict == "undo":
            self.store.delete_decision(ip)
        self.store.log_event({
            "ts": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "event_date": _clock_day(now), "request_id": request_id, "ip": ip, "type": REVIEW_VERDICTS[verdict],
            "method": "-", "path": "-", "reviewer": (reviewer or "dashboard")[:40], "verdict": verdict})
        return 200, {"ok": True, "verdict": verdict}

    # ── screen 4: impact ───────────────────────────────────────────────────
    def impact(self, days=14):
        days = max(1, min(int(days), 60))
        today = datetime.fromtimestamp(self.clock(), timezone.utc).date()
        series = []
        for offset in range(days - 1, -1, -1):
            day = (today - timedelta(days=offset)).isoformat()
            report = self.reports.get(day)
            if not report:
                continue
            grade = report.get("grading_only_greynoise", {})
            unusual = report.get("unusual_share")
            series.append({
                "day": day, "ip_days": report["ip_days"], "blocked_share": report.get("blocked_share"),
                "bad_blocked": grade.get("bad_blocked"), "benign_blocked": grade.get("benign_blocked"),
                "psi": report["drift"].get("psi"), "new_pattern_alert": bool(report["drift"].get("new_pattern_alert")),
                "unusual_ip_days": None if unusual is None else round(unusual * report["ip_days"]),
                "model_version": report.get("model_version"),
            })
        scenarios = self.scenarios() if self.scenarios else None
        passed = [s for s in (scenarios or []) if s.get("passed") is True]
        counted = [s for s in (scenarios or []) if s.get("passed") is not None]
        return {"series": series,
                "targets": {"harmless_blocked_max": HARMLESS_BLOCKED_TARGET, "block_coverage_min": BLOCK_COVERAGE_TARGET},
                "scenarios": scenarios,
                "scenario_pass": {"passed": len(passed), "counted": len(counted)} if scenarios else None,
                "time_to_block": self.time_to_block(),
                "note": ("Grades use GreyNoise's verdicts as the reference only; GreyNoise never feeds a decision. "
                         "'Unusual IP-days' are the ones the model ranks in its top 0.5% of unusualness, the share an "
                         "analyst would be asked to look at.")}

    def time_to_block(self, day=None):
        """For each source that was first seen and then blocked today: seconds from its first logged event to the block."""
        first, blocked = {}, {}
        for e in sorted(self._events(day or self.today()), key=lambda e: e["ts"]):
            ip = e.get("ip")
            first.setdefault(ip, e["ts"])
            if e.get("type") in ("blocked", "payload_block"):
                blocked.setdefault(ip, e["ts"])
        times = sorted((_parse_ts(blocked[ip]) - _parse_ts(first[ip])).total_seconds() for ip in blocked)
        if not times:
            return None
        return {"sources": len(times), "median_s": round(times[len(times) // 2], 2), "max_s": round(times[-1], 2)}

    # ── routing (used by the local server and any Lambda wrapper) ───────────
    def route(self, method, path, query, body):
        """Return (status, json-able). `query` is a dict of single values; `body` is a dict."""
        if method == "GET":
            if path == "/api/overview":
                return 200, self.overview(query.get("day"))
            if path == "/api/groups":
                return 200, self.groups()
            if path == "/api/feed":
                return 200, self.feed(query.get("day"), query.get("limit", 60))
            if path == "/api/review-queue":
                return 200, self.review_queue(query.get("day"))
            if path == "/api/lookup":
                return self.lookup(query.get("ip", ""))
            if path == "/api/impact":
                return 200, self.impact(query.get("days", 14))
        if method == "POST" and path == "/api/review":
            return self.review(body.get("request_id"), body.get("ip"), body.get("verdict"), body.get("reviewer"))
        return 404, {"error": "not found"}
