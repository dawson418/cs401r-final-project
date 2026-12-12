"""Daily drift and new-pattern checks on the model's attacker-group mix.

Plain Python (no numpy/pandas) so the monitoring Lambda needs no layers.

Each day is compared with the days just before it, not with the training
data: attack traffic alternates between quiet weeks and campaign bursts, so a
fixed training average sits far from every day. The baseline is the per-group
MEDIAN share over the previous days, so one burst day in the window does not
hide the next one.

Two signals:
  * PSI (population stability index) of today's group mix vs that baseline,
    read with the usual bands: < 0.10 stable, 0.10-0.25 moderate,
    >= 0.25 shift, >= 1.0 a new campaign (major shift).
  * Surging groups: a group with at least SURGE_FACTOR x its usual daily IP
    count AND SURGE_MIN_EXTRA more IPs than usual AND at least
    SURGE_MIN_SHARE of today's traffic. A surge holding NEW_PATTERN_SHARE of
    the day raises the new-pattern alert on its own.
"""

import math
import statistics

PSI_FLOOR = 1e-3
PSI_SHIFT = 0.25
PSI_MAJOR = 1.0
SURGE_FACTOR = 3.0
SURGE_MIN_EXTRA = 200
SURGE_MIN_SHARE = 0.02
NEW_PATTERN_SHARE = 0.05
MIN_HISTORY_DAYS = 3


def shares(counts):
    total = sum(counts.values())
    return {g: c / total for g, c in counts.items()} if total else {}


def psi(current, baseline, floor=PSI_FLOOR):
    """Population stability index between two {group: share} mixes."""
    total = 0.0
    for g in set(current) | set(baseline):
        c = max(current.get(g, 0.0), floor)
        b = max(baseline.get(g, 0.0), floor)
        total += (c - b) * math.log(c / b)
    return total


def median_mix(history_counts):
    """Per-group median share over earlier days, renormalized to sum to 1."""
    mixes = [shares(c) for c in history_counts if sum(c.values())]
    groups = set().union(*mixes) if mixes else set()
    med = {g: statistics.median(m.get(g, 0.0) for m in mixes) for g in groups}
    total = sum(med.values())
    return {g: v / total for g, v in med.items() if v > 0} if total else {}


def usual_counts(history_counts):
    groups = set().union(*history_counts) if history_counts else set()
    return {g: statistics.median(c.get(g, 0) for c in history_counts) for g in groups}


def level(value):
    if value >= PSI_MAJOR:
        return "major"
    if value >= PSI_SHIFT:
        return "shift"
    if value >= 0.10:
        return "moderate"
    return "stable"


def check_day(today_counts, history_counts):
    """Drift verdict for one day's {group: ip_days} given earlier days' counts.

    history_counts: list of {group: ip_days} for the previous days (any order).
    """
    history = [h for h in history_counts if sum(h.values())]
    if len(history) < MIN_HISTORY_DAYS or not sum(today_counts.values()):
        return {"status": "warming_up" if sum(today_counts.values()) else "no_data",
                "history_days": len(history), "psi": None, "level": None,
                "surges": [], "new_pattern_alert": False}
    total = sum(today_counts.values())
    value = psi(shares(today_counts), median_mix(history))
    usual = usual_counts(history)
    surges = []
    for g, n in today_counts.items():
        u = usual.get(g, 0)
        if n >= SURGE_FACTOR * u and n >= u + SURGE_MIN_EXTRA and n >= SURGE_MIN_SHARE * total:
            surges.append({"group": g, "ip_days": n, "usual": u, "share": round(n / total, 4)})
    surges.sort(key=lambda s: -s["ip_days"])
    alert = value >= PSI_MAJOR or any(s["share"] >= NEW_PATTERN_SHARE for s in surges)
    return {"status": "ok", "history_days": len(history), "psi": round(value, 3), "level": level(value),
            "surges": surges, "new_pattern_alert": alert}
