"""Grade a SwarmWatch model on held-out days.

GreyNoise's classifications are used here, and only here, as an outside
answer key. They never reach training or decisions, so this is a fair test.

Targets, fixed before tuning (docs/04_ml_experiment_log.md):
- bad_covered    >= 0.70  protective action (block / rate_limit) on IP-days
                          GreyNoise calls malicious or suspicious
- benign_affected <= 0.10 blocks OR rate-limits on IP-days GreyNoise calls
                          harmless (rate-limiting everyone would otherwise
                          look like perfect coverage)
- drift alert fires on the first day of the November 17 burst, and rarely on
  ordinary days (checked by burst_replay())
- groups are stable on new data (classifier_agreement, high)
"""

import numpy as np
import pandas as pd

PROTECTIVE = {"block", "rate_limit"}
TARGETS = {"bad_covered": 0.70, "benign_affected": 0.10}


def decisions_frame(model, frame):
    d = pd.DataFrame(model.decide(frame), index=frame.index)
    keep = ["source_ip", "event_date", "f_sessions", "f_mcp_sessions", "gn_classification"]
    return pd.concat([frame[[c for c in keep if c in frame]], d], axis=1)


def impact_metrics(model, frame):
    d = decisions_frame(model, frame)
    bad = d["gn_classification"].isin(["malicious", "suspicious"]).to_numpy()
    benign = (d["gn_classification"] == "benign").to_numpy()
    blocked = (d["action"] == "block").to_numpy()
    protective = d["action"].isin(PROTECTIVE).to_numpy()

    days = sorted(d["event_date"].unique())
    prevented_bad = []
    for today, tomorrow in zip(days, days[1:]):
        blocked_ips = set(d.loc[(d["event_date"] == today) & blocked & d["auto"].to_numpy(), "source_ip"])
        nxt = d[d["event_date"] == tomorrow]
        nbad = nxt["gn_classification"].isin(["malicious", "suspicious"])
        if nbad.any():
            prevented_bad.append(nxt.loc[nbad & nxt["source_ip"].isin(blocked_ips), "f_sessions"].sum()
                                 / nxt.loc[nbad, "f_sessions"].sum())

    # Does the model's threat level line up with the outside answer key?
    by_threat = d[["threat_level", "gn_classification"]].groupby("threat_level").apply(
        lambda g: pd.Series({
            "ip_days": len(g),
            "gn_bad_share": round(float(g["gn_classification"].isin(["malicious", "suspicious"]).mean()), 3),
            "gn_benign_share": round(float((g["gn_classification"] == "benign").mean()), 3),
        }))

    # Stability: does the classifier agree with the k-means assignment on new data?
    groups, _, _ = model.classify(frame)
    agreement = float((groups == model.kmeans_labels(frame)).mean())

    m = {
        "rows": int(len(d)),
        "bad_covered": round(float(protective[bad].mean()), 4) if bad.any() else None,
        "benign_blocked": round(float(blocked[benign].mean()), 4) if benign.any() else None,
        "benign_affected": round(float(protective[benign].mean()), 4) if benign.any() else None,
        "all_traffic_affected": round(float(protective.mean()), 4),
        "bad_blocked": round(float(blocked[bad].mean()), 4) if bad.any() else None,
        "auto_share": round(float(d["auto"].mean()), 4),
        "review_share": round(float((d["notify"] == "analyst_review").mean()), 4),
        "prevented_next_day_bad": round(float(np.mean(prevented_bad)), 4) if prevented_bad else None,
        "classifier_agreement": round(agreement, 4),
        "action_mix": {k: round(float(v), 4) for k, v in d["action"].value_counts(normalize=True).items()},
        "mcp_rows": int((d["f_mcp_sessions"].fillna(0) > 0).sum()),
        "mcp_actions": {k: int(v) for k, v in d.loc[d["f_mcp_sessions"].fillna(0) > 0, "action"].value_counts().items()},
        "by_threat_level": by_threat.to_dict(orient="index"),
    }
    m["meets_targets"] = bool(
        m["bad_covered"] is not None and m["bad_covered"] >= TARGETS["bad_covered"]
        and m["benign_affected"] is not None and m["benign_affected"] <= TARGETS["benign_affected"]
    )
    return m


def burst_replay(train_fn, frame, burst_day="2026-11-17", namer=None):
    """Train only on days before the burst, then run the daily drift check on each day after.

    Returns per-day drift results: the alert should fire on burst_day and stay
    quiet on the ordinary days before it.
    """
    pre = frame[frame["event_date"] < burst_day].reset_index(drop=True)
    model, _ = train_fn(pre)
    if namer is not None:
        model.names = namer(model.profiles)
    out = {}
    days = sorted(frame["event_date"].unique())
    for day in days[: days.index(burst_day) + 3]:
        out[day] = model.drift(frame[frame["event_date"] == day].reset_index(drop=True))
    return out
