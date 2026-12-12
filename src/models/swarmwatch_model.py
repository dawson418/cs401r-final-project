"""SwarmWatch model: every decision comes from the models, with no outside labels.

Pipeline (see docs/04_ml_experiment_log.md for why each piece exists):

1. Inputs: feature set v3, one row per source IP per UTC day
   (src/features/ip_daily_features_v3.sql). GreyNoise classifications/tags
   (gn_*) are never used for training or decisions, only by evaluate.py to
   grade results. Context (ctx_*) is shown to the AI namer as description only.
2. Two-stage k-means (unsupervised). Stage 1 clusters bare scanners; stage 2
   clusters "talkers" (IP-days that sent data, web, or MCP requests) so rare
   behavior such as MCP probing forms its own groups. The groups are our labels.
3. AI naming (src/models/name_clusters.py) turns each group into a name, a
   summary, an attacker type, and a threat level 1-5, from behavior alone.
4. A supervised classifier (multinomial logistic regression, one per stage)
   is trained on the cluster labels. It assigns new IP-days to groups with
   probabilities: high deep inside a group, lower near a boundary. That
   probability is the confidence behind automatic blocking.
5. Isolation Forest unusualness flags behavior unlike anything in training.
6. Group-mix drift (population stability index) raises the new-campaign
   alert; single-IP scores cannot see a campaign, the population mix can.
7. decide() maps threat level + confidence + unusualness to an action, in the
   docs/SPLIT.md section 6 format.
"""

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import StandardScaler

MODEL_FEATURES = [
    # volume and timing
    "f_sessions",
    "f_active_span_s",
    # what it targets
    "f_distinct_dst_ports",
    "f_share_port_443",
    "f_share_web_alt_ports",
    "f_share_telnet",
    "f_share_ssh",
    "f_share_rdp",
    "f_share_sip",
    "f_share_database",
    "f_share_mcp_ports",
    "f_share_other_ports",
    # how it scans
    "f_share_syn_only",
    "f_share_udp",
    "f_share_icmp",
    "f_mean_packets",
    "f_mean_bytes",
    "f_distinct_protocol_sets",
    # how it looks
    "f_distinct_ja4t",
    "f_mean_src_ttl",
    "f_tcp_window",
    "f_tcp_mss",
    "f_tcp_wscale",
    "f_tcp_options",
    "f_src_port_spread",
    "f_share_low_src_port",
    # who owns the network (AI-classified owner kind; see classify_owners.py)
    "f_owner_research",
    "f_owner_cloud",
    "f_owner_isp",
    "f_owner_business",
    # what it tried
    "f_http_sessions",
    "f_distinct_http_paths",
    "f_mcp_sessions",
]

ATTACKER_TYPES = [
    "research_scanner",
    "background_noise",
    "mass_port_scanner",
    "broad_port_sweeper",
    "udp_icmp_prober",
    "web_scanner",
    "credential_bruteforce",
    "botnet_propagation",
    "mcp_reconnaissance",
    "exploitation_attempt",
    "new_pattern",
]

# Threat level (from the AI namer, approved by a human) -> response.
THREAT_PLAYBOOK = {
    1: {"action": "allow",      "notify": "none"},
    2: {"action": "monitor",    "notify": "none"},
    # Threat 3 is watched, not slowed: on the validation week it held only 0.3%
    # malicious traffic, so rate-limiting it mostly hurt harmless traffic.
    3: {"action": "monitor",    "notify": "security_team_digest"},
    4: {"action": "block",      "notify": "security_team_digest"},
    5: {"action": "block",      "notify": "security_team_page"},
}
MCP_TYPES = {"mcp_reconnaissance", "exploitation_attempt"}

# A block is enforced automatically only at or above this confidence;
# below it the decision waits for a human (auto = false).
AUTO_BLOCK_CONFIDENCE = 0.80
# Second opinion from the owner model (AI classification of who runs the
# network; classify_owners.py). Commercial and research scanners (Shodan,
# Shadowserver, ...) send the same single bare SYN as attackers, so the group
# model blocks them; the owner model can tell them apart. A threat-4 block from
# a network the owner model calls a research scanner becomes "monitor". On the
# validation days this cut harmless traffic blocked from 4.5% to 4.0%, and on
# unseen days from 4.3% to 3.6%, with no change in malicious traffic caught.
# Threat 5 (exploitation, botnets) is never downgraded.
OWNER_OVERRIDE_KIND = "research_scanner"
OWNER_OVERRIDE_MAX_THREAT = 4
# Above this unusualness percentile a human is notified even if the group's
# response is mild. Unusual alone never blocks: unusual is not malicious.
REVIEW_UNUSUALNESS = 99.5
# Group-mix drift: the alert threshold is calibrated from how much the mix
# normally varies between training days (median + DRIFT_MADS * MAD of each
# day's drift from the other days), never below DRIFT_MIN_PSI.
DRIFT_MADS = 3.0
DRIFT_MIN_PSI = 0.25

PCT_GRID = np.linspace(0, 100, 201)


OWNER_FEATURES = {
    "f_owner_research": "research_scanner",
    "f_owner_cloud": "cloud_hosting",
    "f_owner_isp": "isp_telecom",
    "f_owner_business": "business_education",
}


def with_owner_features(frame, owner_kinds):
    """Add one-hot owner-kind columns from the AI owner map (unknown owners -> all 0)."""
    kinds = frame["ctx_org"].map(owner_kinds).fillna("unknown") if "ctx_org" in frame else pd.Series("unknown", index=frame.index)
    out = frame.copy()
    for col, kind in OWNER_FEATURES.items():
        out[col] = (kinds == kind).astype(float)
    return out


def prepare(frame):
    """Model input matrix: log-compress heavy-tailed values; missing -> 0."""
    x = frame[MODEL_FEATURES].astype(float).fillna(0.0).clip(lower=0)
    return np.log1p(x)


def is_talker(frame):
    """IP-days that did more than bare scanning: sent data, web, or MCP requests."""
    def col(name):
        return frame[name].astype(float).fillna(0) if name in frame else pd.Series(0.0, index=frame.index)
    return ((col("f_share_with_data") > 0) | (col("f_http_sessions") > 0) | (col("f_mcp_sessions") > 0)).to_numpy()


def choose_k(z, k_values, sample_size, seed):
    """Pick the number of clusters with the best silhouette on a sample."""
    rng = np.random.default_rng(seed)
    idx = rng.choice(len(z), size=min(sample_size, len(z)), replace=False)
    sample = z[idx]
    scores = {}
    for k in k_values:
        if k < len(sample):
            labels = KMeans(n_clusters=k, n_init=5, random_state=seed).fit_predict(sample)
            scores[int(k)] = float(silhouette_score(sample, labels))
    return max(scores, key=scores.get), scores


def rule_hint(p):
    """Behavior-only rule of thumb: a hint for the AI namer and a fallback. Uses no GreyNoise data."""
    if p["share_mcp"] >= 0.2:
        return "mcp_reconnaissance", 4
    if p["f_share_telnet"] >= 0.5:
        return "botnet_propagation", 5
    if p["f_share_ssh"] + p["f_share_rdp"] + p["f_share_database"] >= 0.5:
        return "credential_bruteforce", 4
    if p["f_http_sessions"] >= 1 and p["f_share_syn_only"] < 0.5:
        return "web_scanner", 3
    if p["f_share_udp"] + p["f_share_icmp"] >= 0.5:
        return "udp_icmp_prober", 2
    if p["f_distinct_dst_ports"] >= 5:
        return "broad_port_sweeper", 3
    if p["f_sessions"] >= 10 and p["f_share_syn_only"] >= 0.9:
        return "mass_port_scanner", 3
    return "background_noise", 2


def cluster_profiles(frame, labels):
    """Per-group behavior summary for naming, the dashboard, and evaluation.

    Keys starting with "eval_" come from GreyNoise and are for grading only;
    the namer never sees them (see name_clusters.WITHHELD_PREFIX).
    """
    gn = frame["gn_classification"] if "gn_classification" in frame else pd.Series("unknown", index=frame.index)
    # Self-labeled evidence from our own data (no GreyNoise): did this IP come
    # back on a later day, and did it escalate (send real requests or probe MCP)?
    later_return = np.zeros(len(frame), dtype=bool)
    later_escalate = np.zeros(len(frame), dtype=bool)
    if "source_ip" in frame and "event_date" in frame:
        talk = is_talker(frame)
        days = pd.DataFrame({"ip": frame["source_ip"].to_numpy(), "d": frame["event_date"].to_numpy(), "esc": talk})
        last_day = days.groupby("ip")["d"].transform("max")
        last_esc = days[days["esc"]].groupby("ip")["d"].max()
        later_return = (days["d"] < last_day).to_numpy()
        later_escalate = (days["d"] < days["ip"].map(last_esc).fillna("")).to_numpy() & ~talk
    out = {}
    for cluster in sorted(set(labels)):
        m = labels == cluster
        sub = frame[m]
        p = {f: round(float(sub[f].astype(float).fillna(0).mean()), 4) for f in MODEL_FEATURES}
        p["members"] = int(m.sum())
        p["distinct_ips"] = int(sub["source_ip"].nunique()) if "source_ip" in sub else None
        p["share_mcp"] = round(float((sub["f_mcp_sessions"].fillna(0) > 0).mean()), 4)
        ttl = sub["f_mean_src_ttl"].astype(float).fillna(0)
        p["share_low_ttl"] = round(float(((ttl > 0) & (ttl < 80)).mean()), 4)
        p["share_high_ttl"] = round(float((ttl >= 100).mean()), 4)
        p["share_returning"] = round(float(later_return[m].mean()), 4)
        p["share_later_escalating"] = round(float(later_escalate[m].mean()), 4)
        for name, col, n in (("network_types", "ctx_network_type", 3), ("top_countries", "ctx_country_code", 3),
                             ("top_network_owners", "ctx_org", 5)):
            if col in sub:
                p[name] = {str(k): int(v) for k, v in sub[col].fillna("?").value_counts().head(n).items()}
        p["eval_share_gn_benign"] = round(float((gn[m] == "benign").mean()), 4)
        p["eval_share_gn_bad"] = round(float(gn[m].isin(["malicious", "suspicious"]).mean()), 4)
        # A few example members (no IP addresses) so the namer can see the
        # spread behind the averages.
        ex_cols = ["f_sessions", "f_distinct_dst_ports", "f_share_telnet", "f_share_ssh", "f_share_database",
                   "f_share_port_443", "f_share_other_ports", "f_share_udp", "f_share_icmp", "f_mean_src_ttl",
                   "f_tcp_window", "f_tcp_mss", "f_tcp_wscale", "f_tcp_options",
                   "f_http_sessions", "f_mcp_sessions", "ctx_network_type", "ctx_org", "ctx_country_code"]
        sample = sub.sample(min(5, len(sub)), random_state=7)
        p["examples"] = [
            {c: (round(float(v), 2) if isinstance(v, (int, float, np.floating, np.integer)) else str(v))
             for c, v in row.items() if c in ex_cols}
            for row in sample[[c for c in ex_cols if c in sample]].to_dict("records")
        ]
        p["rule_hint"], p["rule_threat"] = rule_hint(p)
        out[cluster] = p
    return out


def population_stability(current, baseline, floor=1e-4):
    """PSI between two group-share distributions (pd.Series indexed by group)."""
    idx = current.index.union(baseline.index)
    c = current.reindex(idx).fillna(0).clip(lower=floor)
    b = baseline.reindex(idx).fillna(0).clip(lower=floor)
    return float(((c - b) * np.log(c / b)).sum())


@dataclass
class SwarmWatchModel:
    scaler: StandardScaler
    stage1: KMeans
    stage2: KMeans
    classifier1: LogisticRegression   # stage 1 (bare scanners)
    classifier2: LogisticRegression   # stage 2 (talkers)
    iforest: IsolationForest
    anomaly_quantiles: list
    baseline_mix: dict
    drift_threshold: float
    owner_kinds: dict = field(default_factory=dict)
    profiles: dict = field(default_factory=dict)
    names: dict = field(default_factory=dict)   # group -> name, summary, attacker_type, threat_level, source
    version: str = "dev"
    training_info: dict = field(default_factory=dict)

    def kmeans_labels(self, frame, z=None):
        frame = with_owner_features(frame, self.owner_kinds)
        z = self.scaler.transform(prepare(frame)) if z is None else z
        talker = is_talker(frame)
        labels = np.empty(len(frame), dtype=object)
        if (~talker).any():
            labels[~talker] = [f"s1-{c}" for c in self.stage1.predict(z[~talker])]
        if talker.any():
            labels[talker] = [f"s2-{c}" for c in self.stage2.predict(z[talker])]
        return labels

    def classify(self, frame):
        """Group, group probability (confidence), and unusualness percentile per row."""
        frame = with_owner_features(frame, self.owner_kinds)
        z = self.scaler.transform(prepare(frame))
        talker = is_talker(frame)
        groups = np.empty(len(frame), dtype=object)
        confidence = np.zeros(len(frame))
        for clf, mask in ((self.classifier1, ~talker), (self.classifier2, talker)):
            if mask.any():
                proba = clf.predict_proba(z[mask])
                best = proba.argmax(axis=1)
                groups[mask] = clf.classes_[best]
                confidence[mask] = proba[np.arange(len(best)), best]
        unusual = np.interp(-self.iforest.score_samples(z), self.anomaly_quantiles, PCT_GRID)
        return groups, confidence, unusual

    def group_info(self, group):
        named = self.names.get(group) or {}
        prof = self.profiles.get(group, {})
        return {
            "name": named.get("name") or f"Group {group}",
            "summary": named.get("summary", ""),
            "attacker_type": named.get("attacker_type") or prof.get("rule_hint", "background_noise"),
            "threat_level": int(named.get("threat_level") or prof.get("rule_threat", 2)),
        }

    def decide(self, frame):
        """One decision per row, in the docs/SPLIT.md section 6 format."""
        groups, confidence, unusual = self.classify(frame)
        orgs = frame["ctx_org"] if "ctx_org" in frame else pd.Series(None, index=frame.index)
        owners = orgs.map(self.owner_kinds).fillna("unknown").to_numpy()
        decisions = []
        for i, row in enumerate(frame.to_dict("records")):
            g = self.group_info(groups[i])
            play = dict(THREAT_PLAYBOOK[g["threat_level"]])
            conf = round(float(confidence[i]), 3)
            reasons = [f"behaves like group '{g['name']}' (threat {g['threat_level']}/5, {conf:.0%} match)"]
            decided_by = "group_model"
            if (play["action"] == "block" and g["threat_level"] <= OWNER_OVERRIDE_MAX_THREAT
                    and owners[i] == OWNER_OVERRIDE_KIND):
                play = {"action": "monitor", "notify": "security_team_digest"}
                decided_by = "owner_model_override"
                reasons.append("network is run by a research scanner (owner model), so it is watched, not blocked")
            if unusual[i] >= REVIEW_UNUSUALNESS and play["notify"] in ("none", "security_team_digest"):
                play["notify"] = "analyst_review"
                reasons.append(f"more unusual than {unusual[i]:.1f}% of attackers seen in training")
            if g["attacker_type"] in MCP_TYPES and play["notify"] != "security_team_page":
                play["notify"] = "mcp_owner"
            auto = not (play["action"] == "block" and conf < AUTO_BLOCK_CONFIDENCE)
            if not auto:
                reasons.append(f"match {conf:.0%} is below the auto-block bar {AUTO_BLOCK_CONFIDENCE:.0%}; waiting for a human")
            decisions.append({
                "ip": row.get("source_ip"),
                "attacker_group": g["name"],
                "group_summary": g["summary"],
                "attacker_type": g["attacker_type"],
                "threat_level": g["threat_level"],
                "confidence": conf,
                "unusualness": round(float(unusual[i]), 2),
                "action": play["action"],
                "notify": play["notify"],
                "auto": bool(auto),
                "reasons": reasons,
                "model_version": self.version,
                "decided_by": decided_by,
                "group": groups[i],
            })
        return decisions

    def drift(self, frame):
        """New-campaign check for one batch (e.g. one day): PSI of the group mix vs training."""
        groups, _, _ = self.classify(frame)
        current = pd.Series(groups).value_counts(normalize=True)
        baseline = pd.Series(self.baseline_mix)
        psi = population_stability(current, baseline)
        threshold = self.drift_threshold
        jump = (current.reindex(baseline.index.union(current.index)).fillna(0)
                - baseline.reindex(baseline.index.union(current.index)).fillna(0)).sort_values(ascending=False)
        top = jump.index[0]
        return {
            "psi": round(psi, 3),
            "alert": psi >= threshold,
            "threshold": round(threshold, 3),
            "biggest_rise_group": top,
            "biggest_rise_name": self.group_info(top)["name"],
            "share_before": round(float(baseline.get(top, 0.0)), 4),
            "share_now": round(float(current.get(top, 0.0)), 4),
        }


# Group counts. Silhouette alone prefers about 13 + 16 groups, but those
# groups mix attacker types so badly that even perfect threat levels could
# cover at most 45% of malicious traffic; 60 + 30 groups lifts that ceiling to
# 97% (measured with GreyNoise as an outside grader on held-out days; see the
# ML log). Training itself never sees GreyNoise.
DEFAULT_K1 = (60,)
DEFAULT_K2 = (30,)


def train(frame, k1_values=DEFAULT_K1, k2_values=DEFAULT_K2, sample_size=20000, seed=7, version="dev", owner_kinds=None):
    """Fit clustering, the cluster-label classifier, and the unusualness model. Naming is separate."""
    owner_kinds = owner_kinds or {}
    frame = with_owner_features(frame, owner_kinds)
    scaler = StandardScaler().fit(prepare(frame))
    z = scaler.transform(prepare(frame))
    talker = is_talker(frame)

    k1, s1 = choose_k(z[~talker], k1_values, sample_size, seed)
    stage1 = KMeans(n_clusters=k1, n_init=10, random_state=seed).fit(z[~talker])
    k2, s2 = choose_k(z[talker], k2_values, sample_size, seed)
    stage2 = KMeans(n_clusters=k2, n_init=10, random_state=seed).fit(z[talker])

    labels = np.empty(len(frame), dtype=object)
    labels[~talker] = [f"s1-{c}" for c in stage1.labels_]
    labels[talker] = [f"s2-{c}" for c in stage2.labels_]

    # Supervised step: learn the cluster labels the unsupervised step produced.
    def fit_classifier(mask):
        clf = LogisticRegression(C=10.0, max_iter=3000)
        return clf.fit(z[mask], labels[mask])
    classifier1 = fit_classifier(~talker)
    classifier2 = fit_classifier(talker)

    iforest = IsolationForest(n_estimators=200, random_state=seed).fit(z)
    anomaly_q = np.percentile(-iforest.score_samples(z), PCT_GRID).tolist()
    # Drift baseline: average of each training day's group mix, so one spike
    # day cannot dominate. Threshold: how far a training day normally sits
    # from the other days' average (leave-one-day-out), median + 3 MAD.
    days = frame["event_date"].to_numpy() if "event_date" in frame else np.zeros(len(frame))
    daily = pd.crosstab(days, labels, normalize="index")
    baseline_mix = daily.mean(axis=0).to_dict()
    if len(daily) >= 3:
        loo = [population_stability(daily.loc[d], daily.drop(index=d).mean(axis=0)) for d in daily.index]
        med = float(np.median(loo))
        mad = float(np.median(np.abs(np.array(loo) - med)))
        drift_threshold = max(DRIFT_MIN_PSI, med + DRIFT_MADS * mad)
    else:
        drift_threshold = DRIFT_MIN_PSI

    model = SwarmWatchModel(
        scaler=scaler, stage1=stage1, stage2=stage2, classifier1=classifier1, classifier2=classifier2,
        iforest=iforest, anomaly_quantiles=anomaly_q, baseline_mix=baseline_mix, owner_kinds=owner_kinds,
        drift_threshold=float(drift_threshold),
        profiles=cluster_profiles(frame, labels), version=version,
        training_info={
            "rows": int(len(frame)), "talker_rows": int(talker.sum()),
            "k_stage1": int(k1), "k_stage2": int(k2),
            "silhouette_stage1": s1, "silhouette_stage2": s2,
            "features": MODEL_FEATURES,
        },
    )
    return model, labels
