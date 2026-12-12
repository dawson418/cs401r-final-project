"""Plain-English briefs for new-pattern alerts.

When the daily monitor raises a new-pattern alert, each surging attacker group
that triggered it gets a short brief written by Claude on Bedrock: what the
group does, where it comes from, how big it is against a normal day, and how
the model is already handling it.

The brief is built only from the model's own decisions and the day's feature
rows. GreyNoise verdicts are left out (they only grade the model), and no IP
addresses are included, since the brief is sent by email. It informs people;
it changes no decision.
"""

import json
import statistics
from collections import Counter

BRIEF_MAX_TOKENS = 500


def _num(row, key):
    try:
        return float(row.get(key) or 0)
    except (TypeError, ValueError):
        return 0.0


def _top(values, k=5):
    counts = Counter(v for v in values if v)
    return [{"name": name, "ip_days": n} for name, n in counts.most_common(k)]


def surge_facts(surge, rows, decisions):
    """Facts about one surging group, from that day's rows and the model's decisions."""
    group = surge["group"]
    members = [(r, d) for r, d in zip(rows, decisions) if d.get("group") == group]
    if not members:
        return None
    mrows = [r for r, _ in members]
    first = members[0][1]

    def median(key):
        return round(statistics.median(_num(r, key) for r in mrows), 3)

    return {
        "group": group,
        "name": first.get("attacker_group"),
        "summary": first.get("group_summary"),
        "attacker_type": first.get("attacker_type"),
        "threat_level": first.get("threat_level"),
        "ip_days_today": surge["ip_days"],
        "usual_ip_days": surge.get("usual"),
        "share_of_day": surge.get("share"),
        "top_networks": _top(r.get("ctx_org") for r in mrows),
        "top_countries": _top(r.get("ctx_country_code") for r in mrows),
        "network_types": _top((r.get("ctx_network_type") for r in mrows), k=3),
        "behavior_medians": {
            "sessions": median("f_sessions"),
            "distinct_ports": median("f_distinct_dst_ports"),
            "share_port_443": median("f_share_port_443"),
            "share_syn_only": median("f_share_syn_only"),
            "share_udp": median("f_share_udp"),
            "share_icmp": median("f_share_icmp"),
            "mean_src_ttl": median("f_mean_src_ttl"),
        },
        "ip_days_with_mcp_requests": sum(1 for r in mrows if _num(r, "f_mcp_sessions") > 0),
        "ip_days_with_web_requests": sum(1 for r in mrows if _num(r, "f_http_sessions") > 0),
        "model_actions": dict(Counter(d.get("action") for _, d in members)),
        "decided_by": dict(Counter(d.get("decided_by", "group_model") for _, d in members)),
    }


PROMPT = """You are writing a short alert brief for the SwarmWatch team, who run \
honeypots that watch attacks on MCP (Model Context Protocol) servers.

Today's traffic contained a surge of one attacker group, found by our \
clustering model. Using ONLY the facts below, write a brief of at most 150 words \
in plain English with these four parts, each one or two sentences:
1. What happened: the group, how many IP-days today versus a normal day, and its share of the day.
2. Who: the main networks, countries and network types.
3. What it does: its behavior in plain words (for example "single bare connection attempts to port 443").
4. How we are handling it: the model's actions on this group.

Do not invent facts, numbers, intent or attribution, and do not guess why the \
group is doing this or what machines it uses; the group summary is the only \
interpretation allowed. Do not recommend blocking networks or countries. If MCP \
or web requests are zero, say the group did not reach MCP or web endpoints. \
Write plain text for an email: start each part with its label and a colon \
(What happened:, Who:, What it does:, How we are handling it:), no Markdown \
headings or bold.

Date: {date}
Facts (JSON):
{facts}"""


def write_brief(client, model_id, day, facts):
    """Ask Claude for the brief. Returns text, or raises on a Bedrock error."""
    reply = client.converse(
        modelId=model_id,
        messages=[{"role": "user", "content": [{"text": PROMPT.format(date=day, facts=json.dumps(facts, indent=1))}]}],
        inferenceConfig={"maxTokens": BRIEF_MAX_TOKENS, "temperature": 0.0},
    )
    return reply["output"]["message"]["content"][0]["text"].strip()


def alert_message(day, report, briefs, location):
    """SNS email body for a new-pattern alert."""
    d = report["drift"]
    lines = [f"SwarmWatch new-pattern alert for {day}",
             f"Drift: PSI {d['psi']} ({d['level']}). IP-days scored: {report['ip_days']}.", ""]
    for b in briefs:
        f = b["facts"]
        lines.append(f"== {f['name']} (group {f['group']}, threat {f['threat_level']}/5) ==")
        lines.append(b.get("brief") or f"(no AI brief: {b.get('error')})")
        lines.append("")
    lines.append(f"Full report: {location}")
    return "\n".join(lines)
