"""Name each attacker cluster with an AI summary (Amazon Bedrock: Claude Haiku or Nova Pro).

The model reads one cluster's behavior profile and returns a short group name,
a one-to-two sentence summary, and an attacker type. It may pick a type from
our list or say "new_pattern" for behavior that fits none of them, which is
why we chose an AI namer: it can describe attack styles nobody anticipated.

Only behavior is sent: feature averages, MCP share, network types and
countries. GreyNoise classifications and tags are withheld, so checking the
names against GreyNoise afterwards is a fair test. No IP addresses are sent.

If Bedrock fails or returns something invalid, the cluster falls back to the
rule-of-thumb hint from swarmwatch_model.rule_hint().
"""

import json
import os
import re
import time

import boto3
import numpy as np

from swarmwatch_model import ATTACKER_TYPES

# Claude Haiku is the namer (the account's Anthropic use-case form was submitted
# on 2026-12-11). Amazon Nova Pro is the fallback. Override with SWARMWATCH_NAMER_MODEL.
CLAUDE_MODEL_ID = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
NOVA_MODEL_ID = "us.amazon.nova-pro-v1:0"
SONNET_MODEL_ID = "us.anthropic.claude-sonnet-4-6"  # strongest model available to this account
MODEL_ID = os.environ.get("SWARMWATCH_NAMER_MODEL", SONNET_MODEL_ID)

# Profile keys starting with this prefix come from GreyNoise and are for
# grading only; they must never reach the namer.
WITHHELD_PREFIX = "eval_"

FEATURE_MEANINGS = {
    "f_sessions": "connections per day",
    "f_active_span_s": "seconds between first and last connection that day",
    "f_distinct_dst_ports": "different ports tried per day",
    "f_share_port_443": "share of connections to port 443 (HTTPS)",
    "f_share_web_alt_ports": "share to alternate web ports (80, 8080, 8000, 3000, 8443)",
    "f_share_telnet": "share to telnet ports (23, 2323), the classic IoT-botnet target",
    "f_share_ssh": "share to SSH ports (22, 2222)",
    "f_share_rdp": "share to remote desktop (3389)",
    "f_share_sip": "share to VoIP/SIP (5060)",
    "f_share_database": "share to database ports (MySQL, Postgres, MSSQL, Redis, MongoDB, Elasticsearch, Memcached)",
    "f_share_mcp_ports": "share to the honeypot's MCP service ports (9001, 9002, 9009)",
    "f_share_other_ports": "share to all other ports (random-port sweeping)",
    "f_mean_src_ttl": "average IP time-to-live as received (about 40-60 suggests Linux/IoT senders, 100-128 Windows, 150-255 network gear or tuned scanners)",
    "f_share_syn_only": "share of bare scans (TCP SYN, never connected)",
    "f_share_udp": "share of UDP traffic",
    "f_share_icmp": "share of ping (ICMP) traffic",
    "f_mean_packets": "average packets per connection",
    "f_mean_bytes": "average bytes per connection",
    "f_distinct_protocol_sets": "different protocol combinations used",
    "f_distinct_ja4t": "different TCP client fingerprints",
    "f_tcp_window": "typical TCP window size in the sender's SYN (tool/OS fingerprint; e.g. 1024 or 65535 are common for mass-scanning tools, 29200/64240 for stock Linux)",
    "f_tcp_mss": "typical TCP maximum segment size (0 means the option was absent, typical of raw-packet scanners)",
    "f_tcp_wscale": "typical TCP window-scale value (tool/OS fingerprint)",
    "f_tcp_options": "typical number of TCP options in the SYN (1 or fewer suggests a stripped-down scanning tool; 5+ suggests a full OS network stack, e.g. an infected device)",
    "f_src_port_spread": "spread (std dev) of source ports used",
    "f_share_low_src_port": "share of connections from source ports below 32768",
    "f_owner_research": "share of members whose network owner is a research/census scanning organization (AI-classified)",
    "f_owner_cloud": "share of members on cloud/hosting/VPS networks (servers anyone can rent)",
    "f_owner_isp": "share of members on consumer/business ISP or telecom networks (often infected home or IoT devices)",
    "f_owner_business": "share of members on ordinary company, university or government networks",
    "f_http_sessions": "web (HTTP) requests per day",
    "f_distinct_http_paths": "different web paths requested",
    "f_mcp_sessions": "MCP protocol requests per day",
}

PROMPT = """You are a security analyst naming a group of internet attackers that a clustering model found in honeypot data.
The honeypot pretends to be a vulnerable MCP (Model Context Protocol) server. Each group member is one source IP on one day.

Group statistics (averages over members unless noted):
{stats}

Attacker types you may choose from:
{types}
Choose "new_pattern" only if the behavior clearly fits none of the others.
A rule of thumb suggests: {hint}. Use it only if the statistics support it.

Threat level, from the point of view of someone running an MCP server:
1 = harmless (e.g. recognizable research or internet-census scanning)
2 = low (light, untargeted probing)
3 = medium (systematic scanning or probing worth slowing down)
4 = high (targeted at services that get compromised, e.g. credential guessing, MCP probing by unknown parties)
5 = critical (active exploitation or botnet propagation)
Analyst rules (follow them; low engagement per IP does NOT lower the level, attackers spread work across many IPs):
1. Mostly telnet ports: 5 (botnet recruiting).
2. Mostly SSH, RDP, or database ports: 4 (credential guessing / service attack reconnaissance).
3. Probing of MCP endpoints by networks that are not research organizations: 4.
4. Purpose-built raw-packet scanning tools (average TTL 150 or more AND 1.5 or fewer TCP options, typical of ZMap/masscan-style research and census scanners), or members mostly on research-organization networks: 1.
5. Bare scanning sent through a full operating-system network stack (average TTL under 100 AND 4 or more TCP options) from networks with no research organizations: 4. These are compromised or rented machines used as attack infrastructure.
6. Mostly ping/UDP probing: 2.
7. Anything else: use judgment between 2 and 3; do not default to 3.
- Cloud and hosting providers (e.g. Microsoft, Amazon, Google Cloud, Alibaba, Tencent, DigitalOcean, OVH, Akamai/Linode, Hetzner) are NOT research organizations: attackers rent servers there. Research organizations are dedicated scanning projects such as Censys, Shodan, Palo Alto Cortex Xpanse, Shadowserver, Driftnet, Onyphe, BinaryEdge, Modat, Internet Census or university projects.
Apply the first rule that matches, in the order listed, and say which one in threat_reason.

Naming rules:
- Name what makes THIS group distinctive (its dominant port, protocol, volume, web or MCP activity, or network type), so it can't be confused with other scanner groups. Use Title Case, no underscores.
- If members make web (HTTP) requests or MCP requests, that matters more than port scanning.

Reply with JSON only, no other text:
{{"name": "<short group name, at most 6 words>",
  "summary": "<one or two plain-English sentences describing what these attackers do>",
  "attacker_type": "<one type from the list>",
  "threat_level": <integer 1-5>,
  "threat_reason": "<one short sentence: why this threat level>"}}"""


def behavior_stats(profile):
    lines = []
    for key, meaning in FEATURE_MEANINGS.items():
        if key in profile:
            lines.append(f"- {meaning}: {profile[key]:.3g}")
    lines.append(f"- members (IP-days): {profile['members']}; distinct IPs: {profile.get('distinct_ips')}")
    lines.append(f"- share of members that probed MCP endpoints: {profile['share_mcp']:.0%}")
    if "share_low_ttl" in profile:
        lines.append(f"- share of members with Linux/IoT-like TTLs (under 80): {profile['share_low_ttl']:.0%}; with high TTLs (100+): {profile['share_high_ttl']:.0%}")
        lines.append(f"- share of members whose IP came back on a later day: {profile['share_returning']:.0%}")
        lines.append(f"- share of bare-scanning members whose IP LATER escalated to real requests or MCP probing: {profile['share_later_escalating']:.1%} (dataset average is about 1%; higher means this group tends to lead to attacks)")
    if profile.get("network_types"):
        lines.append(f"- most common network types: {profile['network_types']}")
    if profile.get("top_countries"):
        lines.append(f"- most common countries: {profile['top_countries']}")
    if profile.get("top_network_owners"):
        members = max(int(profile["members"]), 1)
        owners = ", ".join(f"{k} ({v / members:.0%} of members)" for k, v in profile["top_network_owners"].items())
        lines.append(f"- top network owners (WHOIS organization), with share of members: {owners}")
    if profile.get("examples"):
        lines.append("- five example members (one IP-day each; shares are fractions of that IP's connections):")
        for ex in profile["examples"]:
            lines.append("    " + json.dumps(ex))
    return "\n".join(lines)


def name_one(client, profile, temperature=0.0):
    prompt = PROMPT.format(
        stats=behavior_stats({k: v for k, v in profile.items() if not k.startswith(WITHHELD_PREFIX)}),
        types=", ".join(ATTACKER_TYPES),
        hint=f"{profile.get('rule_hint', 'none')} (threat {profile.get('rule_threat', '?')})",
    )
    reply = client.converse(
        modelId=MODEL_ID,
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"maxTokens": 400, "temperature": temperature},
    )
    text = reply["output"]["message"]["content"][0]["text"]
    match = re.search(r"\{.*\}", text, re.S)
    data = json.loads(match.group(0))
    if data.get("attacker_type") not in ATTACKER_TYPES:
        raise ValueError(f"unknown attacker_type {data.get('attacker_type')!r}")
    threat = int(data.get("threat_level"))
    if threat not in range(1, 6):
        raise ValueError(f"threat_level out of range: {threat}")
    return {
        "name": str(data["name"])[:60],
        "summary": str(data["summary"])[:400],
        "attacker_type": data["attacker_type"],
        "threat_level": threat,
        "threat_reason": str(data.get("threat_reason", ""))[:200],
        "source": f"bedrock:{MODEL_ID}",
    }


def name_clusters(profiles, session=None, region="us-east-2", attempts=4, votes=3):
    """Return {cluster: {"name", "summary", "attacker_type", "threat_level", "source"}} for every cluster.

    Threat ratings vary between runs, so each group is rated `votes` times
    (the first at temperature 0, the rest at 0.7) and the median level is used.
    """
    client = (session or boto3.Session(region_name=region)).client("bedrock-runtime", region_name=region)
    names = {}
    for cluster, profile in profiles.items():
        error = None
        samples = []
        for vote in range(votes):
            for attempt in range(attempts):
                try:
                    samples.append(name_one(client, profile, temperature=0.0 if vote == 0 else 0.7))
                    break
                except Exception as exc:  # throttling or a malformed reply: back off and retry
                    error = exc
                    time.sleep(2 ** attempt)
        if samples:
            chosen = dict(samples[0])
            chosen["threat_level"] = int(np.median([x["threat_level"] for x in samples]))
            chosen["threat_votes"] = [x["threat_level"] for x in samples]
            names[cluster] = chosen
        if cluster not in names:  # fall back to the rule hint and record why
            hint = profile.get("rule_hint", "background_noise")
            names[cluster] = {
                "name": hint.replace("_", " ").title(),
                "summary": "",
                "attacker_type": hint,
                "threat_level": int(profile.get("rule_threat", 2)),
                "threat_reason": "rule-of-thumb fallback",
                "source": f"rule_fallback ({type(error).__name__})",
            }
    return names
