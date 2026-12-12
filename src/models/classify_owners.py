"""Classify network owners (WHOIS organizations) into a few kinds with an AI model.

The clustering can't tell a research scanner on a cloud host from an attacker
renting a server next to it, because they behave alike. Who owns the network
is a strong clue, and a language model knows, for example, that Censys is a
research scanner, Microsoft is a cloud provider, and Korea Telecom is a
consumer ISP. This turns that general knowledge into model features.

These are AI labels for networks, from general knowledge. They are not
GreyNoise labels and are not about individual IPs' behavior.
"""

import json
import os
import re
import time

import boto3

OWNER_KINDS = ["research_scanner", "cloud_hosting", "isp_telecom", "business_education", "unknown"]
MODEL_ID = os.environ.get("SWARMWATCH_OWNER_MODEL", "us.anthropic.claude-haiku-4-5-20251001-v1:0")

PROMPT = """Classify each network owner (a WHOIS organization name seen sending internet traffic) into exactly one kind:
- research_scanner: organizations whose main business is scanning the internet for research, census, attack-surface or security-rating purposes (e.g. Censys, Shodan, Palo Alto Networks Cortex Xpanse, Shadowserver, Driftnet, Onyphe, BinaryEdge, Bitsight, Modat, Internet Census projects, university scanning projects)
- cloud_hosting: cloud, VPS, hosting, CDN or data-center providers whose servers customers rent (e.g. Microsoft, Amazon, Google, Alibaba, DigitalOcean, OVH, Hetzner, Akamai/Linode, small VPS hosts)
- isp_telecom: consumer or business internet service providers and telecoms (home and mobile connections)
- business_education: ordinary companies, universities, governments
- unknown: you genuinely cannot tell

Owners:
{owners}

Reply with JSON only: an object mapping each owner name exactly as given to its kind."""


def classify_owners(owners, session=None, region="us-east-2", batch=50, attempts=4):
    client = (session or boto3.Session(region_name=region)).client("bedrock-runtime", region_name=region)
    result = {}
    for start in range(0, len(owners), batch):
        chunk = owners[start:start + batch]
        for attempt in range(attempts):
            try:
                reply = client.converse(
                    modelId=MODEL_ID,
                    messages=[{"role": "user", "content": [{"text": PROMPT.format(owners="\n".join(f"- {o}" for o in chunk))}]}],
                    inferenceConfig={"maxTokens": 4000, "temperature": 0},
                )
                text = reply["output"]["message"]["content"][0]["text"]
                data = json.loads(re.search(r"\{.*\}", text, re.S).group(0))
                for owner in chunk:
                    kind = data.get(owner, "unknown")
                    result[owner] = kind if kind in OWNER_KINDS else "unknown"
                break
            except Exception:
                time.sleep(2 ** attempt)
        else:
            for owner in chunk:
                result.setdefault(owner, "unknown")
    return result
