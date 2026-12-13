"""Scoring clients for the gateway: the live SageMaker endpoint, and a fake for tests and demos.

Both take one feature row (feature set v3 column names, see docs/SPLIT.md section 6)
and return one decision dict in the section 6 shape.
"""

import ipaddress
import json
import os

SCORE_TIMEOUT_S = 2.0


class ScoreTimeout(Exception):
    """The endpoint did not answer in time (often a serverless cold start)."""


class ScoreError(Exception):
    """The endpoint answered with an error or something unreadable."""


class SageMakerScorer:
    """Calls the serverless endpoint `swarmwatch-dev-threat` with {"rows": [row]}."""

    def __init__(self, endpoint_name, timeout_s=SCORE_TIMEOUT_S, client=None):
        if client is None:
            import boto3
            from botocore.config import Config
            client = boto3.client("sagemaker-runtime", config=Config(
                connect_timeout=1, read_timeout=timeout_s, retries={"max_attempts": 0}))
        self.endpoint_name, self.client = endpoint_name, client

    def score(self, row):
        try:
            response = self.client.invoke_endpoint(EndpointName=self.endpoint_name, ContentType="application/json",
                                                   Accept="application/json", Body=json.dumps({"rows": [row]}))
            return json.loads(response["Body"].read())["decisions"][0]
        except Exception as exc:  # botocore timeout errors derive from several base classes
            name = type(exc).__name__
            if "Timeout" in name or "timed out" in str(exc).lower():
                raise ScoreTimeout(name) from exc
            raise ScoreError(name) from exc


class FakeScorer:
    """A stand-in with the same contract, for building and testing before the live endpoint is wired in.

    It mimics the playbook in docs/SPLIT.md section 6 using only what a gateway can see. It is NOT the
    model: it has no packet fingerprints, and like the real model it has never seen an exploit.
    """

    def __init__(self, research_ips=None):
        raw = research_ips if research_ips is not None else os.environ.get("FAKE_RESEARCH_IPS", "")
        self.research = [ipaddress.ip_network(x.strip(), strict=False) for x in raw.split(",") if x.strip()]

    def _is_research(self, ip):
        address = ipaddress.ip_address(ip)
        return any(address in network for network in self.research)

    @staticmethod
    def _decision(ip, **fields):
        base = {"ip": ip, "found": True, "attacker_group": None, "group_summary": None, "attacker_type": None,
                "threat_level": 1, "confidence": 0.5, "unusualness": 10.0, "action": "allow", "notify": "none",
                "auto": True, "reasons": [], "model_version": "fake-v0", "decided_by": "fake_scorer"}
        base.update(fields)
        return base

    def score(self, row):
        ip = row["source_ip"]
        mcp = row.get("f_mcp_sessions", 0)
        initialize, tools_list = row.get("f_mcp_initialize", 0), row.get("f_mcp_tools_list", 0)
        if self._is_research(ip):
            return self._decision(
                ip, attacker_group="Known research scanner", attacker_type="research_scanner", threat_level=1,
                confidence=0.97, notify="mcp_owner" if mcp else "none",
                reasons=["network belongs to a known research scanner"] + (["it found the MCP server"] if mcp else []))
        if row.get("f_distinct_http_paths", 0) >= 25 or row.get("f_sessions", 0) >= 300:
            return self._decision(
                ip, attacker_group="Unclassified high-volume behavior", attacker_type="new_pattern", threat_level=3,
                confidence=0.4, unusualness=99.6, action="monitor", notify="analyst_review", auto=False,
                reasons=["behavior is far outside anything seen before", "needs a human decision"])
        if mcp:
            high = initialize >= 1 or tools_list >= 1 or mcp >= 3
            return self._decision(
                ip, attacker_group="Unknown MCP reconnaissance", attacker_type="mcp_reconnaissance", threat_level=4,
                confidence=0.94 if high else 0.6, unusualness=87.5, action="block" if high else "rate_limit",
                notify="mcp_owner",
                reasons=[f"probed MCP on {row.get('f_distinct_http_paths', 0)} paths"]
                + (["sent initialize"] if initialize else []) + (["asked for the tool list"] if tools_list else []))
        return self._decision(ip, attacker_group="Ordinary visitor", attacker_type="background_noise",
                              reasons=["no MCP probing seen"])
