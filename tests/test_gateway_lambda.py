"""Lambda entry point and DynamoDB store, tested with stand-ins (no AWS access needed)."""

import base64
import json

import enforcement
import gateway_handler
import scoring
import stores


class StubDynamo:
    """Just enough of the low-level DynamoDB client: stores items, records calls, canned update results."""

    def __init__(self):
        self.items, self.calls, self.update_result = {}, [], {}

    def put_item(self, TableName, Item):
        self.calls.append(("put_item", Item))
        self.items[(Item["pk"]["S"], Item["sk"]["S"])] = Item

    def get_item(self, TableName, Key, ConsistentRead=False):
        item = self.items.get((Key["pk"]["S"], Key["sk"]["S"]))
        return {"Item": item} if item else {}

    def delete_item(self, TableName, Key):
        self.items.pop((Key["pk"]["S"], Key["sk"]["S"]), None)

    def update_item(self, **kwargs):
        self.calls.append(("update_item", kwargs))
        return {"Attributes": self.update_result}

    def query(self, **kwargs):
        pk = kwargs["ExpressionAttributeValues"][":pk"]["S"]
        rows = sorted((v for (p, _), v in self.items.items() if p == pk), key=lambda i: i["sk"]["S"], reverse=True)
        return {"Items": rows[: kwargs["Limit"]]}


def test_dynamo_store_decisions_round_trip_and_expire():
    clock, client = [1000.0], StubDynamo()
    store = stores.DynamoStore("t", client=client, clock=lambda: clock[0])
    decision = {"action": "block", "confidence": 0.94, "reasons": ["a"]}
    store.put_decision("203.0.113.7", decision, 60)
    assert store.get_decision("203.0.113.7") == decision
    key = client.items[("decision#203.0.113.7", "current")]
    assert key["ttl"]["N"] == "1060"
    clock[0] = 1061.0   # DynamoDB deletes lazily, so the store must check expiry itself
    assert store.get_decision("203.0.113.7") is None
    store.delete_decision("203.0.113.7")


def test_dynamo_store_activity_update_and_parsing():
    client = StubDynamo()
    client.update_result = {"requests": {"N": "4"}, "with_body": {"N": "3"}, "body_bytes": {"N": "400"},
                            "mcp_requests": {"N": "4"}, "mcp_initialize": {"N": "1"}, "mcp_tools_list": {"N": "1"},
                            "mcp_tools_call": {"N": "0"}, "paths": {"SS": ["/mcp", "/sse"]},
                            "agents": {"SS": ["python-httpx"]}, "first_seen": {"N": "100.5"}, "last_seen": {"N": "112"}}
    store = stores.DynamoStore("t", client=client, clock=lambda: 1000.0)
    out = store.bump_activity("203.0.113.7", "2027-01-15", {"requests": 1, "mcp_initialize": 1}, ["/mcp"], ["python-httpx"])
    assert out["requests"] == 4 and out["distinct_paths"] == 2 and out["distinct_agents"] == 1
    assert out["first_seen"] == 100.5 and out["last_seen"] == 112.0
    call = client.calls[-1][1]
    assert call["Key"] == {"pk": {"S": "activity#203.0.113.7#2027-01-15"}, "sk": {"S": "counters"}}
    assert call["UpdateExpression"].startswith("SET first_seen = if_not_exists(first_seen, :now)")
    assert " ADD " in call["UpdateExpression"]
    assert call["ExpressionAttributeValues"][":paths"] == {"SS": ["/mcp"]}


def test_dynamo_store_rate_hits_and_events():
    client = StubDynamo()
    client.update_result = {"hits": {"N": "7"}}
    store = stores.DynamoStore("t", client=client, clock=lambda: 1_800_000_030.0)
    assert store.rate_hit("203.0.113.7", 60) == 7
    assert client.calls[-1][1]["Key"]["sk"] == {"S": str(int(1_800_000_030.0 // 60))}
    for i, request_id in enumerate(("a", "b", "c")):
        store.log_event({"event_date": "2027-01-15", "ts": f"2027-01-15T00:00:0{i}.000Z", "request_id": request_id, "type": "x"})
    assert [e["request_id"] for e in store.events("2027-01-15", limit=2)] == ["c", "b"]


def test_dynamo_store_keeps_every_event_of_one_request():
    store = stores.DynamoStore("t", client=StubDynamo(), clock=lambda: 1_800_000_000.0)
    base = {"event_date": "2027-01-15", "ts": "2027-01-15T00:00:00.000Z", "request_id": "r1"}
    for kind in ("decision", "review_queued", "blocked"):
        store.log_event({**base, "type": kind})
    assert sorted(e["type"] for e in store.events("2027-01-15")) == ["blocked", "decision", "review_queued"]


def make_lambda_gateway(monkeypatch, scorer=None):
    store = stores.MemoryStore()
    gateway = enforcement.Gateway(store, scorer or scoring.FakeScorer(), enforcement.Settings(token="tok"))
    monkeypatch.setitem(gateway_handler._state, "gateway", gateway)
    return gateway, store


def api_event(method="POST", path="/mcp", body="", headers=None, ip="203.0.113.7", base64_body=False):
    if base64_body:
        body = base64.b64encode(body.encode()).decode()
    return {"rawPath": path, "headers": headers or {}, "body": body, "isBase64Encoded": base64_body,
            "requestContext": {"requestId": "req-1", "http": {"method": method, "path": path, "sourceIp": ip}}}


def test_handler_serves_an_authenticated_request_in_api_gateway_format(monkeypatch):
    make_lambda_gateway(monkeypatch)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    out = gateway_handler.lambda_handler(api_event(body=body, headers={"authorization": "Bearer tok"}), None)
    assert out["statusCode"] == 200
    assert len(json.loads(out["body"])["result"]["tools"]) == 3


def test_handler_decodes_base64_bodies_and_uses_the_source_ip(monkeypatch):
    gateway, store = make_lambda_gateway(monkeypatch)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    out = gateway_handler.lambda_handler(api_event(body=body, base64_body=True, ip="198.18.0.5"), None)
    assert out["statusCode"] == 403                       # unauthenticated MCP initialize: blocked by the (fake) model
    assert store.get_decision("198.18.0.5")["action"] == "block"


def test_handler_background_score_job_caches_the_decision(monkeypatch):
    gateway, store = make_lambda_gateway(monkeypatch)
    monkeypatch.setenv("ENDPOINT_NAME", "unused")
    row = {"source_ip": "198.18.0.6", "f_mcp_sessions": 3, "f_mcp_initialize": 1, "f_sessions": 3}
    assert gateway_handler.lambda_handler({"_score_job": {"ip": "198.18.0.6", "row": row}}, None) == {"scored": "198.18.0.6"}
    assert store.get_decision("198.18.0.6")["attacker_type"] == "mcp_reconnaissance"
