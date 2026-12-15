"""State for the gateway: cached decisions, per-IP live activity, rate limits, and the event log.

Two interchangeable implementations with the same methods:
  * MemoryStore: in-process, for tests, the local server and the scenario suite.
  * DynamoStore: one DynamoDB table (partition key `pk`, sort key `sk`, TTL attribute `ttl`).

    decision#<ip>            / current        the cached decision for an IP
    activity#<ip>#<day>      / counters       what that IP did against the gateway today
    rate#<ip>                / <window number> request counter for rate limiting
    events#<day>             / <iso time>#<id> the decision / enforcement log (dashboard feed)

The low-level DynamoDB client is used so there are no Decimal conversions.
"""

import json
import threading
import time
from datetime import datetime, timezone

ACTIVITY_TTL_S = 3 * 86400
EVENT_TTL_S = 30 * 86400
COUNTER_KEYS = ("requests", "with_body", "body_bytes", "mcp_requests", "mcp_initialize", "mcp_tools_list",
                "mcp_tools_call")


def utc_day(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")


def utc_iso(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class MemoryStore:
    def __init__(self, clock=time.time):
        self.clock = clock
        self._lock = threading.Lock()
        self._decisions = {}
        self._activity = {}
        self._rates = {}
        self._events = []

    def get_decision(self, ip):
        with self._lock:
            entry = self._decisions.get(ip)
            if entry and entry["expires"] > self.clock():
                return json.loads(entry["decision"])
            self._decisions.pop(ip, None)
            return None

    def put_decision(self, ip, decision, ttl_s):
        with self._lock:
            self._decisions[ip] = {"decision": json.dumps(decision), "expires": self.clock() + ttl_s}

    def delete_decision(self, ip):
        with self._lock:
            self._decisions.pop(ip, None)

    def bump_activity(self, ip, day, deltas, paths=(), agents=()):
        now = self.clock()
        with self._lock:
            row = self._activity.setdefault((ip, day), {k: 0 for k in COUNTER_KEYS} | {
                "paths": set(), "agents": set(), "first_seen": now})
            for key, amount in deltas.items():
                row[key] += amount
            row["paths"].update(paths)
            row["agents"].update(agents)
            row["last_seen"] = now
            return {**{k: row[k] for k in COUNTER_KEYS}, "distinct_paths": len(row["paths"]),
                    "distinct_agents": len(row["agents"]), "first_seen": row["first_seen"],
                    "last_seen": row["last_seen"]}

    def rate_hit(self, ip, window_s):
        window = int(self.clock() // window_s)
        with self._lock:
            key = (ip, window)
            self._rates[key] = self._rates.get(key, 0) + 1
            return self._rates[key]

    def log_event(self, event):
        with self._lock:
            self._events.append(dict(event))

    def events(self, day, limit=200):
        with self._lock:
            matching = [e for e in self._events if e.get("event_date") == day]
        return sorted(matching, key=lambda e: e["ts"], reverse=True)[:limit]

    def clear_ip(self, ip, day):
        """Forget one visitor: its cached decision and its activity counters for the day (demo reset)."""
        with self._lock:
            self._decisions.pop(ip, None)
            self._activity.pop((ip, day), None)
            for key in [k for k in self._rates if k[0] == ip]:
                del self._rates[key]

    def clear(self):
        with self._lock:
            self._decisions.clear(), self._activity.clear(), self._rates.clear(), self._events.clear()


class DynamoStore:
    def __init__(self, table_name, client=None, clock=time.time):
        if client is None:
            import boto3
            client = boto3.client("dynamodb")
        self.table, self.client, self.clock = table_name, client, clock

    # decisions
    def get_decision(self, ip):
        item = self.client.get_item(TableName=self.table, Key={"pk": {"S": f"decision#{ip}"}, "sk": {"S": "current"}},
                                    ConsistentRead=True).get("Item")
        # DynamoDB removes expired items lazily, so check the expiry ourselves.
        if not item or int(item["ttl"]["N"]) <= self.clock():
            return None
        return json.loads(item["decision"]["S"])

    def put_decision(self, ip, decision, ttl_s):
        now = self.clock()
        self.client.put_item(TableName=self.table, Item={
            "pk": {"S": f"decision#{ip}"}, "sk": {"S": "current"}, "decision": {"S": json.dumps(decision)},
            "ttl": {"N": str(int(now + ttl_s))}, "updated": {"S": utc_iso(now)}})

    def delete_decision(self, ip):
        self.client.delete_item(TableName=self.table, Key={"pk": {"S": f"decision#{ip}"}, "sk": {"S": "current"}})

    def clear_ip(self, ip, day):
        """Forget one visitor: its cached decision and its activity counters for the day (demo reset)."""
        self.delete_decision(ip)
        self.client.delete_item(TableName=self.table, Key={"pk": {"S": f"activity#{ip}#{day}"}, "sk": {"S": "counters"}})

    # activity
    def bump_activity(self, ip, day, deltas, paths=(), agents=()):
        now = self.clock()
        names, values = {"#ttl": "ttl"}, {":now": {"N": repr(now)}, ":ttl": {"N": str(int(now + ACTIVITY_TTL_S))}}
        add = []
        for i, (key, amount) in enumerate(deltas.items()):
            names[f"#c{i}"], values[f":c{i}"] = key, {"N": str(amount)}
            add.append(f"#c{i} :c{i}")
        for label, items in (("paths", paths), ("agents", agents)):
            if items:
                names[f"#{label}"], values[f":{label}"] = label, {"SS": sorted(set(items))}
                add.append(f"#{label} :{label}")
        expression = "SET first_seen = if_not_exists(first_seen, :now), last_seen = :now, #ttl = :ttl"
        if add:
            expression += " ADD " + ", ".join(add)
        item = self.client.update_item(
            TableName=self.table, Key={"pk": {"S": f"activity#{ip}#{day}"}, "sk": {"S": "counters"}},
            UpdateExpression=expression, ExpressionAttributeNames=names, ExpressionAttributeValues=values,
            ReturnValues="ALL_NEW")["Attributes"]
        counters = {k: int(item.get(k, {"N": "0"})["N"]) for k in COUNTER_KEYS}
        return {**counters, "distinct_paths": len(item.get("paths", {}).get("SS", [])),
                "distinct_agents": len(item.get("agents", {}).get("SS", [])),
                "first_seen": float(item["first_seen"]["N"]), "last_seen": float(item["last_seen"]["N"])}

    # rate limiting
    def rate_hit(self, ip, window_s):
        now = self.clock()
        item = self.client.update_item(
            TableName=self.table, Key={"pk": {"S": f"rate#{ip}"}, "sk": {"S": str(int(now // window_s))}},
            UpdateExpression="ADD hits :one SET #ttl = :ttl", ExpressionAttributeNames={"#ttl": "ttl"},
            ExpressionAttributeValues={":one": {"N": "1"}, ":ttl": {"N": str(int(now + 2 * window_s))}},
            ReturnValues="UPDATED_NEW")["Attributes"]
        return int(item["hits"]["N"])

    # event log
    def log_event(self, event):
        now = self.clock()
        self.client.put_item(TableName=self.table, Item={
            # One request logs several events with the same time and id (decision, then review_queued or blocked), so the
            # type is part of the key; without it each one overwrites the last.
            "pk": {"S": f"events#{event['event_date']}"}, "sk": {"S": f"{event['ts']}#{event['request_id']}#{event['type']}"},
            "event": {"S": json.dumps(event)}, "ttl": {"N": str(int(now + EVENT_TTL_S))}})

    def events(self, day, limit=200):
        response = self.client.query(
            TableName=self.table, KeyConditionExpression="pk = :pk", ExpressionAttributeValues={":pk": {"S": f"events#{day}"}},
            ScanIndexForward=False, Limit=limit)
        return [json.loads(item["event"]["S"]) for item in response.get("Items", [])]
