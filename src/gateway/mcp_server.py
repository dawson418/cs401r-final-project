"""Demo MCP server (docs/SPLIT.md task D3).

A small, deliberately safe MCP server over the Streamable HTTP transport. The
SwarmWatch gateway protects it; it is the thing the staged attack is aimed at.

  * Requires authentication: every request needs ``Authorization: Bearer <token>``.
    If no token is configured the server fails closed (everyone gets 401).
  * Three fake tools, each built so that a hostile argument cannot do harm:
      - read_file   reads only inside one fixed folder (demo_docs/); the path is
                    resolved and checked, so ``../`` and symlinks cannot escape;
      - run_report  only runs reports from a fixed list with a validated period;
      - fetch_url   validates the URL (https, allowlisted host, no credentials)
                    and returns canned text; it never opens a network connection,
                    so it cannot be pointed at an internal address.
    There is no tool that runs a shell command.
  * Stateless: JSON responses only, no sessions, no server-sent events.

Only the standard library is used, so Terraform can zip the folder with no build step.
"""

import hashlib
import hmac
import json
import logging
import os
import re
from urllib.parse import urlsplit

LOG = logging.getLogger(__name__)

MCP_PATH = "/mcp"
SUPPORTED_PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "swarmwatch-demo-docs", "version": "0.1.0"}
INSTRUCTIONS = "Fictional demo documents and reports. Authentication is required."
MAX_BODY_BYTES = 1_000_000
MAX_FILE_BYTES = 64_000
DEFAULT_DOCS_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_docs")

REPORT_NAMES = ("revenue", "tickets", "uptime")
PERIOD = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
FETCH_ALLOWED_HOSTS = ("example.com", "www.example.com", "api.example.org")


class ToolError(Exception):
    """A failure whose message is safe to show the caller."""


# ── tools ────────────────────────────────────────────────────────────────────
def _only_args(arguments, allowed):
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    extra = set(arguments) - set(allowed)
    if extra:
        raise ToolError("unexpected argument: " + ", ".join(sorted(map(str, extra))))


def _require_str(arguments, key, max_len=200):
    value = arguments.get(key)
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ToolError(f"{key} must be a non-empty string of at most {max_len} characters")
    return value


def resolve_in_root(root, relative):
    """Resolve `relative` inside `root`, or raise ToolError. Never returns a path outside it."""
    if "\x00" in relative or "\\" in relative or relative.startswith("/"):
        raise ToolError("file not found")
    if any(part in ("..", "") for part in relative.split("/")):
        raise ToolError("file not found")
    root_real = os.path.realpath(root)
    target = os.path.realpath(os.path.join(root_real, relative))
    if os.path.commonpath([root_real, target]) != root_real or not os.path.isfile(target):
        raise ToolError("file not found")
    return target


def tool_read_file(arguments, docs_root):
    _only_args(arguments, ("path",))
    path = resolve_in_root(docs_root, _require_str(arguments, "path"))
    if os.path.getsize(path) > MAX_FILE_BYTES:
        raise ToolError("file too large")
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def tool_run_report(arguments, docs_root):
    _only_args(arguments, ("name", "period"))
    name = _require_str(arguments, "name", 20)
    period = _require_str(arguments, "period", 7)
    if name not in REPORT_NAMES:
        raise ToolError("name must be one of: " + ", ".join(REPORT_NAMES))
    if not PERIOD.match(period):
        raise ToolError("period must look like 2026-09")
    digest = hashlib.sha256(f"{name}|{period}".encode()).digest()
    value = {"revenue": 3.0 + digest[0] / 64, "tickets": 900 + digest[1] * 3, "uptime": 99.0 + digest[2] / 260}[name]
    return f"{name} report for {period} (fictional): {value:,.2f}"


def tool_fetch_url(arguments, docs_root):
    _only_args(arguments, ("url",))
    url = _require_str(arguments, "url", 300)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ToolError("invalid url") from None
    if parts.scheme != "https" or parts.username or parts.password:
        raise ToolError("only plain https URLs are allowed")
    if (parts.hostname or "").lower() not in FETCH_ALLOWED_HOSTS or port not in (None, 443):
        raise ToolError("host is not on the allowlist")
    # Offline stub: a real fetch tool would go here, behind the same checks.
    return f"[offline demo] would fetch https://{parts.hostname}{parts.path or '/'}"


TOOLS = {
    "read_file": {
        "description": "Read a text file from the demo documents folder, by relative path.",
        "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "maxLength": 200}},
                        "required": ["path"], "additionalProperties": False},
        "fn": tool_read_file,
    },
    "run_report": {
        "description": "Run a fictional business report for a month.",
        "inputSchema": {"type": "object",
                        "properties": {"name": {"type": "string", "enum": list(REPORT_NAMES)},
                                       "period": {"type": "string", "pattern": r"^\d{4}-(0[1-9]|1[0-2])$"}},
                        "required": ["name", "period"], "additionalProperties": False},
        "fn": tool_run_report,
    },
    "fetch_url": {
        "description": "Fetch a page from an approved host (offline demo: returns canned text).",
        "inputSchema": {"type": "object", "properties": {"url": {"type": "string", "maxLength": 300}},
                        "required": ["url"], "additionalProperties": False},
        "fn": tool_fetch_url,
    },
}


# ── JSON-RPC ─────────────────────────────────────────────────────────────────
def _error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _result(request_id, result):
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def handle_message(message, docs_root=DEFAULT_DOCS_ROOT):
    """Handle one JSON-RPC message. Returns the response dict, or None when none is due."""
    if not isinstance(message, dict):
        return _error(None, -32600, "Invalid Request")
    if "method" not in message:
        return None  # a response from the client; nothing to do
    method, request_id = message.get("method"), message.get("id")
    if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _error(request_id, -32600, "Invalid Request")
    if "id" not in message:
        return None  # notification
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return _error(request_id, -32602, "Invalid params")

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
        return _result(request_id, {"protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
                                    "serverInfo": SERVER_INFO, "instructions": INSTRUCTIONS})
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        tools = [{"name": n, "description": t["description"], "inputSchema": t["inputSchema"]}
                 for n, t in TOOLS.items()]
        return _result(request_id, {"tools": tools})
    if method == "tools/call":
        name = params.get("name")
        tool = TOOLS.get(name) if isinstance(name, str) else None
        if tool is None:
            return _error(request_id, -32602, "Unknown tool")
        try:
            text, is_error = tool["fn"](params.get("arguments") or {}, docs_root), False
        except ToolError as exc:
            text, is_error = str(exc), True
        except Exception:  # never leak internals to the caller
            LOG.exception("tool %s failed", name)
            text, is_error = "tool failed", True
        return _result(request_id, {"content": [{"type": "text", "text": text}], "isError": is_error})
    return _error(request_id, -32601, "Method not found")


# ── HTTP layer ───────────────────────────────────────────────────────────────
def authenticate(headers, token):
    """True only for a request carrying the configured bearer token. Fails closed."""
    if not token:
        return False
    supplied = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
    scheme, _, value = supplied.partition(" ")
    if scheme.lower() != "bearer" or not value:
        return False
    return hmac.compare_digest(value.strip().encode(), token.encode())


def _json(status, payload, extra=None):
    headers = {"content-type": "application/json"}
    headers.update(extra or {})
    return status, headers, json.dumps(payload).encode() if payload is not None else b""


def handle_http(method, path, body, *, authenticated, docs_root=DEFAULT_DOCS_ROOT):
    """Serve one HTTP request. Returns (status, headers, body bytes).

    The caller decides `authenticated` (see authenticate()), so a gateway can
    use that fact before it reaches this function.
    """
    if path != MCP_PATH:
        return _json(404, {"error": "not found"})
    if not authenticated:
        return _json(401, {"error": "authentication required"}, {"www-authenticate": 'Bearer realm="swarmwatch-demo"'})
    if method != "POST":
        return _json(405, {"error": "method not allowed"}, {"allow": "POST"})
    raw = body if isinstance(body, (bytes, bytearray)) else (body or "").encode()
    if len(raw) > MAX_BODY_BYTES:
        return _json(413, {"error": "request too large"})
    try:
        message = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return _json(400, _error(None, -32700, "Parse error"))
    if isinstance(message, list):
        if not message:
            return _json(400, _error(None, -32600, "Invalid Request"))
        responses = [r for r in (handle_message(m, docs_root) for m in message) if r is not None]
        return _json(200, responses) if responses else _json(202, None)
    response = handle_message(message, docs_root)
    return _json(200, response) if response is not None else _json(202, None)
