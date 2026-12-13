"""Unit tests for the demo MCP server (SPLIT.md D3). No AWS access needed."""

import json
import os

import pytest

import mcp_server

TOKEN = "unit-test-token"


def rpc(method, params=None, request_id=1):
    message = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if params is not None:
        message["params"] = params
    return message


def call_tool(name, arguments, docs_root=mcp_server.DEFAULT_DOCS_ROOT):
    response = mcp_server.handle_message(rpc("tools/call", {"name": name, "arguments": arguments}), docs_root)
    return response["result"]


def post(message, authenticated=True, path="/mcp"):
    return mcp_server.handle_http("POST", path, json.dumps(message).encode(), authenticated=authenticated)


# ── authentication ──────────────────────────────────────────────────────────
def test_authenticate_accepts_only_the_exact_bearer_token():
    assert mcp_server.authenticate({"Authorization": f"Bearer {TOKEN}"}, TOKEN)
    assert mcp_server.authenticate({"authorization": f"bearer {TOKEN}"}, TOKEN)
    assert not mcp_server.authenticate({"authorization": "Bearer wrong"}, TOKEN)
    assert not mcp_server.authenticate({"authorization": TOKEN}, TOKEN)
    assert not mcp_server.authenticate({}, TOKEN)


def test_authentication_fails_closed_without_a_configured_token():
    assert not mcp_server.authenticate({"authorization": "Bearer "}, "")
    assert not mcp_server.authenticate({"authorization": "Bearer anything"}, None)


def test_unauthenticated_requests_get_401():
    status, headers, _ = post(rpc("tools/list"), authenticated=False)
    assert status == 401
    assert headers["www-authenticate"].startswith("Bearer")


def test_only_the_mcp_path_exists():
    for path in ("/sse", "/messages/", "/api/mcp", "/"):
        status, _, _ = post(rpc("initialize"), path=path)
        assert status == 404


# ── protocol ────────────────────────────────────────────────────────────────
def test_initialize_negotiates_a_supported_version():
    result = mcp_server.handle_message(rpc("initialize", {"protocolVersion": "2025-03-26"}))["result"]
    assert result["protocolVersion"] == "2025-03-26"
    assert "tools" in result["capabilities"]
    result = mcp_server.handle_message(rpc("initialize", {"protocolVersion": "1999-01-01"}))["result"]
    assert result["protocolVersion"] == mcp_server.SUPPORTED_PROTOCOLS[0]


def test_tools_list_names_the_three_safe_tools_and_no_shell():
    tools = mcp_server.handle_message(rpc("tools/list"))["result"]["tools"]
    assert {t["name"] for t in tools} == {"read_file", "run_report", "fetch_url"}
    assert all(t["inputSchema"]["additionalProperties"] is False for t in tools)


def test_notifications_get_202_and_no_body():
    status, _, body = post(rpc("notifications/initialized", request_id=None))
    assert (status, body) == (202, b"")


def test_ping_unknown_method_and_bad_requests():
    assert mcp_server.handle_message(rpc("ping"))["result"] == {}
    assert mcp_server.handle_message(rpc("nope"))["error"]["code"] == -32601
    assert mcp_server.handle_message([1])["error"]["code"] == -32600
    assert mcp_server.handle_message({"jsonrpc": "1.0", "method": "ping", "id": 1})["error"]["code"] == -32600
    assert mcp_server.handle_message(rpc("tools/call", {"name": "nope"}))["error"]["code"] == -32602


def test_parse_error_batches_and_wrong_method():
    status, _, body = mcp_server.handle_http("POST", "/mcp", b"{not json", authenticated=True)
    assert status == 400 and json.loads(body)["error"]["code"] == -32700
    status, _, body = post([rpc("ping", request_id=1), rpc("ping", request_id=2)])
    assert status == 200 and len(json.loads(body)) == 2
    assert mcp_server.handle_http("GET", "/mcp", b"", authenticated=True)[0] == 405
    assert mcp_server.handle_http("POST", "/mcp", b"x" * (mcp_server.MAX_BODY_BYTES + 1), authenticated=True)[0] == 413


# ── tools work for legitimate use ───────────────────────────────────────────
def test_read_file_returns_demo_documents():
    result = call_tool("read_file", {"path": "reports/q3-summary.txt"})
    assert result["isError"] is False
    assert "Q3 Summary" in result["content"][0]["text"]


def test_run_report_is_deterministic():
    first = call_tool("run_report", {"name": "revenue", "period": "2026-09"})
    second = call_tool("run_report", {"name": "revenue", "period": "2026-09"})
    assert first == second and first["isError"] is False


def test_fetch_url_allows_only_approved_hosts_and_never_touches_the_network():
    result = call_tool("fetch_url", {"url": "https://example.com/status"})
    assert result["isError"] is False and "offline demo" in result["content"][0]["text"]


# ── tools refuse hostile arguments even if the payload check is bypassed ────
@pytest.mark.parametrize("path", ["../../etc/passwd", "/etc/passwd", "notes/../../etc/passwd", "notes//readme.txt",
                                  "..\\secret", "notes/readme.txt\x00", "", "nope.txt", "reports"])
def test_read_file_cannot_escape_its_folder(path):
    assert call_tool("read_file", {"path": path})["isError"] is True


def test_read_file_does_not_follow_a_symlink_out_of_the_folder(tmp_path):
    root = tmp_path / "docs"
    root.mkdir()
    (root / "ok.txt").write_text("fine")
    outside = tmp_path / "secret.txt"
    outside.write_text("secret")
    os.symlink(outside, root / "link.txt")
    assert call_tool("read_file", {"path": "ok.txt"}, str(root))["content"][0]["text"] == "fine"
    assert call_tool("read_file", {"path": "link.txt"}, str(root))["isError"] is True


@pytest.mark.parametrize("arguments", [
    {"name": "revenue; id", "period": "2026-09"},
    {"name": "revenue", "period": "2026-13"},
    {"name": "revenue", "period": "2026-09; cat /etc/passwd"},
    {"name": "secrets", "period": "2026-09"},
    {"name": "revenue"},
    {"name": "revenue", "period": "2026-09", "extra": "x"},
])
def test_run_report_validates_everything(arguments):
    assert call_tool("run_report", arguments)["isError"] is True


@pytest.mark.parametrize("url", [
    "http://example.com/", "https://169.254.169.254/latest/meta-data/", "https://localhost/", "https://127.0.0.1/",
    "https://example.com.evil.test/", "https://user:pw@example.com/", "file:///etc/passwd", "https://example.com:8443/",
    "gopher://example.com/", "not a url",
])
def test_fetch_url_refuses_everything_off_the_allowlist(url):
    assert call_tool("fetch_url", {"url": url})["isError"] is True


def test_tool_crashes_do_not_leak_details(monkeypatch):
    def boom(arguments, docs_root):
        raise RuntimeError("secret internal detail")
    monkeypatch.setitem(mcp_server.TOOLS["run_report"], "fn", boom)
    result = call_tool("run_report", {"name": "revenue", "period": "2026-09"})
    assert result["isError"] is True
    assert "secret" not in json.dumps(result)
