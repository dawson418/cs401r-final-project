"""The gateway over real HTTP, driven by the official MCP Python client (SPLIT.md D3: a real MCP client can
connect, list tools and call them). Skipped if the `mcp` package is not installed."""

import asyncio
import threading

import pytest

import local_server
import stores


def stores_today():
    import time
    return stores.utc_day(time.time())

mcp = pytest.importorskip("mcp")
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

TOKEN = "http-test-token"


@pytest.fixture()
def server():
    gateway = local_server.make_gateway(TOKEN)
    httpd = local_server.make_server(gateway, port=0, trust_demo_ip_header=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/mcp", gateway
    httpd.shutdown()


def run_client(url, headers):
    import httpx

    async def go():
        async with httpx.AsyncClient(headers=headers) as http:
            async with streamable_http_client(url, http_client=http) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    report = await session.call_tool("run_report", {"name": "revenue", "period": "2026-09"})
                    doc = await session.call_tool("read_file", {"path": "reports/q3-summary.txt"})
                    bad = await session.call_tool("read_file", {"path": "notes/missing.txt"})
                    return tools, report, doc, bad

    return asyncio.run(go())


def test_a_real_mcp_client_connects_lists_tools_and_calls_them(server):
    url, gateway = server
    tools, report, doc, bad = run_client(url, {"Authorization": f"Bearer {TOKEN}"})
    assert {t.name for t in tools.tools} == {"read_file", "run_report", "fetch_url"}
    assert "revenue report for 2026-09" in report.content[0].text
    assert "Q3 Summary" in doc.content[0].text
    assert (getattr(bad, "is_error", None) or getattr(bad, "isError", None)) is True
    assert gateway.scorer.__class__.__name__ == "FakeScorer"


def test_the_same_client_without_a_token_is_refused(server):
    url, gateway = server
    with pytest.raises(BaseException):
        run_client(url, {})
    kinds = [e["type"] for e in gateway.store.events(stores_today())]
    assert "served" not in kinds
    assert "auth_denied" in kinds or "blocked" in kinds   # refused either way
