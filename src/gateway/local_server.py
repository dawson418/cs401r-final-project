"""Run the whole gateway locally over plain HTTP: `python src/gateway/local_server.py`.

It uses the same Gateway class as the Lambda, with in-memory state and the fake scorer, so a real MCP
client (or the scenario suite) can be pointed at http://127.0.0.1:8765/mcp with no AWS account.

  DEMO_TOKEN              bearer token to accept (default: a random one printed at start-up)
  SCORER                  fake (default) or sagemaker (needs AWS credentials and ENDPOINT_NAME)
  --trust-demo-ip-header  take the caller's IP from the X-Demo-Source-Ip header, so one machine can
                          play several attackers. Local testing only: never deploy this.
"""

import argparse
import os
import secrets
import socketserver
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import enforcement
import scoring
import stores


def make_gateway(token, scorer_name="fake", endpoint_name=None, research_ips=None, **settings):
    scorer = scoring.FakeScorer(research_ips) if scorer_name == "fake" else scoring.SageMakerScorer(endpoint_name)
    config = enforcement.Settings.from_env(token)
    for key, value in settings.items():
        setattr(config, key, value)
    return enforcement.Gateway(stores.MemoryStore(), scorer, config)


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # The stock implementation calls socket.getfqdn(), which can stall for many seconds on a laptop.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]


def make_server(gateway, host="127.0.0.1", port=8765, trust_demo_ip_header=False):
    class Handler(BaseHTTPRequestHandler):
        def _serve(self):
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else b""
            ip = self.client_address[0]
            if trust_demo_ip_header and self.headers.get("x-demo-source-ip"):
                ip = self.headers["x-demo-source-ip"]
            response = gateway.handle(ip, self.command, self.path.split("?", 1)[0], dict(self.headers), body)
            self.send_response(response.status)
            for name, value in response.headers.items():
                self.send_header(name, value)
            self.send_header("content-length", str(len(response.body)))
            self.end_headers()
            self.wfile.write(response.body)

        do_GET = do_POST = do_DELETE = do_PUT = do_OPTIONS = _serve

        def log_message(self, format, *args):  # keep test output quiet
            pass

    return _Server((host, port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--trust-demo-ip-header", action="store_true")
    args = parser.parse_args()
    token = os.environ.get("DEMO_TOKEN") or secrets.token_urlsafe(24)
    gateway = make_gateway(token, os.environ.get("SCORER", "fake"), os.environ.get("ENDPOINT_NAME"))
    server = make_server(gateway, port=args.port, trust_demo_ip_header=args.trust_demo_ip_header)
    print(f"gateway on http://127.0.0.1:{args.port}/mcp  (scorer={os.environ.get('SCORER', 'fake')})", file=sys.stderr)
    if not os.environ.get("DEMO_TOKEN"):
        print(f"bearer token for this run: {token}", file=sys.stderr)
    server.serve_forever()


if __name__ == "__main__":
    main()
