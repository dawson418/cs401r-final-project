#!/usr/bin/env python3
"""Draw docs/architecture-diagram.svg. Run: python3 scripts/make-architecture-diagram.py

Solid boxes are deployed in AWS us-east-2 (as of December 13, 2026). Dashed boxes are written and tested but
not deployed. Dotted grey boxes run on a laptop. Edit the lists below and rerun; nothing else draws the diagram.
"""

import sys
from html import escape
from pathlib import Path

FONT = "font-family=\"'Helvetica Neue', Helvetica, Arial, sans-serif\""
W, H = 1700, 1060
out = []
warnings = []

STYLES = {  # fill, stroke, dash
    "deployed": ("#EEF1F5", "#7B8794", ""),
    "key": ("#E3F1EA", "#2F855A", ""),
    "planned": ("#FFFFFF", "#7B8794", "6 4"),
    "local": ("#F7F7F7", "#9AA5B1", "2 3"),
}


def text(x, y, s, size=12.5, weight="normal", fill="#3E4C59", anchor="start", italic=False, spacing=None):
    extra = ' font-style="italic"' if italic else ""
    extra += f' letter-spacing="{spacing}"' if spacing else ""
    out.append(f'<text x="{x}" y="{y}" {FONT} font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>{escape(s)}</text>')


def panel(x, y, w, h, label, fill="#F7F9FB", stroke="#D5DBE1", dash=""):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" stroke="{stroke}" stroke-width="1.2"{d}/>')
    text(x + 16, y + 24, label, 12, "bold", "#616E7C", spacing=1.2)


def box(x, y, w, h, title, lines=(), style="deployed", note=None):
    fill, stroke, dash = STYLES[style]
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="1.6"{d}/>')
    text(x + 12, y + 23, title, 14, "bold", "#1F2933")
    if len(title) * 7.6 > w - 20:
        warnings.append(f"title too wide: {title}")
    cy = y + 43
    for line in lines:
        if len(line) * 6.3 > w - 20:
            warnings.append(f"line too wide ({len(line)} chars in {w}px): {line}")
        text(x + 12, cy, line)
        cy += 17
    if note:
        text(x + 12, cy + 2, note, 12, "bold", "#8A5A00", italic=True)
        cy += 19
    if cy - 12 > y + h:
        warnings.append(f"box too short: {title} needs {cy - 12 - y} has {h}")


def arrow(points, label=None, lx=None, ly=None, dash=""):
    d = "M" + " L".join(f"{px},{py}" for px, py in points)
    dd = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<path d="{d}" fill="none" stroke="#52606D" stroke-width="1.8" marker-end="url(#ah)"{dd}/>')
    if label:
        text(lx if lx is not None else points[0][0] + 8, ly if ly is not None else points[0][1] - 6, label, 11, fill="#616E7C")


def build():
    out.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}">')
    out.append("<title>SwarmWatch architecture</title>")
    out.append('<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#52606D"/></marker></defs>')
    out.append(f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>')
    text(30, 44, "SwarmWatch architecture", 26, "bold", "#1F2933")
    text(30, 68, "Honeypot data trains a model every day; the same model then decides, in seconds, what to do with visitors to a protected MCP server. State as of December 13, 2026, AWS us-east-2.", 14, fill="#616E7C")

    # ── learning loop ────────────────────────────────────────────────────────
    panel(30, 90, 1640, 420, "LEARNING LOOP · DAILY, OFFLINE")
    # collect
    box(46, 125, 214, 44, "Internet scanners & bots")
    box(46, 200, 214, 112, "2× EC2 Swarm sensors", ["MCP Server (Vulnerable)", "t3.small · Elastic IP · VPC", "sensor UUID allowlist"])
    box(46, 345, 214, 96, "GreyNoise cloud", ["honeypot services run here", "captures and enriches", "Sessions API  /v3/sessions"])
    arrow([(153, 169), (153, 200)], "probes", 162, 190)
    arrow([(153, 312), (153, 345)], "forward", 162, 334)
    # ingest
    box(290, 125, 200, 62, "EventBridge", ["rate(15 minutes)"])
    box(290, 215, 200, 100, "Lambda: ingest", ["watermark, 10-min overlap", "pages the API, retries", "gzipped JSON Lines"])
    box(290, 345, 200, 62, "Secrets Manager", ["GreyNoise API key"])
    arrow([(390, 187), (390, 215)])
    arrow([(390, 345), (390, 315)])
    arrow([(260, 393), (275, 393), (275, 265), (290, 265)])
    # nightly refresh frame
    out.append('<rect x="520" y="104" width="645" height="392" rx="14" fill="none" stroke="#2B6CB0" stroke-width="1.6" stroke-dasharray="8 5"/>')
    text(536, 124, "NIGHTLY REFRESH · STEP FUNCTIONS · 02:00 UTC · every step validated, failure sends one alert", 12, "bold", "#2B6CB0", spacing=0.6)
    # s3
    box(540, 140, 300, 68, "raw/  (private S3 bucket)", ["gzipped JSON Lines, exactly as received", "kept for audit, never deduplicated"])
    box(540, 228, 300, 68, "Glue ETL job + crawler", ["gate: allowlisted sensor and MCP profile", "dedupe on session id, full rebuild"])
    box(540, 316, 300, 68, "curated/  Parquet + Athena", ["swarmwatch_dev.mcp_sessions", "validated: one row per session"])
    box(540, 404, 300, 68, "features v3  (Athena CTAS)", ["one row per source IP per UTC day", "33 model inputs; GreyNoise tags kept out"])
    arrow([(490, 265), (515, 265), (515, 171), (540, 171)])
    arrow([(690, 208), (690, 228)])
    arrow([(690, 296), (690, 316)])
    arrow([(690, 384), (690, 404)])
    # feature store
    box(885, 316, 260, 150, "SageMaker Feature Store", ["group  swarmwatch-dev-ip-daily-v3", "online store: latest per IP-day", "offline store: full history", "loaded incrementally each night"])
    arrow([(840, 435), (862, 435), (862, 400), (885, 400)])

    # ml
    box(1190, 140, 220, 128, "SageMaker Pipeline", ["two-stage k-means, cluster", "classifier, Isolation Forest", "Claude (Bedrock) names and", "rates each group 1 to 5", "graded on a held-out week"])
    box(1190, 296, 220, 70, "Model Registry", ["champion vs challenger gate", "versions 1 and 2 approved"])
    box(1190, 394, 220, 70, "Serverless endpoint", ["swarmwatch-dev-threat", "returns the decision JSON"], "key")
    arrow([(1145, 400), (1168, 400), (1168, 204), (1190, 204)])
    arrow([(1300, 268), (1300, 296)])
    arrow([(1300, 366), (1300, 394)])
    # monitoring
    box(1450, 140, 200, 128, "Monitoring Lambda", ["07:00 UTC daily", "scores yesterday via the", "endpoint; group mix vs", "7-day median (PSI)"])
    box(1450, 296, 200, 86, "Alerts", ["new pattern, harmless", "blocked above 10%", "Claude writes a brief"])
    box(1450, 400, 200, 68, "Reports + metrics", ["S3 daily report JSON", "CloudWatch metrics"])
    arrow([(1550, 268), (1550, 296)])
    arrow([(1550, 382), (1550, 400)])

    # ── protection loop ──────────────────────────────────────────────────────
    panel(30, 540, 1640, 410, "PROTECTION LOOP · REAL TIME, SECONDS")
    box(46, 580, 214, 60, "Visitor or attacker", ["scanner, bot, or MCP client"])
    box(46, 680, 214, 70, "Legitimate MCP client", ["authenticated with a token", "never blocked"])
    # front end
    box(300, 580, 340, 224, "Custom packet-capture front end", [
        "EC2 t3.small · public ports 9001 9002 9009",
        "nginx  ->  loopback  ->  gateway code",
        "",
        "Packet-capture sidecar sees the TCP SYN:",
        "TTL, window, MSS, options, source ports",
        "Flow tracker builds the 33 model inputs",
        "from measured traffic, not guesses",
        "Scan watcher scores a source that only",
        "knocked and never sent a request",
    ], "key", "replaces AWS API Gateway in the demo")
    arrow([(260, 610), (300, 610)], "TCP", 266, 602)
    arrow([(260, 715), (300, 715)], "HTTPS", 264, 707)
    # enforcement
    box(700, 580, 300, 224, "Enforcement (gateway code)", [
        "1  count what the source did today",
        "2  token holders and allowlist pass",
        "3  cached decision, else score the",
        "   row with the model endpoint",
        "4  allow / monitor / rate limit /",
        "   block (403) / queue for review",
        "5  payload check: command injection,",
        "   path traversal, SSRF to metadata",
        "Block decisions are cached 24 hours",
    ])
    arrow([(640, 690), (700, 690)], "row", 660, 682)
    box(700, 832, 300, 68, "Demo MCP server", ["safe fake tools, requires authentication", "folder-restricted files, no shell"])
    arrow([(850, 804), (850, 832)], "allowed only", 858, 824)
    # dynamo
    box(1045, 580, 260, 130, "DynamoDB table", ["cached decisions (24 h blocks)", "per-IP activity counters", "rate-limit counters", "event log: every decision,", "block and review item"])
    arrow([(1000, 645), (1045, 645)])
    # scoring ref
    box(1045, 740, 260, 70, "Serverless endpoint", ["same endpoint as above", "scored on a cache miss"], "key")
    arrow([(1000, 775), (1045, 775)])
    
    # dashboard
    box(1345, 580, 305, 224, "Dashboard (runs locally)", [
        "Overview: scored, blocked, groups",
        "Attacker groups: AI names, sizes,",
        "  threat level, response",
        "Live response: event feed, review",
        "  queue with approve / undo, lookup",
        "Impact: blocked vs harmless blocked,",
        "  drift, time to block, scenarios",
        "Reads the event table and the daily",
        "reports in S3; token on writes",
    ], "local")
    arrow([(1305, 645), (1345, 645)])
    out.append('<path d="M1600,468 L1600,580" fill="none" stroke="#52606D" stroke-width="1.4" stroke-dasharray="4 4" marker-end="url(#ah)"/>')
    text(1608, 535, "daily reports", 11, fill="#616E7C")
    # api gateway alternative
    box(1045, 832, 605, 68, "AWS API Gateway + Lambda (alternative entry point)", ["same enforcement code; Terraform written and validated,", "not deployed. The custom front end replaces it in the demo."], "planned")

    # ── footer ───────────────────────────────────────────────────────────────
    out.append('<rect x="30" y="975" width="26" height="14" rx="3" fill="#EEF1F5" stroke="#7B8794" stroke-width="1.6"/>')
    text(64, 987, "deployed in AWS")
    out.append('<rect x="190" y="975" width="26" height="14" rx="3" fill="#E3F1EA" stroke="#2F855A" stroke-width="1.6"/>')
    text(224, 987, "the model and the custom front end")
    out.append('<rect x="470" y="975" width="26" height="14" rx="3" fill="#FFFFFF" stroke="#7B8794" stroke-width="1.6" stroke-dasharray="6 4"/>')
    text(504, 987, "written and tested, not deployed")
    out.append('<rect x="730" y="975" width="26" height="14" rx="3" fill="#F7F7F7" stroke="#9AA5B1" stroke-width="1.6" stroke-dasharray="2 3"/>')
    text(764, 987, "runs on a laptop")
    text(30, 1018, "Not built: session-level features or payload embeddings, human-confirmed attack labels, SageMaker Model Monitor (a custom Lambda does the monitoring).", 12, fill="#616E7C")
    text(30, 1038, "GreyNoise labels are used only to grade results, never to train or decide. Raw sessions, payloads and addresses stay in the private S3 bucket and out of Git.", 12, fill="#616E7C")
    out.append("</svg>")


if __name__ == "__main__":
    build()
    target = Path(__file__).resolve().parent.parent / "docs" / "architecture-diagram.svg"
    if len(sys.argv) > 1:
        target = Path(sys.argv[1])
    target.write_text("\n".join(out) + "\n")
    for w in warnings:
        print("WARNING:", w, file=sys.stderr)
    print("wrote", target)
