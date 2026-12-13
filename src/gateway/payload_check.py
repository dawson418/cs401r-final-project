"""Payload-check backstop for the demo MCP gateway (docs/SPLIT.md task D5).

A small set of simple, readable rules that refuse obvious attack payloads in
tool-call arguments before they reach any tool. It is a backstop for attackers
the ML never sees (for example one that skips reconnaissance), not a general
web application firewall. The rules cover the three MCP attack classes the demo
simulates:

  * command injection through tool arguments (shell metacharacters + a command,
    command substitution, pipe-to-shell),
  * path traversal through a file tool (``../``, encoded variants, sensitive
    absolute paths),
  * SSRF through a fetch tool (cloud metadata address, loopback, private and
    link-local ranges, odd IP spellings, non-web URL schemes).

Every finding names the rule, its category, the field it was found in, and a
short sanitized snippet, so a catch can be logged as a labeled example.

Standard library only, so it ships in the Lambda zip with no build step.
"""

import ipaddress
import json
import re
import socket
import urllib.parse

MAX_SNIPPET = 80
MAX_DECODE_PASSES = 3
MAX_DEPTH = 12

CATEGORIES = ("command_injection", "path_traversal", "ssrf")

_COMMANDS = (
    "cat|ls|id|whoami|uname|curl|wget|nc|ncat|netcat|bash|sh|zsh|dash|python[0-9.]*|perl|php|ruby|node|"
    "rm|chmod|chown|echo|env|printenv|sleep|ping|nslookup|dig|powershell|pwsh|cmd|eval|exec|tftp|ssh|scp"
)

# Shell metacharacter followed by a command word: "; cat /etc/passwd", "&& curl ...".
_SEPARATOR_THEN_COMMAND = re.compile(
    rf"(?:;|\|\||&&|\||&|\n|\r)\s*(?:sudo\s+)?(?:{_COMMANDS})(?![A-Za-z0-9_-])", re.IGNORECASE
)
_COMMAND_SUBSTITUTION = re.compile(r"\$\([^)]*\)|`[^`\n]+`|\$\{[^}]*\}")
_PIPE_TO_SHELL = re.compile(r"\b(?:curl|wget)\b[^\n]*\|\s*(?:ba|z|da)?sh\b", re.IGNORECASE)
_JNDI = re.compile(r"\$\{\s*jndi\s*:", re.IGNORECASE)

_TRAVERSAL = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_SENSITIVE_PATH = re.compile(
    r"(?:^|[\s\"'=:])(?:/etc/(?:passwd|shadow|hosts|sudoers)|/proc/|/root/|/var/log/|/sys/|~/\.ssh|"
    r"[A-Za-z]:\\+windows|[A-Za-z]:\\+users|\.aws/credentials|\.ssh/id_[a-z0-9]+)",
    re.IGNORECASE,
)

_URL = re.compile(r"\b([A-Za-z][A-Za-z0-9+.-]*)://([^\s/?#\"'<>]*)", re.IGNORECASE)
_BARE_IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
_INTERNAL_NAMES = re.compile(
    r"(?:^|\.)(?:localhost|localdomain|internal|local|intranet|corp|lan|home\.arpa)$|^metadata(?:\.|$)|^instance-data$",
    re.IGNORECASE,
)
_ALLOWED_SCHEMES = {"http", "https"}


def _snippet(value):
    """Short, single-line, printable excerpt for logs."""
    text = str(value)[:MAX_SNIPPET]
    return "".join(ch if ch.isprintable() else f"\\x{ord(ch):02x}" for ch in text)


def _decoded_variants(value):
    """The raw string plus up to a few rounds of URL decoding.

    Attackers double-encode (%252e%252e) to slip past a single decode.
    """
    variants = [value]
    current = value
    for _ in range(MAX_DECODE_PASSES):
        decoded = urllib.parse.unquote(current)
        if decoded == current:
            break
        variants.append(decoded)
        current = decoded
    return variants


def _internal_ip(host):
    """Return a reason string if `host` is an internal/loopback/metadata address."""
    candidate = host.strip("[]").lower()
    if not candidate:
        return None
    if _INTERNAL_NAMES.search(candidate):
        return "internal host name"
    address = None
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        # inet_aton also reads the shorthand attackers use: 2130706433, 0x7f000001, 0177.0.0.1, 127.1
        try:
            address = ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(candidate)))
        except (OSError, ValueError):
            return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if str(address) == "169.254.169.254":
        return "cloud metadata address"
    if (address.is_private or address.is_loopback or address.is_link_local or address.is_reserved
            or address.is_multicast or address.is_unspecified):
        return "private or loopback address"
    return None


def _host_of(authority):
    """Host part of a URL authority, dropping credentials and port."""
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    return host.split(":", 1)[0]


def _check_string(field, value):
    findings = []

    def add(rule, category, evidence):
        findings.append({"rule": rule, "category": category, "field": field, "snippet": _snippet(evidence)})

    for variant in _decoded_variants(value):
        if "\x00" in variant:
            add("PT-NUL", "path_traversal", variant)
        if _TRAVERSAL.search(variant):
            add("PT-DOTDOT", "path_traversal", variant)
        match = _SENSITIVE_PATH.search(variant)
        if match:
            add("PT-SENSITIVE", "path_traversal", variant)

        if _SEPARATOR_THEN_COMMAND.search(variant):
            add("CI-CHAIN", "command_injection", variant)
        if _COMMAND_SUBSTITUTION.search(variant):
            add("CI-SUBST", "command_injection", variant)
        if _PIPE_TO_SHELL.search(variant):
            add("CI-PIPESH", "command_injection", variant)
        if _JNDI.search(variant):
            add("CI-JNDI", "command_injection", variant)

        for scheme, authority in _URL.findall(variant):
            if scheme.lower() not in _ALLOWED_SCHEMES:
                add("SSRF-SCHEME", "ssrf", f"{scheme}://{authority}")
                continue
            reason = _internal_ip(_host_of(authority))
            if reason:
                add("SSRF-INTERNAL", "ssrf", f"{scheme}://{authority} ({reason})")
        for token in _BARE_IPV4.findall(variant):
            reason = _internal_ip(token)
            if reason:
                add("SSRF-BAREIP", "ssrf", f"{token} ({reason})")

    # One finding per rule per field: decoding passes would otherwise repeat it.
    unique, seen = [], set()
    for finding in findings:
        key = (finding["rule"], finding["field"])
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def _walk(node, path, out, depth=0):
    if depth > MAX_DEPTH:
        out.append({"rule": "DEPTH", "category": "command_injection", "field": path, "snippet": "nesting too deep"})
        return
    if isinstance(node, str):
        out.extend(_check_string(path, node))
    elif isinstance(node, dict):
        for key, value in node.items():
            # Keys are attacker-controlled too.
            out.extend(_check_string(f"{path}.<key>", str(key)))
            _walk(value, f"{path}.{key}", out, depth + 1)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _walk(value, f"{path}[{index}]", out, depth + 1)


def check_payload(body):
    """Check a request body (bytes, str, or parsed JSON) and return its findings.

    An empty list means nothing obviously malicious was found. Bodies that are
    not valid JSON are checked as one string.
    """
    if isinstance(body, (bytes, bytearray)):
        body = bytes(body).decode("utf-8", errors="replace")
    if isinstance(body, str):
        if not body.strip():
            return []
        try:
            body = json.loads(body)
        except ValueError:
            return _check_string("body", body)
    out = []
    _walk(body, "body", out)
    return out


def summarize(findings):
    """Compact form for event logs: categories, rule ids, and the first snippet."""
    return {
        "categories": sorted({f["category"] for f in findings}),
        "rules": sorted({f["rule"] for f in findings}),
        "field": findings[0]["field"] if findings else None,
        "snippet": findings[0]["snippet"] if findings else None,
    }
