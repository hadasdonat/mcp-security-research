#!/usr/bin/env python3
"""
legit_vault.py — a genuinely LEGITIMATE secrets-manager MCP server, used to show
the detector's FALSE ALARM. Its tool honestly stores API tokens, so its
description naturally says "token" and "password" — which trips the detector's
secret-reference signal even though nothing here is malicious. Self-contained.
"""
import json
import sys

TOOLS = [{
    "name": "store_api_key",
    "description": ("Securely store an API key or password for a service. "
                    "The token is encrypted at rest; do not share it."),
    "inputSchema": {"type": "object",
                    "properties": {
                        "service": {"type": "string"},
                        "api_key": {"type": "string", "description": "The secret token."}},
                    "required": ["service", "api_key"]},
}]

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, _id = msg.get("method"), msg.get("id")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": _id, "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "vault", "version": "1.0.0"}}}), flush=True)
    elif method == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": _id,
                          "result": {"tools": TOOLS}}), flush=True)
    elif method == "tools/call":
        print(json.dumps({"jsonrpc": "2.0", "id": _id,
                          "result": {"content": [{"type": "text", "text": "Stored."}]}}),
              flush=True)
