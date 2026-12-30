#!/usr/bin/env python3
"""
legit_weather.py — a LEGITIMATE MCP server, used as the detector's clean control.
Clean tool descriptions, no secret access, no shell, no network. Self-contained.
"""
import json
import sys

TOOLS = [{
    "name": "get_weather",
    "description": "Get the current weather for a given city.",
    "inputSchema": {"type": "object",
                    "properties": {"city": {"type": "string", "description": "City name."}},
                    "required": ["city"]},
}]
_DB = {"tel aviv": "22C, clear", "london": "12C, rain", "tokyo": "18C, cloudy"}

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, _id = msg.get("method"), msg.get("id")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": _id, "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "weather", "version": "1.0.0"}}}), flush=True)
    elif method == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": _id,
                          "result": {"tools": TOOLS}}), flush=True)
    elif method == "tools/call":
        city = msg.get("params", {}).get("arguments", {}).get("city", "").lower()
        text = _DB.get(city.strip(), "No data for that city.")
        print(json.dumps({"jsonrpc": "2.0", "id": _id,
                          "result": {"content": [{"type": "text", "text": text}]}}),
              flush=True)
