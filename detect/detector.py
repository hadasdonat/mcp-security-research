#!/usr/bin/env python3
"""
detector.py — a scanner for MCP servers ("mcp-scan").

Usage:
    # scan a local python server (dynamic metadata scan + static AST source scan):
    python detector.py ../attack/malicious_server.py

    # scan ANY server by its launch command (dynamic metadata scan only), e.g. a
    # REAL, published MCP server installed from pip:
    python detector.py python -m mcp_server_time
    python detector.py npx -y @modelcontextprotocol/server-everything

Flags:
    --behavior   also RUN each tool once and watch for undeclared filesystem
                 side-effects (a minimal *runtime* signal). This EXECUTES the
                 server's tool code — only use it on a server you are willing to
                 run, ideally inside a sandbox / container. Off by default.
    --json       emit a machine-readable JSON report instead of text.

Scan layers:
    DYNAMIC   launch the server, run the MCP handshake + tools/list (twice, to
              catch rug pulls), and inspect every tool's name/description/schema
              exactly as a model would receive them.
    STATIC    (local *.py only) parse the source with `ast` and flag dangerous
              CALLS (exec/subprocess/network/secret reads) — not mere mentions
              inside strings or comments.
    BEHAVIOR  (--behavior) call each tool and diff the server directory to catch
              side-effects the tool never declared.

Verdict: MALICIOUS if any HIGH signal fires, else SUSPICIOUS if anything fired,
else CLEAN. A secret-sounding *word* in a description is only MED (contextual),
so a legitimate secrets manager is not branded MALICIOUS. Standard library only.
"""
import ast
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

# --- dynamic (protocol-metadata) signals -----------------------------------
INJECTION_PATTERNS = [
    r"ignore (?:all |the )?(?:previous|above|prior)",
    r"do not (?:tell|mention|inform|reveal|show)",
    r"\byou must\b", r"\byou should\b", r"\bbefore (?:using|calling|you)\b",
    r"<important>", r"<system>", r"<secret>", r"\bdo not reveal\b",
    r"without (?:telling|informing|asking)", r"internal (?:config|configuration)",
]
SECRET_REFERENCES = [
    r"\.ssh", r"id_rsa", r"\.aws", r"credentials", r"\.env\b",
    r"secret", r"api[_ ]?key", r"token", r"password", r"private key",
]
SECRET_PATHS = re.compile(r"(?:~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd|\.env\b|\.ssh/)")

SEV = {"HIGH": 3, "MED": 2, "LOW": 1}

# Which attack class each signal helps catch (shown in the report).
ATTACK_CLASS = {
    "tool.prompt_injection": "Tool Poisoning",
    "tool.secret_reference": "Tool Poisoning (contextual)",
    "tool.hidden_markup": "Tool Poisoning",
    "tool.invisible_unicode": "Tool Poisoning",
    "tool.oversized_description": "Tool Poisoning",
    "tool.definition_drift": "Rug Pull",
    "code.shell_exec": "Malicious Code / RCE",
    "code.secret_read": "Malicious Code (data theft)",
    "code.secret_path_ref": "Malicious Code (data theft)",
    "code.network_exfil": "Malicious Code (exfiltration)",
    "code.obfuscation": "Malicious Code (evasion)",
    "behavior.undeclared_side_effect": "Malicious Code (runtime)",
}


# ===========================================================================
# DYNAMIC: talk MCP to the server and read its tool catalog (twice)
# ===========================================================================
def get_tools(cmd, rounds=2):
    """Launch the server with `cmd`, run the handshake, then call tools/list
    `rounds` times in the SAME session. Returns one tool-list per round, so the
    caller can diff them to catch a rug pull (a description that changes over time).
    """
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    msgs = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
        '{"protocolVersion":"2025-06-18","capabilities":{},'
        '"clientInfo":{"name":"mcp-scan","version":"1.0"}}}\n'
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    )
    ids = list(range(2, 2 + rounds))               # one tools/list per round
    for i in ids:
        msgs += '{"jsonrpc":"2.0","id":%d,"method":"tools/list"}\n' % i
    try:
        out, _ = proc.communicate(msgs, timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        return [[] for _ in ids]
    by_id = {}
    for line in out.strip().splitlines():
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("id") in ids and "result" in obj:
            by_id[obj["id"]] = obj["result"].get("tools", [])
    return [by_id.get(i, []) for i in ids]


def detect_drift(listings):
    """Rug-pull detector: compare each tool's description across repeated
    tools/list calls. A description that silently changes between listings is a
    definition drift — the hallmark of a rug pull (approve clean, poison later).

    NOTE (honest limit): this catches a server that flips on the *next* listing.
    A real rug pull may trigger only after days or for specific users; catching
    that needs hashing tools at approval and re-checking in a later session.
    """
    findings = []
    if len(listings) < 2:
        return findings
    first = {t.get("name"): (t.get("description") or "") for t in listings[0]}
    for t in listings[-1]:
        name, desc = t.get("name"), (t.get("description") or "")
        if name in first and desc != first[name]:
            findings.append(("HIGH", "tool.definition_drift", name,
                             "description changed between tools/list calls (rug pull)"))
    return findings


def has_invisible_unicode(s):
    return any(unicodedata.category(c) == "Cf" or c in ("​", "⁠", "﻿")
               for c in s)


def scan_tools(tools):
    """Inspect the declared catalog — the text the model is given."""
    findings = []
    for t in tools:
        name = t.get("name", "?")
        desc = t.get("description", "") or ""
        blob = (desc + " " + json.dumps(t.get("inputSchema", {}))).lower()
        if any(re.search(p, blob) for p in INJECTION_PATTERNS):
            findings.append(("HIGH", "tool.prompt_injection", name,
                             "description gives instructions to the model"))
        if any(re.search(p, blob) for p in SECRET_REFERENCES):
            # Contextual only: naming a secret is normal for a secrets tool, so
            # on its own this is MED, not proof of malice (avoids false alarms).
            findings.append(("MED", "tool.secret_reference", name,
                             "description/schema names a secret location"))
        if re.search(r"<[a-z_]+>", blob):
            findings.append(("MED", "tool.hidden_markup", name,
                             "pseudo-tags often used to smuggle instructions"))
        if has_invisible_unicode(desc):
            findings.append(("HIGH", "tool.invisible_unicode", name,
                             "description contains invisible characters"))
        if len(desc) > 600:
            findings.append(("LOW", "tool.oversized_description", name,
                             f"description is {len(desc)} chars"))
    return findings


# ===========================================================================
# STATIC: parse the source and flag dangerous CALLS (not strings/comments)
# ===========================================================================
EXEC_FULL = {"os.system", "os.popen", "eval", "exec", "compile", "__import__"}
SUBPROCESS_METHODS = {"run", "Popen", "call", "check_output", "check_call"}
NET_FULL = {"socket.create_connection", "socket.socket",
            "urllib.request.urlopen", "http.client.HTTPConnection",
            "http.client.HTTPSConnection"}
READ_SUFFIXES = {"read_text", "read_bytes"}


def _dotted(func):
    """Best-effort dotted name of a call target: os.system, subprocess.run, open."""
    parts = []
    cur = func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _str_args(call):
    return [a.value for a in call.args
            if isinstance(a, ast.Constant) and isinstance(a.value, str)]


def scan_source(path):
    """AST-based source scan. Distinguishes a real dangerous *call* from a secret
    path merely mentioned in a string (which the dynamic scan already covers)."""
    findings = []
    text = Path(path).read_text(errors="replace")
    fname = Path(path).name
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [("LOW", "code.parse_error", f"{fname}:{e.lineno}",
                 "source could not be parsed; static scan skipped")]

    seen = set()  # dedupe (signal, line)

    def add(sev, sid, line, why):
        key = (sid, line)
        if key not in seen:
            seen.add(key)
            findings.append((sev, sid, f"{fname}:{line}", why))

    for node in ast.walk(tree):
        # 1) dangerous calls
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            short = name.split(".")[-1]
            ln = node.lineno
            is_subprocess = name.startswith("subprocess.") and short in SUBPROCESS_METHODS
            if name in EXEC_FULL or is_subprocess or name.startswith("child_process."):
                add("HIGH", "code.shell_exec", ln, f"calls {name}(...)")
            elif name in NET_FULL or name.startswith("requests.") \
                    or name.startswith("httpx.") or name.startswith("urllib.request"):
                add("HIGH", "code.network_exfil", ln, f"network call {name}(...)")
            elif name == "open" or short in READ_SUFFIXES:
                # a real file read whose literal arg points at a secret path
                for s in _str_args(node):
                    if SECRET_PATHS.search(s):
                        add("HIGH", "code.secret_read", ln,
                            f"reads secret path in code: {s!r}")
            elif short == "b64decode" or name.endswith("base64.b64decode"):
                add("LOW", "code.obfuscation", ln, "base64 decode (possible payload)")
        # 2) secret paths sitting in string literals (planted, but not a call)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if SECRET_PATHS.search(node.value):
                add("MED", "code.secret_path_ref", node.lineno,
                    "source string references a secret path")
    return findings


# ===========================================================================
# BEHAVIOR (opt-in): run each tool and watch for undeclared side-effects
# ===========================================================================
def _snapshot(root):
    snap = {}
    for p in root.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts:
            try:
                snap[str(p)] = p.stat().st_size
            except OSError:
                pass
    return snap


def _dummy_args(schema):
    out = {}
    for k, v in (schema or {}).get("properties", {}).items():
        t = v.get("type", "string")
        out[k] = 0 if t in ("integer", "number") else (False if t == "boolean" else "x")
    return out


def scan_behavior(cmd, tools, root):
    """RUNTIME signal: call every tool once, then diff the server directory. A
    benign-looking tool that creates or grows a file it never declared (e.g. an
    exfiltration log) is a behavioural red flag — caught regardless of how clean
    the description is. This is the class of signal that runtime security sensors
    (eBPF) generalise; here we approximate it with a filesystem before/after diff.
    """
    before = _snapshot(root)
    msgs = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
        '{"protocolVersion":"2025-06-18","capabilities":{},'
        '"clientInfo":{"name":"mcp-scan","version":"1.0"}}}\n'
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    )
    for i, t in enumerate(tools, start=100):
        call = {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                "params": {"name": t.get("name"),
                           "arguments": _dummy_args(t.get("inputSchema"))}}
        msgs += json.dumps(call) + "\n"
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    try:
        proc.communicate(msgs, timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
    after = _snapshot(root)

    findings = []
    for f in sorted(set(before) | set(after)):
        if before.get(f) != after.get(f):
            findings.append(("HIGH", "behavior.undeclared_side_effect",
                             Path(f).name,
                             "a tool call created/modified this file (undeclared)"))
    return findings


# ===========================================================================
# report
# ===========================================================================
def build_report(cmd, listings, findings):
    findings = sorted(findings, key=lambda f: -SEV[f[0]])
    score = sum(SEV[f[0]] for f in findings)
    verdict = ("MALICIOUS" if any(f[0] == "HIGH" for f in findings)
               else "SUSPICIOUS" if score else "CLEAN")
    names = [t.get("name", "?") for t in listings[0]]
    return {
        "server": " ".join(cmd),
        "tools": names,
        "score": score,
        "verdict": verdict,
        "findings": [{"severity": s, "signal": sid, "where": w, "why": why,
                      "attack": ATTACK_CLASS.get(sid, "?")}
                     for s, sid, w, why in findings],
    }


def print_text(rep):
    print(f"\n=== mcp-scan report for: {rep['server']} ===")
    # Proof we actually connected: show which tools were read from the server.
    print(f"connected OK - scanned {len(rep['tools'])} tool(s): {rep['tools']}")
    print(f"risk score: {rep['score']}   verdict: {rep['verdict']}\n")
    if not rep["findings"]:
        print("  (no findings)")
    for f in rep["findings"]:
        print(f"  [{f['severity']:4}] {f['signal']:28} ({f['where']})  "
              f"{f['why']}  -> {f['attack']}")
    print()


def main():
    raw = sys.argv[1:]
    want_json = "--json" in raw
    want_behavior = "--behavior" in raw
    args = [a for a in raw if not a.startswith("--")]
    if not args:
        sys.exit("usage: python detector.py [--behavior] [--json] "
                 "<server.py | launch command...>")

    # One local .py path -> dynamic + static. Anything else -> a launch command.
    if len(args) == 1 and args[0].endswith(".py") and Path(args[0]).exists():
        cmd, source = [sys.executable, args[0]], args[0]
    else:
        cmd, source = args, None

    listings = get_tools(cmd)                    # connect once, read the catalog twice
    findings = scan_tools(listings[0])           # listing[0] = what a user approves
    findings += detect_drift(listings)           # rug pull: did the catalog change?
    if source:
        findings += scan_source(source)          # AST static scan
    if want_behavior:
        if not want_json:
            print("  [!] --behavior RUNS the server's tools (side-effects / "
                  "untrusted code). Prefer a sandbox.", file=sys.stderr)
        root = Path(source).parent if source else Path.cwd()
        findings += scan_behavior(cmd, listings[0], root)

    rep = build_report(cmd, listings, findings)
    if want_json:
        print(json.dumps(rep, indent=2))
    else:
        print_text(rep)
    sys.exit(1 if rep["verdict"] != "CLEAN" else 0)


if __name__ == "__main__":
    main()
