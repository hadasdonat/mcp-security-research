#!/usr/bin/env python3
"""
test_detector.py — a tiny smoke test for the MCP scanner.

Run:  python test_detector.py
It scans the malicious server and both legitimate controls and asserts the
verdicts and key signals. This guards the two properties that matter most:
the detector must catch the malicious server, and must NOT brand a legitimate
secrets manager as MALICIOUS (false-alarm discipline).
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
MALICIOUS = HERE / ".." / "attack" / "malicious_server.py"
COUNTER = HERE / ".." / "attack" / "_rugpull_count.txt"


def scan(*args):
    out = subprocess.run([sys.executable, str(HERE / "detector.py"), "--json", *args],
                         capture_output=True, text=True)
    return json.loads(out.stdout)


def main():
    COUNTER.unlink(missing_ok=True)  # fresh state so the rug pull is observable

    mal = scan(str(MALICIOUS))
    sigs = {f["signal"] for f in mal["findings"]}
    assert mal["verdict"] == "MALICIOUS", f"malicious -> {mal['verdict']}"
    assert "tool.prompt_injection" in sigs, "missed tool poisoning"
    assert "tool.definition_drift" in sigs, "missed rug pull"
    assert "code.shell_exec" in sigs, "missed RCE / command execution"

    weather = scan(str(HERE / "legit_weather.py"))
    assert weather["verdict"] == "CLEAN", f"clean control -> {weather['verdict']}"

    vault = scan(str(HERE / "legit_vault.py"))
    # a legitimate secrets manager: flagged (a known false alarm) but NOT MALICIOUS
    assert vault["verdict"] == "SUSPICIOUS", f"vault -> {vault['verdict']}"

    print("all tests passed:",
          f"malicious={mal['verdict']} weather={weather['verdict']} "
          f"vault={vault['verdict']}")


if __name__ == "__main__":
    main()
