#!/usr/bin/env python3
"""Measure what the README states: the bytes of `tools/list` over stdio, as a client receives them.

A measured claim that nobody measures again goes stale when the door changes. This
starts the stdio door as a client would, with a sites file of one remote and a throwaway home. So it
reads no real env file, dials nothing and writes no real ledger. It asks `initialize` then `tools/list`,
and prints the length of the answer line with its newline.

Usage: python scripts/measure_tools_list.py     # prints one integer
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile


def measure() -> int:
    with tempfile.TemporaryDirectory() as home:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PROXIMO_")}
        env.update(HOME=home, PROXIMO_ENV_FILE=os.path.join(home, "none.env"),
                   PROXIMO_LEDGER_LOG=os.path.join(home, "audit.log"), PYTHONDONTWRITEBYTECODE="1")
        token, sites = os.path.join(home, "token"), os.path.join(home, "sites.toml")
        for path, text in ((token, "a@pve!b=c"), (sites, '[sites.home.main]\nproduct = "pve"\n'
                           f'base_url = "https://pve.example.com:8006/api2/json"\ntoken_path = "{token}"\n')):
            with open(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600), "w", encoding="utf-8") as f:
                f.write(text)
        env["PROXIMO_SITES"] = sites
        door = subprocess.Popen([sys.executable, "-m", "proximo.doors.mcp.stdio"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd=home)
        if door.stdin is None or door.stdout is None:
            raise SystemExit("measure_tools_list: the door has no pipes")
        try:
            def send(message: dict) -> None:
                door.stdin.write((json.dumps(message) + "\n").encode())
                door.stdin.flush()

            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "measure", "version": "0"}}})
            door.stdout.readline()
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            line = door.stdout.readline()
        finally:
            door.kill()
    if len(json.loads(line)["result"]["tools"]) != 6:
        raise SystemExit("measure_tools_list: the door did not answer its six tools")
    return len(line)


if __name__ == "__main__":
    print(measure())
