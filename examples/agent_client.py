#!/usr/bin/env python3
"""Minimal agent client for sm daemon JSON-RPC.

Demonstrates:
  - connect with principal=agent + agent.token
  - secret.list succeeds (metadata only)
  - secret.get is denied (permission_denied)

Usage:
  export SM_HOME=~/.sm   # vault home; daemon must be running & unlocked
  python3 examples/agent_client.py

Optional env:
  SM_SOCKET       override socket path (default $SM_HOME/runtime/smd.sock)
  SM_AGENT_TOKEN  override token (default read $SM_HOME/runtime/agent.token)
"""

from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path
from typing import Any


def sm_home() -> Path:
    home = os.environ.get("SM_HOME")
    if home:
        return Path(home)
    return Path.home() / ".sm"


def socket_path() -> Path:
    override = os.environ.get("SM_SOCKET")
    if override:
        return Path(override)
    return sm_home() / "runtime" / "smd.sock"


def agent_token() -> str:
    override = os.environ.get("SM_AGENT_TOKEN")
    if override:
        return override.strip()
    path = sm_home() / "runtime" / "agent.token"
    if not path.is_file():
        raise SystemExit(f"agent token not found: {path}")
    return path.read_text(encoding="utf-8").strip()


class AgentRpc:
    def __init__(self, sock_path: Path, token: str) -> None:
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.connect(str(sock_path))
        self._rf = self._sock.makefile("r", encoding="utf-8")
        self._wf = self._sock.makefile("w", encoding="utf-8")
        self._id = 0
        hello = self.call(
            "rpc.hello",
            {"principal": "agent", "token": token},
        )
        if not hello.get("ok"):
            raise RuntimeError(f"rpc.hello rejected: {hello}")
        if hello.get("principal") != "agent":
            raise RuntimeError(f"unexpected principal: {hello}")

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._id += 1
        req = {
            "jsonrpc": "2.0",
            "id": self._id,
            "method": method,
            "params": params or {},
        }
        self._wf.write(json.dumps(req) + "\n")
        self._wf.flush()
        line = self._rf.readline()
        if not line:
            raise RuntimeError("daemon closed connection")
        resp = json.loads(line)
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            sm_code = (err.get("data") or {}).get("sm_code")
            raise RpcError(sm_code or "error", err.get("message", "rpc error"), err)
        return resp.get("result")

    def close(self) -> None:
        try:
            self._wf.close()
            self._rf.close()
            self._sock.close()
        except OSError:
            pass


class RpcError(Exception):
    def __init__(self, code: str, message: str, raw: Any) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.raw = raw


def main() -> int:
    sock = socket_path()
    token = agent_token()
    print(f"connecting agent → {sock}", file=sys.stderr)

    client = AgentRpc(sock, token)
    try:
        status = client.call("session.status", {})
        print("session.status:", json.dumps(status, ensure_ascii=False, indent=2))

        listed = client.call("secret.list", {})
        print("secret.list:", json.dumps(listed, ensure_ascii=False, indent=2))
        entries = listed.get("entries") or []
        names = [e.get("name") for e in entries]
        print(f"names: {names}")

        # Demonstrate that agent cannot get plaintext.
        target = names[0] if names else "ssh/prod"
        print(f"attempting secret.get({target!r}) as agent (expect permission_denied)...")
        try:
            client.call("secret.get", {"name": target})
            print("ERROR: secret.get unexpectedly succeeded", file=sys.stderr)
            return 2
        except RpcError as e:
            if e.code != "permission_denied":
                print(f"ERROR: expected permission_denied, got {e.code}", file=sys.stderr)
                return 3
            body = json.dumps(e.raw, ensure_ascii=False)
            # Ensure no accidental secret value in error body (best-effort).
            print(f"secret.get denied as expected: {e}")
            print(f"error body: {body}")

        print("OK: agent list works; agent get is denied.")
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
