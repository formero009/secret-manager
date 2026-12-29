#!/usr/bin/env python3
"""PM1 Linux acceptance harness.

The harness keeps all fixture secrets in process memory or the temporary vault
and never prints command output. It exercises the real daemon, OpenSSH client,
RPC client path, and MCP stdio adapter.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any


VAULT_PASSWORD = "pm1-vault-password"
TARGET_PASSWORD = "pm1-target-password"
JUMP_PASSWORD = "pm1-jump-password"
TOKEN_VALUE = "pm1-token-value"


class EchoHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        body = json.dumps(
            {
                "ok": True,
                "authorization": self.headers.get("Authorization", ""),
                "path": self.path,
            }
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: Any) -> None:
        return


def fail(message: str) -> None:
    # Never include subprocess output or response bodies in failure messages.
    raise RuntimeError(message)


class Acceptance:
    def __init__(self, sm: Path, home: Path, known_hosts: Path, client_key: Path) -> None:
        self.sm = sm
        self.home = home
        self.known_hosts = known_hosts
        self.client_key = client_key
        self.private_key = client_key.read_text(encoding="utf-8")
        self.work = home.parent / "acceptance-work"
        self.work.mkdir(parents=True, exist_ok=True)
        self.secrets = (
            VAULT_PASSWORD,
            TARGET_PASSWORD,
            JUMP_PASSWORD,
            TOKEN_VALUE,
            self.private_key,
        )
        self.secret_variants = {
            variant
            for secret in self.secrets
            for variant in self.secret_variants_for(secret)
            if variant
        }
        self.base_env = os.environ.copy()
        self.base_env.pop("SM_AGENT_TOKEN", None)
        self.base_env.pop("SM_PASSWORD", None)
        self.base_env.update(
            {
                "SM_HOME": str(home),
                "SM_DEVICE_KEYSTORE_DIR": str(self.work / "keystore"),
                "SM_LAN_BIND_IP": "127.0.0.1",
                "SM_KNOWN_HOSTS": str(known_hosts),
            }
        )
        self.http: HTTPServer | None = None
        self.http_thread: threading.Thread | None = None

    @staticmethod
    def secret_variants_for(secret: str) -> set[str]:
        variants = {secret}
        for ensure_ascii in (False, True):
            encoded = json.dumps(secret, ensure_ascii=ensure_ascii)
            variants.add(encoded)
            if len(encoded) >= 2:
                variants.add(encoded[1:-1])

        # A private key can leak piecemeal even when the complete PEM is not
        # present.  Scan both marker text and each non-empty PEM body line.
        lines = secret.splitlines()
        if len(lines) >= 2 and lines[0].startswith("-----BEGIN "):
            variants.add(lines[0])
            variants.add(lines[-1])
            variants.add(lines[0].strip("-"))
            variants.add(lines[-1].strip("-"))
            variants.update(line for line in lines[1:-1] if line)
        return variants

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = self.base_env.copy()
        if extra:
            env.update(extra)
        return env

    def run_sm(
        self,
        args: list[str],
        *,
        input_text: str | None = None,
        extra_env: dict[str, str] | None = None,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        if any(any(secret in arg for secret in self.secret_variants) for arg in args):
            fail("fixture secret entered an sm argv")
        result = subprocess.run(
            [str(self.sm), *args],
            input=input_text,
            text=True,
            capture_output=True,
            env=self.env(extra_env),
            check=False,
        )
        if check and result.returncode != 0:
            detail = self.safe_diagnostic(result.stderr)
            suffix = f": {detail}" if detail else ""
            fail(f"sm command failed: {' '.join(args)} (exit {result.returncode}){suffix}")
        return result

    def assert_clean(self, value: Any) -> None:
        encoded = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        if any(secret in encoded for secret in self.secret_variants):
            fail("secret appeared in an agent-visible result")

    def assert_response_excludes(self, value: Any, file_body: str) -> None:
        encoded = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        variants = self.secret_variants_for(file_body)
        if any(variant in encoded for variant in variants):
            fail("file body appeared in an RPC or MCP response")

    def safe_diagnostic(self, value: str) -> str:
        for secret in sorted(self.secret_variants, key=len, reverse=True):
            value = value.replace(secret, "<redacted>")
        return value.strip()[:512]

    def assert_remote_file(self, profile: str, remote_path: str, expected_body: str) -> None:
        expected_bytes = expected_body.encode("utf-8")
        expected = f"{len(expected_bytes)} {hashlib.sha256(expected_bytes).hexdigest()}"
        command = [
            "sh",
            "-c",
            "size=$(wc -c < \"$1\"); "
            "hash=$(sha256sum \"$1\" | awk '{print $1}'); "
            "printf '%s %s' \"$size\" \"$hash\"",
            "sm-transfer-check",
            remote_path,
        ]
        checked = self.rpc_ok("agent", "use.ssh", {"profile": profile, "command": command})
        if checked["result"].get("stdout", "").strip() != expected:
            fail("remote transfer file size or SHA-256 did not match")
        self.assert_response_excludes(checked, expected_body)

    def socket_path(self) -> Path:
        return self.home / "runtime" / "smd.sock"

    def read_line(self, stream: socket.socket) -> dict[str, Any]:
        data = bytearray()
        while not data.endswith(b"\n"):
            chunk = stream.recv(4096)
            if not chunk:
                fail("RPC peer closed the connection")
            data.extend(chunk)
        try:
            return json.loads(data.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise RuntimeError("invalid RPC response") from exc

    def rpc_raw(self, principal: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
        token_path = self.home / "runtime" / f"{principal}.token"
        token = token_path.read_text(encoding="utf-8").strip()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
            stream.connect(str(self.socket_path()))
            stream.sendall(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "rpc.hello",
                            "params": {"principal": principal, "token": token},
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            hello = self.read_line(stream)
            if "error" in hello:
                fail("RPC hello failed")
            stream.sendall(
                (
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": method,
                            "params": params,
                        }
                    )
                    + "\n"
                ).encode("utf-8")
            )
            response = self.read_line(stream)
        self.assert_clean(response)
        return response

    def rpc_ok(self, principal: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
        response = self.rpc_raw(principal, method, params)
        if "error" in response:
            code = response["error"].get("data", {}).get("sm_code")
            fail(f"RPC {method} failed ({code})")
        return response

    def start_http(self) -> str:
        self.http = HTTPServer(("127.0.0.1", 18080), EchoHandler)
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()
        return "http://127.0.0.1:18080/echo"

    def stop_http(self) -> None:
        if self.http is not None:
            self.http.shutdown()
            self.http.server_close()
        if self.http_thread is not None:
            self.http_thread.join(timeout=2)

    def mcp_transfer(self, arguments: dict[str, Any]) -> dict[str, Any]:
        env = self.env()
        process = subprocess.Popen(
            [str(self.sm), "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        assert process.stdin is not None
        assert process.stdout is not None

        def send(message: dict[str, Any]) -> dict[str, Any]:
            process.stdin.write(json.dumps(message) + "\n")
            process.stdin.flush()
            line = process.stdout.readline()
            if not line:
                fail("MCP peer closed the connection")
            response = json.loads(line)
            self.assert_clean(response)
            return response

        try:
            initialize = send(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "linux-acceptance", "version": "1"},
                    },
                }
            )
            if "error" in initialize:
                fail("MCP initialize failed")
            tools = send(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            )
            tool_names = {item["name"] for item in tools["result"]["tools"]}
            if "use_transfer" not in tool_names or "secret_get" in tool_names:
                fail("MCP tool permission surface is incorrect")
            response = send(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "use_transfer", "arguments": arguments},
                }
            )
            if "error" in response:
                fail("MCP transfer failed")
            return response
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)

    def run(self) -> None:
        escaped_pem = json.dumps({"private_key": self.private_key}, ensure_ascii=True)
        try:
            self.assert_clean(escaped_pem)
        except RuntimeError:
            pass
        else:
            fail("secret scanner did not detect a JSON-escaped PEM")

        self.home.mkdir(parents=True, exist_ok=True)
        self.known_hosts.parent.mkdir(parents=True, exist_ok=True)
        self.known_hosts.touch()
        self.known_hosts.chmod(0o600)

        # The current CLI needs a device binding and a live Hub for online unlock.
        data = self.work / "hub"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        addr = f"127.0.0.1:{port}"
        self.run_sm(
            ["hub", "init", "--data-dir", str(data), "--root-password-stdin"],
            input_text=VAULT_PASSWORD + "\n",
        )
        hub = subprocess.Popen(
            [str(self.sm), "hub", "run", "--listen", addr,
             "--data-dir", str(data), "-k", str(data / "hub.token")],
            env=self.env(),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                fail("temporary Hub did not start")
            self.run_sm(
                ["init", "--name", "linux", "--hub", f"smhub://{addr}",
                 "-k", str(data / "hub.token"), "--password-stdin"],
                input_text=VAULT_PASSWORD + "\n",
            )
            self.run_sm(["daemon", "start"])
            self.run_sm(["unlock"])
            self.check_actions()
        finally:
            self.run_sm(["daemon", "stop"], check=False)
            hub.terminate()
            hub.wait(timeout=5)

    def check_actions(self) -> None:
        self.run_sm(
            ["set", "ssh/target", "--kind", "password"],
            input_text=TARGET_PASSWORD + "\n",
        )
        self.run_sm(
            ["set", "ssh/jump", "--kind", "password"],
            input_text=JUMP_PASSWORD + "\n",
        )
        self.run_sm(
            ["set", "api/token", "--kind", "token"],
            input_text=TOKEN_VALUE + "\n",
        )
        self.run_sm(
            ["set", "ssh/target-key", "--kind", "private-key"],
            input_text=self.private_key,
        )

        # No secret retrieval over a pipe. Interactive get has its own CLI test.
        human_get = self.run_sm(["get", "api/token"], check=False)
        self.assert_clean(human_get.stdout + human_get.stderr)
        if human_get.returncode == 0:
            fail("non-interactive secret.get was accepted")

        profile_dir = self.work / "profiles"
        profile_dir.mkdir(parents=True, exist_ok=True)
        direct_profile = {
            "name": "direct",
            "action": "ssh",
            "host": "127.0.0.1",
            "port": 2223,
            "user": "target",
            "auth": {"type": "password", "secret": "ssh/target"},
            "options": {"strict_host_key_checking": "accept-new"},
        }
        jumped_profile = {
            "name": "jumped",
            "action": "ssh",
            "host": "127.0.0.1",
            "port": 2223,
            "user": "target",
            "auth": {"type": "private_key", "secret": "ssh/target-key"},
            "jumps": [
                {
                    "host": "127.0.0.1",
                    "port": 2222,
                    "user": "jump",
                    "auth": {"type": "password", "secret": "ssh/jump"},
                }
            ],
            "options": {"strict_host_key_checking": "accept-new"},
        }
        direct_key_profile = {
            "name": "direct-key",
            "action": "ssh",
            "host": "127.0.0.1",
            "port": 2223,
            "user": "target",
            "auth": {"type": "private_key", "secret": "ssh/target-key"},
            "options": {"strict_host_key_checking": "accept-new"},
        }
        config_profile = {
            "name": "service/config",
            "action": "config",
            "labels": ["linux", "pm1"],
            "data": {
                "base_url": "http://127.0.0.1:18080",
                "api_key": {"$secret": "api/token"},
            },
        }
        self.run_sm(["daemon", "status"])

        for name, document in (
            ("direct", direct_profile),
            ("jumped", jumped_profile),
            ("direct-key", direct_key_profile),
            ("config.json", config_profile),
        ):
            path = profile_dir / f"{name}.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            self.run_sm(["profile", "set", "--file", str(path)])

        shown = self.run_sm(["profile", "show", "service/config", "--json"])
        if "api/token" not in shown.stdout or TOKEN_VALUE in shown.stdout:
            fail("config profile exposed or lost its secret reference")

        # Human action path.
        human_ssh = self.run_sm(["ssh", "--profile", "direct", "--", "printf", "human-ok"])
        if "human-ok" not in human_ssh.stdout:
            fail("human SSH action failed")
        human_key_ssh = self.run_sm(
            ["ssh", "--profile", "direct-key", "--", "printf", "human-key-ok"]
        )
        if "human-key-ok" not in human_key_ssh.stdout:
            fail("human private-key SSH action failed")
        human_run = self.run_sm(["run", "--", "printf", "human-run"], check=False)
        if human_run.returncode == 0 or "policy_denied" not in human_run.stderr:
            fail("default signed policy did not reject unapproved human run")

        http_url = self.start_http()
        try:
            human_http = self.rpc_ok(
                "human",
                "use.http",
                {
                    "url": http_url,
                    "headers": {"Authorization": "Bearer {{secret:api/token}}"},
                },
            )
            human_http_body = human_http["result"]["body"]
            if "***REDACTED***" not in human_http_body or TOKEN_VALUE in human_http_body:
                fail("human HTTP response was not redacted")

            # Agent metadata and permission matrix.
            for method, params in (
                ("session.status", {}),
                ("secret.list", {}),
                ("secret.describe", {"name": "api/token"}),
                ("profile.list", {"action": "config"}),
                ("profile.get", {"name": "service/config"}),
            ):
                self.rpc_ok("agent", method, params)

            for method, params in (
                ("secret.get", {"name": "api/token"}),
                ("profile.set", {"name": "agent-mutation", "action": "config", "data": {}}),
                ("session.unlock", {"password": "permission-probe"}),
                ("session.lock", {}),
            ):
                denied = self.rpc_raw("agent", method, params)
                if denied.get("error", {}).get("data", {}).get("sm_code") != "permission_denied":
                    fail("agent permission matrix accepted a human-only method")

            agent_http = self.rpc_ok(
                "agent",
                "use.http",
                {
                    "url": http_url,
                    "headers": {"Authorization": "Bearer {{secret:api/token}}"},
                },
            )
            agent_http_body = agent_http["result"]["body"]
            if "***REDACTED***" not in agent_http_body or TOKEN_VALUE in agent_http_body:
                fail("agent HTTP response was not redacted")

            agent_run = self.rpc_ok(
                "agent",
                "use.run",
                {"argv": ["curl", "-fsS", http_url], "with": []},
            )
            if agent_run["result"]["exit_code"] != 0:
                fail("agent allowlisted run failed")
            denied_run = self.rpc_raw(
                "agent", "use.run", {"argv": ["sh", "-c", "true"], "with": []}
            )
            if denied_run.get("error", {}).get("data", {}).get("sm_code") != "policy_denied":
                fail("agent run policy did not deny an unallowlisted binary")

            direct = self.rpc_ok(
                "agent", "use.ssh", {"profile": "direct", "command": ["printf", "direct-ok"]}
            )
            if direct["result"]["exit_code"] != 0 or "direct-ok" not in direct["result"]["stdout"]:
                fail("direct SSH action failed")
            jumped = self.rpc_ok(
                "agent", "use.ssh", {"profile": "jumped", "command": ["printf", "jump-ok"]}
            )
            if jumped["result"]["exit_code"] != 0 or "jump-ok" not in jumped["result"]["stdout"]:
                fail("ProxyJump SSH action failed")

            direct_key = self.rpc_ok(
                "agent",
                "use.ssh",
                {"profile": "direct-key", "command": ["printf", "direct-key-ok"]},
            )
            if direct_key["result"]["exit_code"] != 0 or "direct-key-ok" not in direct_key["result"]["stdout"]:
                fail("agent private-key SSH action failed")

            human_local = self.work / "human-put.txt"
            human_local.write_text("human-transfer", encoding="utf-8")
            self.run_sm(
                [
                    "transfer",
                    "put",
                    "--profile",
                    "direct",
                    str(human_local),
                    "/tmp/pm1-human-put.txt",
                ]
            )

            # Agent transfer direct (real private key) and through one jump
            # both return metadata only; neither RPC response may contain the
            # transferred file body.
            direct_body = "direct-agent-transfer-content"
            direct_local = self.work / "direct-agent-put.txt"
            direct_local.write_text(direct_body, encoding="utf-8")
            direct_put = self.rpc_ok(
                "agent",
                "use.transfer",
                {
                    "direction": "put",
                    "profile": "direct-key",
                    "local_path": str(direct_local),
                    "remote_path": "/tmp/pm1-direct-agent-put.txt",
                },
            )
            if direct_put["result"]["bytes"] != direct_local.stat().st_size:
                fail("direct agent transfer put returned the wrong size")
            self.assert_response_excludes(direct_put, direct_body)
            self.assert_remote_file("direct-key", "/tmp/pm1-direct-agent-put.txt", direct_body)

            direct_get_body = "direct-agent-get-content"
            direct_seed = self.rpc_ok(
                "agent",
                "use.ssh",
                {
                    "profile": "direct-key",
                    "command": [
                        "sh",
                        "-c",
                        f"printf '%s' {direct_get_body} > /tmp/pm1-direct-agent-source.txt",
                    ],
                },
            )
            if direct_seed["result"]["exit_code"] != 0:
                fail("direct private-key transfer fixture could not be created")
            direct_get_local = self.work / "direct-agent-get.txt"
            direct_get = self.rpc_ok(
                "agent",
                "use.transfer",
                {
                    "direction": "get",
                    "profile": "direct-key",
                    "local_path": str(direct_get_local),
                    "remote_path": "/tmp/pm1-direct-agent-source.txt",
                },
            )
            if direct_get_local.read_text(encoding="utf-8") != direct_get_body:
                fail("direct agent transfer get did not preserve the file")
            self.assert_response_excludes(direct_get, direct_get_body)

            rpc_body = "jumped-agent-transfer-content"
            rpc_local = self.work / "rpc-put.txt"
            rpc_local.write_text(rpc_body, encoding="utf-8")
            rpc_put = self.rpc_ok(
                "agent",
                "use.transfer",
                {
                    "direction": "put",
                    "profile": "jumped",
                    "local_path": str(rpc_local),
                    "remote_path": "/tmp/pm1-rpc-put.txt",
                },
            )
            if rpc_put["result"]["bytes"] != rpc_local.stat().st_size:
                fail("agent RPC transfer put returned the wrong size")
            self.assert_response_excludes(rpc_put, rpc_body)
            self.assert_remote_file("jumped", "/tmp/pm1-rpc-put.txt", rpc_body)

            jumped_get_body = "jumped-agent-get-content"
            remote_seed = self.rpc_ok(
                "agent",
                "use.ssh",
                {
                    "profile": "jumped",
                    "command": [
                        "sh",
                        "-c",
                        f"printf '%s' {jumped_get_body} > /tmp/pm1-jumped-source.txt",
                    ],
                },
            )
            if remote_seed["result"]["exit_code"] != 0:
                fail("remote transfer fixture could not be created")

            jumped_get_local = self.work / "jumped-get.txt"
            jumped_get = self.rpc_ok(
                "agent",
                "use.transfer",
                {
                    "direction": "get",
                    "profile": "jumped",
                    "local_path": str(jumped_get_local),
                    "remote_path": "/tmp/pm1-jumped-source.txt",
                },
            )
            if jumped_get_local.read_text(encoding="utf-8") != jumped_get_body:
                fail("one-hop agent transfer get did not preserve the file")
            self.assert_response_excludes(jumped_get, jumped_get_body)

            mcp_body = "mcp-transfer-content"
            mcp_seed = self.rpc_ok(
                "agent",
                "use.ssh",
                {
                    "profile": "jumped",
                    "command": [
                        "sh",
                        "-c",
                        f"printf '%s' {mcp_body} > /tmp/pm1-mcp-source.txt",
                    ],
                },
            )
            if mcp_seed["result"]["exit_code"] != 0:
                fail("MCP transfer fixture could not be created")
            mcp_local = self.work / "mcp-get.txt"
            mcp_result = self.mcp_transfer(
                {
                    "direction": "get",
                    "profile": "jumped",
                    "local_path": str(mcp_local),
                    "remote_path": "/tmp/pm1-mcp-source.txt",
                }
            )
            if not mcp_local.is_file() or mcp_local.read_text(encoding="utf-8") != mcp_body:
                fail("MCP transfer get did not create the local file")
            self.assert_response_excludes(mcp_result, mcp_body)

            # Use sparse files just over the real signed limit. Never edit policy.json.
            policy = json.loads(self.run_sm(["policy", "list", "--json"]).stdout)
            oversized_size = policy["transfer"]["max_bytes_agent"] + 1
            oversized_body = "oversized-transfer-body"
            oversized_put_local = self.work / "oversized-put.txt"
            with oversized_put_local.open("wb") as stream:
                stream.write(oversized_body.encode())
                stream.truncate(oversized_size)
            oversized_put = self.rpc_raw(
                "agent",
                "use.transfer",
                {
                    "direction": "put",
                    "profile": "direct-key",
                    "local_path": str(oversized_put_local),
                    "remote_path": "/tmp/pm1-oversized-put.txt",
                },
            )
            if oversized_put.get("error", {}).get("data", {}).get("sm_code") != "policy_denied":
                fail("agent transfer put over the size limit was accepted")
            self.assert_response_excludes(oversized_put, oversized_body)

            oversized_seed = self.rpc_ok(
                "agent",
                "use.ssh",
                {
                    "profile": "direct-key",
                    "command": ["truncate", "-s", str(oversized_size), "/tmp/pm1-oversized-get.txt"],
                },
            )
            if oversized_seed["result"]["exit_code"] != 0:
                fail("oversized get fixture could not be created")
            oversized_get = self.rpc_raw(
                "agent",
                "use.transfer",
                {
                    "direction": "get",
                    "profile": "direct-key",
                    "local_path": str(self.work / "oversized-get.txt"),
                    "remote_path": "/tmp/pm1-oversized-get.txt",
                },
            )
            if oversized_get.get("error", {}).get("data", {}).get("sm_code") != "policy_denied":
                fail("agent transfer get over the size limit was accepted")
            self.assert_response_excludes(oversized_get, oversized_body)

            invalid_path = self.rpc_raw(
                "agent",
                "use.transfer",
                {
                    "direction": "put",
                    "profile": "direct",
                    "local_path": str(self.work / ".." / "escape.txt"),
                    "remote_path": "/tmp/pm1-escape.txt",
                },
            )
            if invalid_path.get("error", {}).get("data", {}).get("sm_code") not in {
                "policy_denied",
                "invalid_params",
            }:
                fail("transfer path policy accepted a parent traversal")

            audit = self.run_sm(["audit", "--json", "-n", "100"])
            for method in ("use.run", "use.http", "use.ssh", "use.transfer"):
                if method not in audit.stdout:
                    fail("audit is missing an exercised action")
            if any(
                variant in audit.stdout or variant in audit.stderr
                for variant in self.secret_variants
            ):
                fail("audit output contains a fixture secret")
        finally:
            self.stop_http()

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sm", type=Path, required=True)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    parser.add_argument("--client-key", type=Path, required=True)
    parser.add_argument(
        "--non-root",
        action="store_true",
        help="run the same acceptance as an unprivileged fixture user",
    )
    args = parser.parse_args()
    acceptance = Acceptance(args.sm, args.home, args.known_hosts, args.client_key)
    try:
        acceptance.run()
    except Exception as exc:  # noqa: BLE001 - keep failure output secret-free
        print(f"Linux PM1 acceptance failed: {exc}", file=sys.stderr)
        return 1
    print("Linux PM1 acceptance passed" + (" (non-root)" if args.non_root else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
