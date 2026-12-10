#!/usr/bin/env python3
"""独立 MCP stdio 验收：python3 scripts/verify_mcp.py /absolute/path/protoorigin-mcp.

仅用合成凭据和临时 IPC 桌面替身测试传输；真实授权范围另由 grants Rust 测试覆盖。
依据 https://modelcontextprotocol.io/specification/2025-11-25/basic/transports 。
"""
import hashlib
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import tempfile
import threading


def main():
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="protoorigin-mcp-verify-") as root:
        digest = hashlib.sha256(root.encode()).hexdigest()[:20]
        directory = Path(os.environ.get("TMPDIR", "/tmp")) / f"protoorigin-{os.geteuid()}-{digest}"
        directory.mkdir(mode=0o700)
        path = directory / "mcp.sock"
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(path))
        path.chmod(0o600)
        server.listen()
        server.settimeout(0.2)
        state = {"error": None, "stopped": False, "calls": []}

        def desktop():
            while not state["stopped"]:
                try:
                    connection, _ = server.accept()
                except socket.timeout:
                    continue
                with connection, connection.makefile("rb") as incoming:
                    request = json.loads(incoming.readline())
                    state["calls"].append(request)
                    assert request["token"] in ("SYNTHETIC-TEST-ONLY", "po_dynamic_code_fixture", "")
                    if not request["token"]:
                        response = {"error": "AUTH_INVALID"}
                    elif state["error"]:
                        response = {"error": state["error"]}
                    else:
                        response = {"ok": {"items": [{"item_ref": "test-item", "field_ids": ["token"]}]}}
                    connection.sendall((json.dumps(response) + "\n").encode())

        thread = threading.Thread(target=desktop)
        thread.start()
        env = {**os.environ, "PROTOORIGIN_HOME": root, "PROTOORIGIN_MCP_TOKEN": "SYNTHETIC-TEST-ONLY"}
        bridge = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        selector = selectors.DefaultSelector()
        selector.register(bridge.stdout, selectors.EVENT_READ)
        counter = 0

        def rpc(method, params=None):
            nonlocal counter
            counter += 1
            message = {"jsonrpc": "2.0", "id": counter, "method": method}
            if params is not None:
                message["params"] = params
            bridge.stdin.write((json.dumps(message) + "\n").encode())
            bridge.stdin.flush()
            assert selector.select(5), f"MCP response timeout: {method}"
            response = json.loads(bridge.stdout.readline())
            assert response["jsonrpc"] == "2.0" and response["id"] == counter
            return response

        try:
            initialized = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "protoorigin-independent-verifier", "version": "1"}})
            assert initialized["result"]["protocolVersion"] == "2025-11-25"
            bridge.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            bridge.stdin.flush()
            tools = rpc("tools/list")["result"]["tools"]
            assert {tool["name"] for tool in tools} == {
                "list_authorized_items",
                "read_fields",
                "forward_ssh",
                "forward_http",
            }
            result = rpc("tools/call", {"name": "list_authorized_items", "arguments": {}})["result"]
            assert not result["isError"]
            assert json.loads(result["content"][0]["text"])["items"][0]["item_ref"] == "test-item"
            for error in [
                "VAULT_LOCKED",
                "AUTH_EXPIRED",
                "AUTH_REVOKED",
                "AUTH_INVALID",
                "INACCESSIBLE",
                "SECRET_ISOLATED",
                "FORWARD_DISABLED",
                "HOST_NOT_ALLOWED",
            ]:
                state["error"] = error
                result = rpc("tools/call", {"name": "read_fields", "arguments": {"item_ref": "test-item", "field_ids": ["token"]}})["result"]
                assert result["isError"] and json.loads(result["content"][0]["text"])["error"] == error
            state["error"] = None
            assert rpc("tools/call", {"name": "delete_everything", "arguments": {}})["error"]["code"] == -32602
            assert rpc("resources/list")["error"]["code"] == -32601
            assert rpc("ping")["result"] == {}
            assert len(state["calls"]) == 9
            bridge.stdin.close()
            assert bridge.wait(timeout=5) == 0
            assert bridge.stderr.read() == b""
            assert bridge.stdout.read() == b"", "stdout contains non-protocol output"
            for version in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2099-01-01"):
                messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": version}}]
                result = subprocess.run([binary], input=(json.dumps(messages[0]) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=5, check=True)
                expected = "2025-11-25" if version == "2099-01-01" else version
                assert json.loads(result.stdout)["result"]["protocolVersion"] == expected
                assert not result.stderr
            missing_env = {key: value for key, value in env.items() if key != "PROTOORIGIN_MCP_TOKEN"}
            missing_call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_authorized_items", "arguments": {}}}
            result = subprocess.run([binary], input=(json.dumps(missing_call) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=missing_env, timeout=5, check=True)
            assert json.loads(json.loads(result.stdout)["result"]["content"][0]["text"])["error"] == "AUTH_INVALID"
            assert len(state["calls"]) == 10 and state["calls"][-1]["token"] == "", "missing token must reach core for audit"
            dynamic_call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_authorized_items", "arguments": {"auth_code": "po_dynamic_code_fixture", "query": "server"}}}
            result = subprocess.run([binary], input=(json.dumps(dynamic_call) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=missing_env, timeout=5, check=True)
            assert not json.loads(result.stdout)["result"]["isError"]
            assert state["calls"][-1]["token"] == "po_dynamic_code_fixture"
            assert "auth_code" not in state["calls"][-1]["args"]
            assert state["calls"][-1]["args"]["query"] == "server"
            print("PASS: four protocol versions + fallback, dynamic auth_code + missing-token IPC audit forwarding, notifications, four MCP tools, isolation/forwarding/lock/expiry/revocation errors, unknown tools, clean stdout and shutdown")
        finally:
            if bridge.poll() is None:
                bridge.kill()
                bridge.wait()
            state["stopped"] = True
            thread.join(timeout=2)
            server.close()
            selector.close()
            path.unlink(missing_ok=True)
            directory.rmdir()


if __name__ == "__main__":
    main()
