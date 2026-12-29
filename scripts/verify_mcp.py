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
import time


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
        state = {"error": None, "body": None, "stopped": False, "calls": []}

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
                    if state.get("synchronous"):
                        if request["tool"] == "get_approval_status":
                            response = {"ok": {"status": "approved", "approval_id": request["args"]["approval_id"]}}
                        elif request["tool"] == "run_task" and request["args"].get("approval_id") in ("fast", "sudo-1"):
                            review = "sudo-1" if request["args"]["approval_id"] == "fast" else "sudo-2"
                            response = {"ok": {"status": "pending", "approval_id": review, "sync_seconds": 2}}
                        elif request["args"].get("command") == "sudo id" and request["args"].get("approval_id") == "fast":
                            response = {"ok": {"status": "pending", "approval_id": "elevate", "sync_seconds": 2}}
                        elif "approval_id" in request["args"]:
                            response = {"ok": {"fixture": "executed"}}
                        else:
                            response = {"ok": {"status": "pending", "approval_id": "fast", "sync_seconds": 2}}
                    elif request["tool"] == "import_local_files":
                        response = {"error": "INACCESSIBLE"} if request["token"] else {
                            "ok": {"results": [{"status": "imported", "item_ref": "test-item"}, {"status": "duplicate"}]}
                        }
                    elif not request["token"] and request["tool"] in ("save_category", "update_item_metadata"):
                        ref = {"id": "test-category"} if request["tool"] == "save_category" else {"item_ref": "test-item"}
                        response = {"ok": {"ok": True, **ref}}
                    elif not request["token"]:
                        response = {"error": "AUTH_INVALID"}
                    elif state["error"]:
                        response = {"error": state["error"]}
                    elif state["body"] is not None:
                        response = {"ok": state["body"]}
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
                "run_task",
                "forward_ssh",
                "forward_http",
                "get_approval_status",
                "import_local_files",
                "save_category",
                "update_item_metadata",
            }
            tool_schemas = {tool["name"]: tool["inputSchema"] for tool in tools}
            approval_schema = tool_schemas["get_approval_status"]
            assert approval_schema["properties"]["approval_id"]["type"] == "string"
            assert "approval_id" in approval_schema["required"]
            for name in ("list_authorized_items", "read_fields", "forward_ssh", "forward_http", "run_task", "import_local_files"):
                assert tool_schemas[name]["properties"]["approval_id"]["type"] == "string"
                assert "approval_id" not in tool_schemas[name].get("required", [])
            batch = tool_schemas["import_local_files"]
            assert set(batch["properties"]) == {"files", "approval_id"} and not batch["additionalProperties"]
            files_schema = batch["properties"]["files"]
            assert files_schema["maxItems"] == 16
            entry = files_schema["items"]
            fields = entry["properties"]
            assert set(fields) == {"path", "kind", "name", "category", "purpose"}
            assert set(fields["kind"]["enum"]) == {"rsa", "ssh_public_key", "certificate", "note", "recovery", "token"}
            assert set(entry["required"]) == {"path", "kind", "name"} and not entry["additionalProperties"]
            task_schema = tool_schemas["run_task"]
            assert task_schema["required"] == ["goal", "steps"]
            steps = task_schema["properties"]["steps"]["items"]["oneOf"]
            assert {step["properties"]["tool"]["enum"][0] for step in steps} == {"forward_ssh", "read_fields", "forward_http"}
            for step in steps:
                assert "tool" in step["required"] and "item_ref" not in step["required"]
                assert not {"auth_code", "approval_id", "item_ref", "key_item_ref"}.intersection(step["properties"])
            for name, required in (("save_category", "name"), ("update_item_metadata", "item_ref")):
                schema = tool_schemas[name]
                assert schema["required"] == [required]
                assert schema["additionalProperties"] is False
                assert "auth_code" not in schema["properties"]
            assert "on_demand" in tool_schemas["list_authorized_items"]["properties"]["scope"]["enum"]
            metadata = tool_schemas["update_item_metadata"]["properties"]
            assert "notes_editable" not in metadata
            notes = metadata["notes"]
            assert set(notes["type"]) == {"string", "null"} and notes["minLength"] == 1
            assert notes["maxLength"] == fields["purpose"]["maxLength"] == 1000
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
                "APPROVAL_USED",
                "APPROVAL_CANCELLED",
                "APPROVAL_EXPIRED",
                "APPROVAL_DENIED",
            ]:
                state["error"] = error
                result = rpc("tools/call", {"name": "read_fields", "arguments": {"item_ref": "test-item", "field_ids": ["token"]}})["result"]
                assert result["isError"] and json.loads(result["content"][0]["text"])["error"] == error
            state["error"] = None
            # 待审批是未执行状态，桥接必须原样返回申请编号，不能误报为执行成功或错误。
            pending = {"status": "pending", "approval_id": "synthetic-request", "expires_in": 75, "retry_after": 3}
            state["body"] = pending
            expanded_query = {"query": "synthetic-server", "scope": "on_demand"}
            result = rpc("tools/call", {"name": "list_authorized_items", "arguments": expanded_query})["result"]
            assert not result["isError"]
            assert json.loads(result["content"][0]["text"]) == pending
            assert state["calls"][-1]["args"] == expanded_query
            state["body"] = {"status": "approved", "approval_id": pending["approval_id"]}
            result = rpc("tools/call", {"name": "get_approval_status", "arguments": {"approval_id": pending["approval_id"]}})["result"]
            assert not result["isError"]
            assert json.loads(result["content"][0]["text"]) == state["body"]
            assert state["calls"][-1]["tool"] == "get_approval_status"
            assert state["calls"][-1]["args"] == {"approval_id": pending["approval_id"]}
            state["body"] = {"items": [{"item_ref": "test-item"}]}
            retried_query = {**expanded_query, "approval_id": pending["approval_id"]}
            result = rpc("tools/call", {"name": "list_authorized_items", "arguments": retried_query})["result"]
            assert not result["isError"]
            assert json.loads(result["content"][0]["text"]) == state["body"]
            assert state["calls"][-1]["args"] == retried_query
            state["body"] = None
            assert rpc("tools/call", {"name": "delete_everything", "arguments": {}})["error"]["code"] == -32602
            assert rpc("resources/list")["error"]["code"] == -32601
            assert rpc("ping")["result"] == {}
            assert len(state["calls"]) == 16
            state["synchronous"] = True
            call = {"name": "forward_ssh", "arguments": {"item_ref": "test-item", "command": "fixture"}}
            fast = rpc("tools/call", call)["result"]
            assert json.loads(fast["content"][0]["text"]) == {"fixture": "executed"}
            assert [q["tool"] for q in state["calls"][-3:]] == ["forward_ssh", "get_approval_status", "forward_ssh"]
            assert state["calls"][-1]["args"] == {**call["arguments"], "approval_id": "fast"}
            # 取消通知抵达时必须清除申请，原命令不得继续执行或再返回成功。
            for message in ({"id":"cancel-me","method":"tools/call","params":call},
                            {"method":"notifications/cancelled","params":{"requestId":"cancel-me"}}):
                bridge.stdin.write((json.dumps({"jsonrpc":"2.0", **message})+"\n").encode())
            bridge.stdin.flush()
            assert rpc("ping")["result"] == {}
            assert state["calls"][-1]["args"] == {"approval_id":"fast", "cancel":True}
            # 后续消息不能重置轮询时间。正在排队的调用也必须响应取消。
            for message in ({"id":"busy","method":"tools/call","params":call},
                            {"id":"queued","method":"tools/call","params":call},
                            {"method":"notifications/cancelled","params":{"requestId":"queued"}}):
                bridge.stdin.write((json.dumps({"jsonrpc":"2.0", **message})+"\n").encode())
            until = time.monotonic() + 1.5
            while time.monotonic() < until:
                bridge.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
                bridge.stdin.flush()
                if selector.select(0.05):
                    break
            else:
                raise AssertionError("notifications starved approval polling")
            assert json.loads(bridge.stdout.readline())["id"] == "busy"
            assert rpc("ping")["result"] == {}
            assert len(state["calls"]) == 24
            for invalid in ["", "  ", None, 42]:
                assert rpc("tools/call", {"name":"list_authorized_items","arguments":{"auth_code":invalid}})["error"]["code"] == -32602
            assert len(state["calls"]) == 24
            # 第一次批准只授予 SSH 访问权，第二次必须轮询新编号并用原参数领取。
            elevated = {"item_ref": "test-item", "command": "sudo id"}
            result = rpc("tools/call", {"name": "forward_ssh", "arguments": elevated})["result"]
            assert json.loads(result["content"][0]["text"]) == {"fixture": "executed"}
            assert [(q["tool"], q["args"]) for q in state["calls"][24:]] == [
                ("forward_ssh", elevated),
                ("get_approval_status", {"approval_id": "fast", "cancel": False}),
                ("forward_ssh", {**elevated, "approval_id": "fast"}),
                ("get_approval_status", {"approval_id": "elevate", "cancel": False}),
                ("forward_ssh", {**elevated, "approval_id": "elevate"}),
            ]
            # 两次同名提权也要分别领取，重提时保留整份原始任务。
            task = {"goal": "检查测试机", "target": "qa", "steps": [
                {"tool": "read_fields", "field_ids": ["host"]},
                {"tool": "forward_ssh", "command": "pwd"},
                {"tool": "forward_ssh", "command": "sudo id"},
                {"tool": "forward_ssh", "command": "sudo id"},
            ]}
            start = len(state["calls"])
            result = rpc("tools/call", {"name": "run_task", "arguments": task})["result"]
            assert not result["isError"] and json.loads(result["content"][0]["text"]) == {"fixture": "executed"}
            expected = [("run_task", task)]
            for approval_id in ("fast", "sudo-1", "sudo-2"):
                expected.extend([
                    ("get_approval_status", {"approval_id": approval_id, "cancel": False}),
                    ("run_task", {**task, "approval_id": approval_id}),
                ])
            assert [(q["tool"], q["args"]) for q in state["calls"][start:]] == expected
            state["synchronous"] = False
            files = [
                {"path": "/fixture/local.txt", "kind": "note", "name": "Fixture"},
                {"path": "/fixture/site.crt", "kind": "certificate", "name": "TLS", "purpose": "设备 A\n保留原件"},
            ]
            batch_call = {"name": "import_local_files", "arguments": {"files": files}}
            denied = rpc("tools/call", batch_call)["result"]
            error = json.loads(denied["content"][0]["text"])
            assert denied["isError"] and error["error"] == "INACCESSIBLE"
            assert "import" in error["message"].lower() and "list_authorized_items" not in error["message"]
            before_missing_token = len(state["calls"])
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
            assert len(state["calls"]) == before_missing_token + 1 and state["calls"][-1]["token"] == "", "missing token must reach core for audit"
            dynamic_call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_authorized_items", "arguments": {"auth_code": "po_dynamic_code_fixture", "query": "server"}}}
            result = subprocess.run([binary], input=(json.dumps(dynamic_call) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=missing_env, timeout=5, check=True)
            assert not json.loads(result.stdout)["result"]["isError"]
            assert state["calls"][-1]["token"] == "po_dynamic_code_fixture"
            assert "auth_code" not in state["calls"][-1]["args"]
            assert state["calls"][-1]["args"]["query"] == "server"
            for name, args, expected in (
                ("save_category", {"name": "Fixture category"}, {"ok": True, "id": "test-category"}),
                ("update_item_metadata", {"item_ref": "test-item", "category": None}, {"ok": True, "item_ref": "test-item"}),
                ("update_item_metadata", {"item_ref": "test-item", "notes": "fixture purpose\nkeep original"}, {"ok": True, "item_ref": "test-item"}),
                ("update_item_metadata", {"item_ref": "test-item", "notes": None}, {"ok": True, "item_ref": "test-item"}),
                ("import_local_files", batch_call["arguments"], {"results": [
                    {"status": "imported", "item_ref": "test-item"}, {"status": "duplicate"},
                ]}),
            ):
                call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": args}}
                result = subprocess.run([binary], input=(json.dumps(call) + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=missing_env, timeout=5, check=True)
                reply = json.loads(result.stdout)["result"]
                assert not reply["isError"] and json.loads(reply["content"][0]["text"]) == expected
                last = state["calls"][-1]
                assert last["tool"] == name and last["token"] == "" and last["args"] == args
                assert not result.stderr
            # OpenSSH 的主机确认和通知都不是登录请求，不能向桌面领取凭据。
            before_prompt = len(state["calls"])
            for prompt in ("confirm", "none"):
                askpass = {
                    **missing_env,
                    "PROTOORIGIN_ASKPASS_SOCKET": str(path),
                    "PROTOORIGIN_ASKPASS_TOKEN": "SYNTHETIC-TEST-ONLY",
                    "SSH_ASKPASS_PROMPT": prompt,
                }
                result = subprocess.run([binary], input=b"", capture_output=True, env=askpass, timeout=5)
                assert result.returncode != 0 and not result.stdout and not result.stderr
                assert len(state["calls"]) == before_prompt
            print("PASS: four protocol versions + fallback, dynamic auth_code + missing-token IPC audit forwarding, notifications, nine MCP tools and tokenless metadata receipts, pending approval + status query + approved resubmission, SSH and multi-step task approvals, askpass prompt isolation, approval lifecycle errors, isolation/forwarding/lock/expiry/revocation errors, unknown tools, clean stdout and shutdown")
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
