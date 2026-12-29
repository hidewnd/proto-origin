"""Exercise the installed Codex app-server MCP runtime without a model turn."""
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time


def main():
    with tempfile.TemporaryDirectory(prefix='protoorigin-codex-host-') as directory:
        home = Path(directory)
        workspace = home / 'empty-workspace'
        workspace.mkdir()
        demand = os.environ.get("PROTOORIGIN_QA_DEMAND") == "1"
        enabled_tools = ['list_authorized_items', 'read_fields', 'get_approval_status']
        if demand:
            enabled_tools.extend(['import_local_files', 'update_item_metadata'])
        configuration = (
            '[analytics]\nenabled = false\n'
            '[mcp_servers.protoorigin_qa]\n'
            f'command = {json.dumps(os.environ["PROTOORIGIN_MCP_BIN"], ensure_ascii=False)}\n'
            'env_vars = ["PROTOORIGIN_HOME", "PROTOORIGIN_MCP_TOKEN"]\n'
            f'enabled_tools = {json.dumps(enabled_tools)}\n'
        )
        (home / 'config.toml').write_text(configuration, encoding='utf-8')
        environment = {key: os.environ[key] for key in ('PATH', 'HOME', 'TMPDIR', 'PROTOORIGIN_HOME', 'PROTOORIGIN_MCP_TOKEN') if key in os.environ}
        environment['CODEX_HOME'] = str(home)
        environment['HOME'] = str(home)
        if os.name == 'nt':
            # SQLite 迁移需要可写的 Windows 临时目录，宿主仍只使用本次测试的配置和数据。
            environment.update(TEMP=str(home), TMP=str(home), USERPROFILE=str(home),
                               SystemRoot=os.environ['SystemRoot'])
            sys.stdin.reconfigure(encoding='utf-8')
        executable = os.environ['PROTOORIGIN_CODEX_BIN']
        version = subprocess.run([executable, '--version'], env=environment, text=True, capture_output=True, check=True).stdout.strip()
        with tempfile.TemporaryFile(mode='w+', encoding='utf-8') as error_log:
            process = subprocess.Popen([executable, 'app-server', '--stdio'], env=environment, cwd=workspace,
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error_log, encoding='utf-8')
            messages = queue.Queue()
            def read_messages():
                for line in process.stdout:
                    messages.put(json.loads(line))
                messages.put(None)
            threading.Thread(target=read_messages, daemon=True).start()
            serial = 0
            def request(method, params):
                nonlocal serial
                serial += 1
                process.stdin.write(json.dumps({'id': serial, 'method': method, 'params': params}) + '\n')
                process.stdin.flush()
                deadline = time.monotonic() + 45
                while time.monotonic() < deadline:
                    message = messages.get(timeout=max(0.1, deadline - time.monotonic()))
                    assert message is not None, 'Codex app-server exited'
                    if message.get('id') == serial:
                        assert 'error' not in message, f'{method}: {message.get("error")}'
                        return message['result']
                    if 'id' in message and 'method' in message:
                        process.stdin.write(json.dumps({'id': message['id'], 'error': {'code': -32601, 'message': 'No agent actions authorized'}}) + '\n')
                        process.stdin.flush()
                raise TimeoutError(method)
            try:
                request('initialize', {'clientInfo': {'name': 'protoorigin_acceptance', 'version': '0.1.0'}, 'capabilities': {'experimentalApi': True}})
                process.stdin.write('{"method":"initialized"}\n')
                process.stdin.flush()
                thread = request('thread/start', {'cwd': str(workspace), 'approvalPolicy': 'never', 'sandbox': 'read-only', 'ephemeral': True,
                                                  'baseInstructions': 'Local MCP acceptance only. Do not access files or invoke a model.', 'developerInstructions': ''})
                thread_id = thread['thread']['id']
                status = request('mcpServerStatus/list', {'threadId': thread_id, 'serverName': 'protoorigin_qa'})
                server = next(value for value in status['data'] if value['name'] == 'protoorigin_qa')
                assert server['runtimeStatus'] == 'connected', server['runtimeStatus']
                assert server['serverInfo']['name'] == 'protoorigin'
                tools = {tool['name'] for tool in server['tools'].values()}
                assert tools == set(enabled_tools), tools
                def tool(name, args):
                    response = request('mcpServer/tool/call', {'threadId': thread_id, 'server': 'protoorigin_qa', 'tool': name, 'arguments': args})
                    body = json.loads(next(content['text'] for content in response['content'] if content['type'] == 'text'))
                    return response, body
                listed, inventory = tool('list_authorized_items', {})
                assert not listed.get('isError')
                assert len(inventory['items']) == 1
                if demand:
                    assert inventory["mode"] == "on_demand"
                    args = {"item_ref": inventory["items"][0]["item_ref"], "field_ids": ["service"]}
                    call, first = tool("read_fields", args)
                    assert not call.get("isError") and first["status"] == "pending"
                    approval = {"approval_id": first["approval_id"]}
                    print(json.dumps(approval), flush=True)
                    assert sys.stdin.readline().strip() == "approved"
                    _, state = tool("get_approval_status", approval)
                    assert state["status"] == "approved"
                    call, actual = tool("read_fields", {**args, **approval})
                    assert not call.get("isError") and actual["fields"]["service"]["value"] == "synthetic-api"
                    call, used = tool("read_fields", {**args, **approval})
                    assert call["isError"] and used["error"] == "APPROVAL_USED"
                    # 在同一授权窗口内由新任务重新连接，不复用之前的申请编号。
                    thread = request("thread/start", {"cwd": str(workspace), "approvalPolicy": "never",
                                                     "sandbox": "read-only", "ephemeral": True})
                    thread_id = thread["thread"]["id"]
                    call, reused = tool("read_fields", args)
                    assert not call.get("isError") and reused["fields"]["service"]["value"] == "synthetic-api"
                    print('{"phase":"reused"}', flush=True)
                    # 其他工具的限时授权不能代替导入清单的单次桌面批准。
                    batch = {"files": json.loads(sys.stdin.readline())}
                    outside = {**batch["files"][0], "path": str(workspace / 'outside.txt')}
                    call, error = tool("import_local_files", {"files": [outside]})
                    assert call["isError"] and error["error"] == "INACCESSIBLE"
                    assert json.dumps(outside["path"])[1:-1] not in json.dumps(error)
                    call, pending = tool("import_local_files", batch)
                    assert not call.get("isError") and pending["status"] == "pending"
                    approval = {"approval_id": pending["approval_id"]}
                    print(json.dumps(approval), flush=True)
                    assert sys.stdin.readline().strip() == "approved"
                    call, receipt = tool("import_local_files", {**batch, **approval})
                    assert not call.get("isError")
                    note, cert = receipt["results"]
                    assert receipt == {"results": [{"status": "imported", "item_ref": item["item_ref"]} for item in (note, cert)]}
                    for text in ["设备 A\n保留原件", None]:
                        call, updated = tool("update_item_metadata", {"item_ref": note["item_ref"], "notes": text})
                        assert not call.get("isError") and updated == {"ok": True, "item_ref": note["item_ref"]}
                    call, error = tool("update_item_metadata", {"item_ref": cert["item_ref"], "notes": None})
                    assert call["isError"] and error["error"] == "INACCESSIBLE"
                    print(json.dumps(receipt["results"]), flush=True)
                    return
                assert inventory['items'][0]['field_ids'] == ['token']
                assert 'name' not in inventory['items'][0]
                args = {'item_ref': inventory['items'][0]['item_ref'], 'field_ids': ['token']}
                read, body = tool('read_fields', args)
                assert not read.get('isError')
                assert body['fields'] == {'token': {'present': True, 'value': 'PROTOORIGIN-QA-NO-EXTERNAL-AUTHORITY'}}
                denied, body = tool('read_fields', {**args, 'field_ids': ['token', 'notes']})
                assert denied['isError'] and body['error'] == 'INACCESSIBLE'
                print(json.dumps({'phase': 'read', 'host': version, 'pid': process.pid, 'tools': sorted(tools), 'received_field_ids': ['token'], 'server_info': server['serverInfo'], 'runtime_status': server['runtimeStatus'], 'model_turns': 0}), flush=True)
                assert sys.stdin.readline().strip() == 'locked'
                denied, body = tool('read_fields', args)
                assert denied['isError'] and body['error'] == 'VAULT_LOCKED'
                print('{"phase":"locked","error":"VAULT_LOCKED"}', flush=True)
                assert sys.stdin.readline().strip() == 'revoked'
                denied, body = tool('read_fields', args)
                assert denied['isError'] and body['error'] == 'AUTH_REVOKED'
                print('{"phase":"revoked","error":"AUTH_REVOKED"}', flush=True)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                error_log.seek(0)
                errors = error_log.read()
                if not demand:
                    assert os.environ['PROTOORIGIN_MCP_TOKEN'] not in errors, 'Codex diagnostic log leaked authorization token'


if __name__ == '__main__':
    main()
