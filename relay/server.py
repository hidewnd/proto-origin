"""HTTP protocol and administration. Reverse proxy must supply HTTPS."""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .storage import Store


class ProtocolError(Exception):
    def __init__(self, status, code, **details):
        self.status, self.body = status, {'error': code, **details}


def fail(status, code, **details):
    raise ProtocolError(status, code, **details)


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def text(value, name, limit=256):
    if not isinstance(value, str) or not value or len(value) > limit:
        fail(400, 'INVALID_' + name.upper())
    return value


def identifier(value, name):
    text(value, name, 36)
    try:
        if str(uuid.UUID(value)) != value:
            fail(400, 'INVALID_' + name.upper())
    except ValueError:
        fail(400, 'INVALID_' + name.upper())
    return value


def binary(value, name, size=None, limit=1048576):
    text(value, name, limit * 2)
    if not re.fullmatch('[A-Za-z0-9_-]+', value):
        fail(400, 'INVALID_' + name.upper())
    try:
        raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    except ValueError:
        fail(400, 'INVALID_' + name.upper())
    if len(raw) > limit or (size is not None and len(raw) != size):
        fail(400, 'INVALID_' + name.upper())
    if base64.urlsafe_b64encode(raw).decode().rstrip('=') != value:
        fail(400, 'INVALID_' + name.upper())
    return raw


def fingerprint(sign_pk, box_pk):
    return hashlib.sha256(b'protoorigin-device-v1\0' + binary(sign_pk, 'sign_pk', 32) + binary(box_pk, 'box_pk', 32)).hexdigest()


def verify(key, signature, message):
    try:
        VerifyKey(binary(key, 'sign_pk', 32)).verify(message, binary(signature, 'signature', 64))
    except BadSignatureError:
        fail(401, 'PROOF_INVALID')


def write_bootstrap(path):
    secret = secrets.token_urlsafe(48)
    # 凭据仅对文件所有者可读，落盘后才允许数据库接纳它。
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(secret + '\n')
        out.flush()
        os.fsync(out.fileno())
    return secret


class Relay:
    def __init__(self, store, bootstrap=None, clock=time.time):
        self.store, self.clock = store, clock
        if bootstrap is None and store.driver != 'sqlite':
            raise ValueError('PROTOORIGIN_BOOTSTRAP_FILE is required')
        if bootstrap is not None and len(bootstrap) < 32:
            raise ValueError('bootstrap secret must contain at least 32 characters')
        def initialize(d):
            if d.get('meta', 'state') is None:
                # 只在新 SQLite 库的初始化事务中创建文件。重启或恢复旧库时沿用原绑定。
                secret = bootstrap
                if secret is None:
                    secret = write_bootstrap(store.path + '.bootstrap')
                d.put('meta', 'state', {'epoch': str(uuid.uuid4()), 'vault': None, 'bound': False, 'seq': 0, 'bootstrap': digest(secret)})
        store.run(initialize)

    def request(self, method, target, headers=None, body=None):
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        body = {} if body is None else body
        try:
            if not isinstance(body, dict):
                fail(400, 'INVALID_JSON')
            url = urlsplit(target)
            path = url.path
            if path in ('/health', '/v1/health') and method == 'GET':
                try:
                    m = self.store.health()
                    return 200, {'ready': True, 'protocol': 1, 'bound': m['bound'], 'epoch': m['epoch']}
                except Exception:
                    return 503, {'error': 'DATABASE_UNAVAILABLE'}
            if not path.startswith('/v1/'):
                fail(404, 'NOT_FOUND')
            query = parse_qs(url.query, keep_blank_values=True)
            return self.store.run(lambda d: self.dispatch(d, method, path[3:], query, headers, body), write=method != 'GET')
        except ProtocolError as error:
            return error.status, error.body

    def auth(self, d, headers):
        device_id = headers.get('x-device-id', '')
        value = headers.get('authorization', '')
        if not value.startswith('Bearer ') or not device_id:
            fail(401, 'AUTH_INVALID')
        device = d.get('device', device_id)
        if device is None or not hmac.compare_digest(device['verifier'], digest(value[7:])):
            fail(401, 'AUTH_INVALID')
        if device['revoked']:
            fail(403, 'DEVICE_REVOKED')
        return device

    def remembered(self, d, action, subject, b):
        op = identifier(b.get('op'), 'op')
        key = digest(action + '\n' + subject + '\n' + op)
        existing = d.get('operation', key)
        payload = digest(canonical(b))
        if existing:
            if existing['digest'] != payload:
                fail(409, 'OP_REUSED')
            return key, payload, (existing['status'], existing['response'])
        return key, payload, None

    def remember(self, d, key, payload, response, status=200):
        d.put('operation', key, {'digest': payload, 'status': status, 'response': response})
        return status, response

    def dispatch(self, d, method, path, query, h, b):
        meta = d.get('meta', 'state')
        now = int(self.clock())
        action = method + ' ' + path
        if path == '/bindings' and method == 'POST':
            vault = identifier(b.get('vault'), 'vault')
            device_id = identifier(b.get('device_id'), 'device_id')
            if h.get('x-device-id') != device_id:
                fail(401, 'AUTH_INVALID')
            auth = h.get('authorization', '')
            if not auth.startswith('Bearer ') or len(auth[7:]) < 32 or len(auth) > 1024 or not auth[7:].isascii():
                fail(401, 'AUTH_INVALID')
            fingerprint(b.get('sign_pk'), b.get('box_pk'))
            text(b.get('label'), 'label', 128)
            if meta['bound']:
                device = self.auth(d, h)
                key, payload, previous = self.remembered(d, action, device['id'], b)
                if previous:
                    return previous
                fail(409, 'ALREADY_BOUND')
            if not hmac.compare_digest(meta['bootstrap'], digest(h.get('x-protoorigin-bootstrap', ''))):
                fail(401, 'BOOTSTRAP_INVALID')
            if meta['vault'] is not None and meta['vault'] != vault:
                fail(409, 'VAULT_MISMATCH')
            key, payload, previous = self.remembered(d, action, device_id, b)
            d.put('device', device_id, {'id': device_id, 'label': b['label'], 'sign_pk': b['sign_pk'], 'box_pk': b['box_pk'], 'fingerprint': fingerprint(b['sign_pk'], b['box_pk']), 'verifier': digest(auth[7:]), 'revoked': False})
            meta.update(bound=True, vault=vault, bootstrap='')
            d.put('meta', 'state', meta)
            return self.remember(d, key, payload, {'epoch': meta['epoch'], 'vault': vault, 'reconcile': meta['seq'] > 0})

        if path == '/pairings' and method == 'POST':
            if not meta['bound']:
                fail(409, 'NOT_BOUND')
            pairing_id = identifier(b.get('id'), 'id')
            op = identifier(b.get('op'), 'op')
            fingerprint(b.get('sign_pk'), b.get('box_pk'))
            text(b.get('label'), 'label', 128)
            verify(b['sign_pk'], b.get('proof'), f"protoorigin-pair-v1\nstart\n{pairing_id}\n{op}\n{b['box_pk']}".encode('ascii'))
            key, payload, previous = self.remembered(d, action, b['sign_pk'], b)
            if previous:
                pairing = d.get('pairing', pairing_id)
                if now >= pairing['expires_at']:
                    fail(410, 'PAIRING_EXPIRED')
                return previous
            if d.get('pairing', pairing_id) or d.get('device', pairing_id):
                fail(409, 'ID_EXISTS')
            pairing = {k: b[k] for k in ('id', 'label', 'sign_pk', 'box_pk')}
            pairing.update(status='pending', expires_at=now + 600, epoch=meta['epoch'], vault=meta['vault'])
            d.put('pairing', pairing_id, pairing)
            return self.remember(d, key, payload, {k: pairing[k] for k in ('id', 'expires_at', 'epoch', 'vault')})

        match = re.fullmatch('/pairings/([^/]+)(/claim|/decision)?', path)
        if match and ((method == 'POST' and match[2]) or (method == 'DELETE' and match[2] is None)):
            pairing = d.get('pairing', match[1])
            if pairing is None:
                fail(404, 'PAIRING_NOT_FOUND')
            suffix = match[2]
            if suffix == '/decision':
                actor = self.auth(d, h)
                subject = actor['id']
            else:
                op = identifier(b.get('op'), 'op')
                verb = 'claim' if suffix else 'cancel'
                verify(pairing['sign_pk'], b.get('proof'), f"protoorigin-pair-v1\n{verb}\n{pairing['id']}\n{op}".encode('ascii'))
                subject = pairing['sign_pk']
            if now >= pairing['expires_at'] or pairing['epoch'] != meta['epoch']:
                fail(410, 'PAIRING_EXPIRED')
            if pairing['status'] == 'cancelled' and method != 'DELETE':
                fail(410, 'PAIRING_CANCELLED')
            # 每次领取都重新验证批准者与领取者状态，旧回执不绕过撤销。
            if suffix == '/claim' and pairing.get('approver'):
                approver = d.get('device', pairing['approver'])
                recipient = d.get('device', pairing['id'])
                if not approver or approver['revoked'] or (recipient and recipient['revoked']):
                    fail(403, 'DEVICE_REVOKED')
            key, payload, previous = self.remembered(d, action, subject, b)
            if previous:
                return previous
            if method == 'DELETE':
                if pairing['status'] == 'claimed':
                    fail(409, 'ALREADY_CLAIMED')
                pairing['status'] = 'cancelled'
                for field in ('packet', 'signature', 'verifier'):
                    pairing.pop(field, None)
                response = {'status': 'cancelled'}
            elif suffix == '/decision':
                if pairing['status'] != 'pending':
                    fail(409, 'ALREADY_DECIDED')
                if not isinstance(b.get('approve'), bool):
                    fail(400, 'INVALID_APPROVE')
                if b['approve']:
                    if b.get('fingerprint') != fingerprint(pairing['sign_pk'], pairing['box_pk']):
                        fail(409, 'FINGERPRINT_MISMATCH')
                    packet_raw = binary(b.get('packet'), 'packet')
                    verify(actor['sign_pk'], b.get('signature'), b'protoorigin-delivery-v1\0' + packet_raw)
                    try:
                        packet = json.loads(packet_raw)
                    except (ValueError, UnicodeDecodeError):
                        fail(400, 'INVALID_PACKET')
                    if not isinstance(packet, dict):
                        fail(400, 'INVALID_PACKET')
                    expected = {'id': pairing['id'], 'vault': meta['vault'], 'epoch': meta['epoch'], 'recipient_sign_pk': pairing['sign_pk'], 'recipient_box_pk': pairing['box_pk'], 'approver_sign_pk': actor['sign_pk'], 'approver_box_pk': actor['box_pk']}
                    if any(packet.get(k) != v for k, v in expected.items()):
                        fail(409, 'PACKET_MISMATCH')
                    text(packet.get('origin'), 'origin', 2048)
                    binary(packet.get('sealed'), 'sealed')
                    if not isinstance(b.get('verifier'), str) or not re.fullmatch('[0-9a-f]{64}', b['verifier']):
                        fail(400, 'INVALID_VERIFIER')
                    pairing.update(status='approved', packet=b['packet'], signature=b['signature'], verifier=b['verifier'], approver=actor['id'], approver_sign_pk=actor['sign_pk'], approver_box_pk=actor['box_pk'])
                else:
                    pairing['status'] = 'rejected'
                response = {'status': pairing['status']}
            elif pairing['status'] == 'pending':
                return 200, {'status': 'pending'}
            elif pairing['status'] == 'rejected':
                response = {'status': 'rejected'}
            elif pairing['status'] == 'claimed':
                fail(409, 'ALREADY_CLAIMED')
            else:
                pairing['status'] = 'claimed'
                device = {k: pairing[k] for k in ('id', 'label', 'sign_pk', 'box_pk', 'verifier')}
                device.update(revoked=False, fingerprint=fingerprint(device['sign_pk'], device['box_pk']))
                d.put('device', device['id'], device)
                response = {k: pairing[k] for k in ('packet', 'signature', 'approver_sign_pk', 'approver_box_pk')}
                response['status'] = 'approved'
            d.put('pairing', pairing['id'], pairing)
            return self.remember(d, key, payload, response)

        actor = self.auth(d, h)
        if path == '/pairings' and method == 'GET':
            return 200, [{k: p[k] for k in ('id', 'label', 'sign_pk', 'box_pk', 'expires_at', 'epoch', 'vault')} for p in d.all('pairing') if p['status'] == 'pending' and now < p['expires_at'] and p['epoch'] == meta['epoch']]
        if path == '/devices' and method == 'GET':
            return 200, [{k: p[k] for k in ('id', 'label', 'fingerprint', 'revoked')} for p in d.all('device')]
        if re.fullmatch('/devices/[^/]+', path) and method == 'DELETE':
            key, payload, previous = self.remembered(d, action, actor['id'], b)
            if previous:
                return previous
            device = d.get('device', path.split('/')[-1])
            if device is None:
                fail(404, 'DEVICE_NOT_FOUND')
            device['revoked'] = True
            d.put('device', device['id'], device)
            return self.remember(d, key, payload, {'revoked': True})
        if path == '/changes' and method == 'POST':
            identifier(b.get('vault'), 'vault')
            identifier(b.get('epoch'), 'epoch')
            if b['vault'] != meta['vault']:
                fail(409, 'VAULT_MISMATCH')
            if b['epoch'] != meta['epoch']:
                fail(409, 'CURSOR_INVALID')
            record_id = identifier(b.get('id'), 'id')
            if not isinstance(b.get('base'), int) or isinstance(b['base'], bool) or b['base'] < 0:
                fail(400, 'INVALID_BASE')
            text(b.get('body'), 'body', 1048576)
            key, payload, previous = self.remembered(d, action, actor['id'], b)
            if previous:
                return previous
            current = d.get('record', record_id)
            if b['base'] != (current['version'] if current else 0):
                remote = current or {'id': record_id, 'version': 0, 'body': None, 'source': None}
                # 失败回执也持久化，避免重试因后续状态改变而变为不同结果。
                return self.remember(d, key, payload, {'error': 'STALE_BASE', 'remote': remote}, 409)
            record = {'id': record_id, 'version': b['base'] + 1, 'body': b['body'], 'source': actor['id']}
            meta['seq'] += 1
            d.put('record', record_id, record)
            d.put('change', str(meta['seq']), {'seq': meta['seq'], **record})
            d.put('meta', 'state', meta)
            return self.remember(d, key, payload, {'version': record['version'], 'seq': meta['seq']})
        if path == '/changes' and method == 'GET':
            cursor = query.get('cursor', [''])[0]
            seq = 0
            if cursor:
                parts = cursor.rsplit(':', 1)
                if len(parts) != 2 or parts[0] != meta['epoch'] or not parts[1].isdigit():
                    fail(409, 'CURSOR_INVALID')
                seq = int(parts[1])
                if seq > meta['seq']:
                    fail(409, 'CURSOR_INVALID')
            until = query.get('until', [str(meta['seq'])])[0]
            if not until.isdigit() or int(until) > meta['seq'] or int(until) < seq:
                fail(400, 'INVALID_UNTIL')
            high_water = int(until)
            # 固定 high_water 隔离分页期间的新写入，客户端可完成一致的全量对账。
            end = min(seq + 100, high_water)
            changes = []
            for index in range(seq + 1, end + 1):
                row = d.get('change', str(index))
                if row is None:
                    fail(503, 'CHANGE_LOG_INCOMPLETE')
                changes.append({k: row[k] for k in ('id', 'version', 'body', 'source')})
            return 200, {'changes': changes, 'cursor': f"{meta['epoch']}:{end}", 'more': end < high_water, 'high_water': high_water}
        fail(404, 'NOT_FOUND')


def reset(store, new_bootstrap):
    def transaction(d):
        m = d.get('meta', 'state')
        if m is None:
            raise ValueError('relay database not initialized')
        for kind in ('device', 'pairing', 'operation'):
            d.clear(kind)
        m.update(epoch=str(uuid.uuid4()), bound=False, bootstrap=digest(new_bootstrap))
        d.put('meta', 'state', m)
        return {'vault': m['vault'], 'epoch': m['epoch'], 'retained_changes': m['seq']}
    return store.run(transaction)


def handler(relay):
    class Handler(BaseHTTPRequestHandler):
        server_version = 'ProtoOrigin/1'
        timeout = 30
        def log_message(self, fmt, *args):
            # 不输出 URL、认证头、配对资料、正文或外部数据库异常内容。
            pass

        def handle_request(self):
            status = 500
            result = {'error': 'INTERNAL_ERROR'}
            try:
                size = self.headers.get('Content-Length', '0')
                if not size.isdigit() or int(size) > 2 * 1048576 or self.headers.get('Transfer-Encoding'):
                    fail(413, 'REQUEST_TOO_LARGE')
                raw = self.rfile.read(int(size))
                try:
                    body = json.loads(raw) if raw else {}
                except (ValueError, UnicodeDecodeError):
                    fail(400, 'INVALID_JSON')
                status, result = relay.request(self.command, self.path, dict(self.headers.items()), body)
            except ProtocolError as error:
                status, result = error.status, error.body
            except Exception as error:
                print(json.dumps({'event': 'request_failed', 'category': type(error).__name__}), file=sys.stderr, flush=True)
                status, result = 503, {'error': 'DATABASE_UNAVAILABLE'}
            encoded = json.dumps(result, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(encoded)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(encoded)
            self.close_connection = True
        do_GET = do_POST = do_DELETE = handle_request
    return Handler


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    serve = sub.add_parser('serve')
    serve.add_argument('--host', default='0.0.0.0')
    serve.add_argument('--port', type=int, default=8080)
    admin = sub.add_parser('reset')
    admin.add_argument('--bootstrap-out', required=True)
    args = parser.parse_args()
    try:
        store = Store()
        if args.command == 'reset':
            secret = write_bootstrap(args.bootstrap_out)
            try:
                result = reset(store, secret)
            except BaseException:
                Path(args.bootstrap_out).unlink()
                raise
            print(json.dumps(result))
            return
        secret_path = os.environ.get('PROTOORIGIN_BOOTSTRAP_FILE')
        bootstrap = Path(secret_path).read_text(encoding='utf-8').strip() if secret_path is not None else None
        relay = Relay(store, bootstrap)
        server = ThreadingHTTPServer((args.host, args.port), handler(relay))
        print(json.dumps({'event': 'ready', 'driver': store.driver, 'port': args.port}), flush=True)
        server.serve_forever()
    except Exception as error:
        # 驱动异常可能含密码，错误类别和配置检查项足够定位启动阶段。
        safe_messages = {'unsupported database driver', 'PROTOORIGIN_DB_URL_FILE is required', 'empty database connection secret', 'MongoDB requires an initialized replica set', 'MySQL URI requires database name', 'bootstrap secret must contain at least 32 characters', 'PROTOORIGIN_BOOTSTRAP_FILE is required', 'relay database not initialized'}
        safe = str(error) if str(error) in safe_messages else type(error).__name__
        print(json.dumps({'event': 'startup_failed', 'driver': os.environ.get('PROTOORIGIN_DB_DRIVER', 'sqlite'), 'category': safe, 'check': 'database driver, secret file, connectivity and schema privileges'}), file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
