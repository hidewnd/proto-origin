"""同一组真实事务/HTTP 用例；外库须为独占测试库。

默认临时 SQLite。外库设置 PROTOORIGIN_TEST_DATABASE=1 和正常 DB env；
用例会清空所指向库中的中继 documents，禁止连接生产。
"""
import base64
import concurrent.futures
import hashlib
import json
import os
import secrets
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

from nacl.public import PrivateKey, SealedBox
from nacl.signing import SigningKey

from relay.server import Relay, handler, reset
from relay.storage import Store
from http.server import ThreadingHTTPServer


def uid():
    return str(uuid.uuid4())


def b64(raw):
    return base64.urlsafe_b64encode(bytes(raw)).decode().rstrip('=')


class Device:
    def __init__(self):
        self.id, self.token = uid(), secrets.token_urlsafe(48)
        self.sign, self.box = SigningKey.generate(), PrivateKey.generate()
        self.sign_pk, self.box_pk = b64(self.sign.verify_key), b64(self.box.public_key)
        self.fingerprint = hashlib.sha256(b'protoorigin-device-v1\0' + bytes(self.sign.verify_key) + bytes(self.box.public_key)).hexdigest()

    def headers(self):
        return {'X-Device-ID': self.id, 'Authorization': 'Bearer ' + self.token}

    def proof(self, verb, op):
        message = f'protoorigin-pair-v1\n{verb}\n{self.id}\n{op}'
        if verb == 'start':
            message += '\n' + self.box_pk
        return b64(self.sign.sign(message.encode()).signature)


class ProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='protoorigin-relay-')
        cls.previous_path = os.environ.get('PROTOORIGIN_SQLITE_PATH')
        if os.environ.get('PROTOORIGIN_DB_DRIVER', 'sqlite') != 'sqlite':
            if os.environ.get('PROTOORIGIN_TEST_DATABASE') != '1':
                raise RuntimeError('external database tests require PROTOORIGIN_TEST_DATABASE=1; never use production')
        else:
            os.environ['PROTOORIGIN_SQLITE_PATH'] = cls.temp.name + '/relay.sqlite'
        cls.store = Store()

    @classmethod
    def tearDownClass(cls):
        if cls.previous_path is None:
            os.environ.pop('PROTOORIGIN_SQLITE_PATH', None)
        else:
            os.environ['PROTOORIGIN_SQLITE_PATH'] = cls.previous_path
        cls.temp.cleanup()

    def setUp(self):
        self.store.run(lambda d: [d.clear(k) for k in ('meta', 'device', 'pairing', 'operation', 'record', 'change')])
        self.now = [1800000000]
        self.bootstrap = secrets.token_urlsafe(48)
        self.relay = Relay(self.store, self.bootstrap, clock=lambda: self.now[0])
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), handler(self.relay))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = 'http://127.0.0.1:' + str(self.server.server_port)
        self.a, self.vault = Device(), uid()
        self.binding = {'op': uid(), 'vault': self.vault, 'device_id': self.a.id, 'label': 'device-a', 'sign_pk': self.a.sign_pk, 'box_pk': self.a.box_pk}
        self.bootstrap_headers = {**self.a.headers(), 'X-ProtoOrigin-Bootstrap': self.bootstrap}
        self.bound = self.call('POST', '/bindings', self.binding, headers=self.bootstrap_headers)
        self.epoch = self.bound['epoch']

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def call(self, method, path, body=None, device=None, headers=None, status=200):
        request = urllib.request.Request(self.url + '/v1' + path, data=json.dumps(body).encode() if body is not None else None, headers={'Content-Type': 'application/json', **(device.headers() if device else {}), **(headers or {})}, method=method)
        try:
            response = urllib.request.urlopen(request, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            result = json.load(response)
            self.assertEqual(response.status, status, result)
            return result

    def start(self, device=None):
        device = device or Device()
        op = uid()
        body = {'op': op, 'id': device.id, 'label': 'device-b', 'sign_pk': device.sign_pk, 'box_pk': device.box_pk, 'proof': device.proof('start', op)}
        result = self.call('POST', '/pairings', body)
        return device, body, result

    def decision(self, device, approve=True):
        body = {'op': uid(), 'approve': approve, 'fingerprint': device.fingerprint if approve else ''}
        if approve:
            sealed = b64(SealedBox(device.box.public_key).encrypt(json.dumps({'material': {'opaque': 'encrypted-test-material'}, 'token': device.token, 'device_id': device.id}).encode()))
            packet = {'id': device.id, 'vault': self.vault, 'epoch': self.epoch, 'origin': self.url, 'recipient_sign_pk': device.sign_pk, 'recipient_box_pk': device.box_pk, 'approver_sign_pk': self.a.sign_pk, 'approver_box_pk': self.a.box_pk, 'sealed': sealed}
            raw = json.dumps(packet).encode()
            body.update(packet=b64(raw), signature=b64(self.a.sign.sign(b'protoorigin-delivery-v1\0' + raw).signature), verifier=hashlib.sha256(device.token.encode()).hexdigest())
        return body

    def claim(self, device, op=None, status=200):
        op = op or uid()
        return self.call('POST', '/pairings/' + device.id + '/claim', {'op': op, 'proof': device.proof('claim', op)}, status=status)

    def change(self, record=None, base=0, body='opaque-ciphertext', device=None, op=None, status=200):
        payload = {'op': op or uid(), 'vault': self.vault, 'epoch': self.epoch, 'id': record or uid(), 'base': base, 'body': body}
        return self.call('POST', '/changes', payload, device=device or self.a, status=status), payload

    def test_binding_replay_and_changed_input(self):
        self.assertEqual(self.bound, self.call('POST', '/bindings', self.binding, headers=self.bootstrap_headers))
        changed = {**self.binding, 'label': 'different'}
        self.assertEqual(self.call('POST', '/bindings', changed, headers=self.bootstrap_headers, status=409)['error'], 'OP_REUSED')
        attacker = Device()
        self.call('POST', '/bindings', self.binding, headers={**attacker.headers(), 'X-Device-ID': self.a.id}, status=401)
        self.assertTrue(self.call('GET', '/health')['ready'])

    def test_sync_replay_conflict_and_restart(self):
        record = uid()
        result, payload = self.change(record)
        self.assertEqual(result, {'version': 1, 'seq': 1})
        self.assertEqual(result, self.call('POST', '/changes', payload, device=self.a))
        self.call('POST', '/changes', {**payload, 'body': 'changed-input'}, device=self.a, status=409)
        stale, stale_payload = self.change(record, body='another', status=409)
        self.assertEqual(stale['error'], 'STALE_BASE')
        self.assertEqual(stale['remote']['body'], 'opaque-ciphertext')
        self.change(record, base=1, body='opaque-trash-marker')
        self.assertEqual(stale, self.call('POST', '/changes', stale_payload, device=self.a, status=409))
        self.relay = Relay(self.store, self.bootstrap, clock=lambda: self.now[0])
        restored = self.relay.request('GET', '/v1/changes', self.a.headers())
        self.assertEqual(restored[0], 200)
        self.assertEqual([v['version'] for v in restored[1]['changes']], [1, 2])
        self.call('GET', '/changes?cursor=' + uid() + ':0', device=self.a, status=409)

    def test_pairing_sealed_delivery_and_revocation(self):
        b, start, created = self.start()
        self.assertEqual(created, self.call('POST', '/pairings', start))
        self.assertEqual(self.claim(b), {'status': 'pending'})
        pending = self.call('GET', '/pairings', device=self.a)
        self.assertEqual(pending[0]['id'], b.id)
        decision = self.decision(b)
        self.call('POST', '/pairings/' + b.id + '/decision', {**decision, 'fingerprint': '0' * 64}, device=self.a, status=409)
        approved = self.call('POST', '/pairings/' + b.id + '/decision', decision, device=self.a)
        self.assertEqual(approved, self.call('POST', '/pairings/' + b.id + '/decision', decision, device=self.a))
        claim_op = uid()
        delivered = self.claim(b, claim_op)
        self.assertEqual(delivered, self.claim(b, claim_op))
        self.claim(b, status=409)
        packet = json.loads(base64.urlsafe_b64decode(delivered['packet'] + '=' * (-len(delivered['packet']) % 4)))
        sealed = base64.urlsafe_b64decode(packet['sealed'] + '=' * (-len(packet['sealed']) % 4))
        self.assertEqual(json.loads(SealedBox(b.box).decrypt(sealed))['token'], b.token)
        self.change(device=b)
        revoke = {'op': uid()}
        self.call('DELETE', '/devices/' + b.id, revoke, device=self.a)
        self.call('DELETE', '/devices/' + b.id, revoke, device=self.a)
        self.call('GET', '/changes', device=b, status=403)
        self.claim(b, claim_op, status=403)
        devices = self.call('GET', '/devices', device=self.a)
        self.assertTrue(next(d for d in devices if d['id'] == b.id)['revoked'])

    def test_pairing_proof_reject_cancel_expiry_and_approver_revocation(self):
        b, _, _ = self.start()
        op = uid()
        bad = Device()
        self.call('POST', '/pairings/' + b.id + '/claim', {'op': op, 'proof': bad.proof('claim', op)}, status=401)
        self.call('POST', '/pairings/' + b.id + '/decision', self.decision(b, False), device=self.a)
        self.assertEqual(self.claim(b), {'status': 'rejected'})
        c, _, _ = self.start()
        op = uid()
        cancel = {'op': op, 'proof': c.proof('cancel', op)}
        self.call('DELETE', '/pairings/' + c.id, cancel)
        self.call('DELETE', '/pairings/' + c.id, cancel)
        self.call('DELETE', '/pairings/' + c.id, {**cancel, 'unexpected': True}, status=409)
        self.claim(c, status=410)
        expired, _, _ = self.start()
        self.now[0] += 600
        self.claim(expired, status=410)
        d, _, _ = self.start()
        self.call('POST', '/pairings/' + d.id + '/decision', self.decision(d), device=self.a)
        self.call('DELETE', '/devices/' + self.a.id, {'op': uid()}, device=self.a)
        self.claim(d, status=403)

    def test_pagination_fixed_highwater_and_concurrent_write(self):
        for _ in range(101):
            self.change()
        first = self.call('GET', '/changes', device=self.a)
        self.assertEqual(len(first['changes']), 100)
        self.assertTrue(first['more'])
        self.change()
        last = self.call('GET', f"/changes?cursor={first['cursor']}&until={first['high_water']}", device=self.a)
        self.assertEqual(len(last['changes']), 1)
        self.assertFalse(last['more'])
        record = uid()
        def push(_):
            payload = {'op': uid(), 'vault': self.vault, 'epoch': self.epoch, 'id': record, 'base': 0, 'body': 'opaque'}
            return self.relay.request('POST', '/v1/changes', self.a.headers(), payload)[0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as workers:
            statuses = list(workers.map(push, range(4)))
        self.assertEqual(sorted(statuses), [200, 409, 409, 409])

    def test_reset_retains_ciphertext_invalidates_auth_and_cursors(self):
        self.change()
        old_epoch = self.epoch
        secret = secrets.token_urlsafe(48)
        result = reset(self.store, secret)
        self.assertEqual(result['vault'], self.vault)
        self.assertNotEqual(result['epoch'], old_epoch)
        self.call('GET', '/changes', device=self.a, status=401)
        self.assertFalse(self.call('GET', '/health')['bound'])
        self.call('POST', '/bindings', self.binding, headers=self.bootstrap_headers, status=401)
        wrong = {**self.binding, 'vault': uid()}
        new_headers = {**self.a.headers(), 'X-ProtoOrigin-Bootstrap': secret}
        self.call('POST', '/bindings', wrong, headers=new_headers, status=409)
        rebound = self.call('POST', '/bindings', self.binding, headers=new_headers)
        self.assertTrue(rebound['reconcile'])
        self.call('GET', '/changes?cursor=' + old_epoch + ':0', device=self.a, status=409)
        self.assertEqual(len(self.call('GET', '/changes', device=self.a)['changes']), 1)

    def test_transaction_rollback_and_health_failure(self):
        before = self.store.run(lambda d: d.get('meta', 'state'))
        def rollback(d):
            meta = d.get('meta', 'state')
            meta['seq'] = 999
            d.put('meta', 'state', meta)
            d.put('record', uid(), {'body': 'must-roll-back'})
            raise RuntimeError('injected failure')
        with self.assertRaises(RuntimeError):
            self.store.run(rollback)
        self.assertEqual(before, self.store.run(lambda d: d.get('meta', 'state')))
        original_run = self.store.run
        self.store.run = lambda _: (_ for _ in ()).throw(AssertionError('health must not acquire transaction lock'))
        try:
            self.assertEqual(self.relay.request('GET', '/v1/health')[0], 200)
        finally:
            self.store.run = original_run
        original = self.store.health
        self.store.health = lambda: (_ for _ in ()).throw(ConnectionError('secret-must-not-leak'))
        try:
            self.assertEqual(self.relay.request('GET', '/v1/health'), (503, {'error': 'DATABASE_UNAVAILABLE'}))
        finally:
            self.store.health = original

    def test_sqlite_read_during_uncommitted_write(self):
        if self.store.driver != 'sqlite':
            self.skipTest('SQLite WAL snapshot')
        with self.store.connection() as writer:
            writer.execute('BEGIN IMMEDIATE')
            writer.execute("DELETE FROM documents WHERE kind='device'")
            self.assertEqual(self.call('GET', '/devices', device=self.a)[0]['id'], self.a.id)

    def test_standalone_bootstrap_is_private_and_only_created_for_a_new_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / 'relay.sqlite'
            with patch.dict(os.environ, PROTOORIGIN_DB_DRIVER='sqlite', PROTOORIGIN_SQLITE_PATH=str(database)):
                store = Store()
                relay = Relay(store)
                path = Path(str(database) + '.bootstrap')
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                headers = {**self.a.headers(), 'X-ProtoOrigin-Bootstrap': path.read_text().strip()}
                status, bound = relay.request('POST', '/v1/bindings', headers, self.binding)
                self.assertEqual(status, 200)
                path.unlink()
                status, health = Relay(Store()).request('GET', '/health')
                self.assertEqual((status, health['bound'], health['epoch']), (200, True, bound['epoch']))
                self.assertFalse(path.exists())

    def test_sqlite_snapshot_restore_requires_reset(self):
        if self.store.driver != 'sqlite':
            self.skipTest('native service database backup/restore checked by deployment harness')
        self.change()
        backup = self.temp.name + '/snapshot.sqlite'
        with sqlite3.connect(self.store.path) as source, sqlite3.connect(backup) as destination:
            source.backup(destination)
        record = uid()
        self.change(record)
        with sqlite3.connect(backup) as source, sqlite3.connect(self.store.path) as destination:
            source.backup(destination)
        reset(self.store, secrets.token_urlsafe(48))
        self.call('GET', '/changes', device=self.a, status=401)
        self.assertEqual(self.store.run(lambda d: len(d.all('change'))), 1)


if __name__ == '__main__':
    unittest.main()
