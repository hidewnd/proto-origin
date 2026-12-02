#!/usr/bin/env python3
"""Compose 示例的初始化、停写快照和独立实例恢复；不输出秘密。"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--runtime', type=Path, required=True)
parser.add_argument('--project', required=True)
sub = parser.add_subparsers(dest='command', required=True)
init = sub.add_parser('init')
init.add_argument('--backend', choices=['sqlite', 'pgsql', 'mysql', 'mongodb'], default='sqlite')
init.add_argument('--port', type=int, default=8743)
for name in ['backup', 'restore']:
    sub.add_parser(name).add_argument('snapshot', type=Path)
sub.add_parser('up')
args = parser.parse_args()
if not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', args.project):
    parser.error('project must be a lowercase Docker Compose project name')
root = Path(__file__).resolve().parent
runtime = args.runtime.resolve()
os.umask(0o077)
if args.command == 'init':
    if not 1 <= args.port <= 65535:
        parser.error('port must be between 1 and 65535')
    # 不覆盖已有部署秘密；目录权限保护可被容器内非 root 用户读取的文件。
    runtime.mkdir(mode=0o700, parents=True, exist_ok=False)
    (runtime / 'secrets').mkdir(mode=0o700)
    (runtime / 'certs').mkdir(mode=0o700)
    password = secrets.token_urlsafe(32)
    values = {'bootstrap': secrets.token_urlsafe(32)}
    if args.backend in ('pgsql', 'mysql'):
        values['db_password'] = password
    if args.backend != 'sqlite':
        values['db_url'] = {
            'pgsql': f'postgresql://protoorigin:{password}@postgres:5432/protoorigin',
            'mysql': f'mysql://protoorigin:{password}@mysql:3306/protoorigin',
            'mongodb': 'mongodb://mongodb:27017/protoorigin?replicaSet=rs0',
        }[args.backend]
    if args.backend == 'mysql':
        values['db_root_password'] = secrets.token_urlsafe(32)
    for name, value in values.items():
        file = runtime / 'secrets' / name
        file.write_text(value + '\n', encoding='utf-8')
        file.chmod(0o444)
    (runtime / 'config.json').write_text(json.dumps({'backend': args.backend}), encoding='utf-8')
    # Compose env 文件中的路径使用引号，保留空格和 $ 等字符。
    (runtime / '.env').write_text(
        f"PROTOORIGIN_SECRET_DIR='{runtime / 'secrets'}'\n"
        f"PROTOORIGIN_CERT_DIR='{runtime / 'certs'}'\nHTTPS_PORT={args.port}\n", encoding='utf-8')
    print('Initialized runtime; install server.crt and server.key in certs before up.')
    raise SystemExit(0)

backend = json.loads((runtime / 'config.json').read_text(encoding='utf-8'))['backend']
compose = ['docker', 'compose', '--env-file', str(runtime / '.env'), '-p', args.project, '-f', str(root / 'compose.yml')]
if backend != 'sqlite':
    compose += ['-f', str(root / f'compose.{backend}.yml')]
db_service = {'pgsql': 'postgres', 'mysql': 'mysql', 'mongodb': 'mongodb'}.get(backend)
if args.command == 'up':
    build = '--no-build' if os.environ.get('PROTOORIGIN_IMAGE') else '--build'
    subprocess.run(compose + ['up', '-d', build, '--wait', '--wait-timeout', '240'], check=True)
    raise SystemExit(0)

snapshot = args.snapshot.resolve()
dump = {
    'sqlite': ['run', '--rm', '-T', '--no-deps', 'relay', 'python', '-c',
               "import sqlite3,tempfile,sys; p=tempfile.mktemp(); a=sqlite3.connect('/data/relay.sqlite'); b=sqlite3.connect(p); a.backup(b); b.close(); sys.stdout.buffer.write(open(p,'rb').read())"],
    'pgsql': ['exec', '-T', 'postgres', 'pg_dump', '-U', 'protoorigin', '-d', 'protoorigin', '-Fc'],
    'mysql': ['exec', '-T', 'mysql', 'sh', '-c', 'MYSQL_PWD="$(cat /run/secrets/db_password)" exec mysqldump -u protoorigin --single-transaction --no-tablespaces protoorigin'],
    'mongodb': ['exec', '-T', 'mongodb', 'mongodump', '--quiet', '--db', 'protoorigin', '--archive'],
}[backend]
if args.command == 'backup':
    snapshot.mkdir(mode=0o700, parents=True, exist_ok=False)
    # 停写覆盖全部后端，数据库容器继续运行；快照只包含中继数据库。
    subprocess.run(compose + ['stop', 'proxy', 'relay'], check=True)
    try:
        with (snapshot / 'database.dump').open('wb') as output:
            subprocess.run(compose + dump, stdout=output, check=True)
        (snapshot / 'manifest.json').write_text(json.dumps({'backend': backend, 'format': 1}), encoding='utf-8')
    finally:
        subprocess.run(compose + ['up', '-d', '--wait', '--wait-timeout', '240'], check=True)
    print('Snapshot completed. Keep deployment configuration and secrets separately.')
else:
    manifest = json.loads((snapshot / 'manifest.json').read_text(encoding='utf-8'))
    if manifest != {'backend': backend, 'format': 1}:
        parser.error('snapshot format or database backend does not match')
    containers = subprocess.check_output(compose + ['ps', '-aq'], text=True).strip()
    volumes = subprocess.check_output(['docker', 'volume', 'ls', '-q', '--filter', f'label=com.docker.compose.project={args.project}'], text=True).strip()
    if containers or volumes:
        parser.error('restore requires a new independent project without existing containers or volumes')
    if db_service:
        subprocess.run(compose + ['up', '-d', '--wait', '--wait-timeout', '240', db_service], check=True)
    restore = {
        'sqlite': ['run', '--rm', '-T', '--no-deps', 'relay', 'python', '-c', "import sys; open('/data/relay.sqlite','xb').write(sys.stdin.buffer.read())"],
        'pgsql': ['exec', '-T', 'postgres', 'pg_restore', '-U', 'protoorigin', '-d', 'protoorigin', '--exit-on-error', '--no-owner'],
        'mysql': ['exec', '-T', 'mysql', 'sh', '-c', 'MYSQL_PWD="$(cat /run/secrets/db_password)" exec mysql -u protoorigin protoorigin'],
        'mongodb': ['exec', '-T', 'mongodb', 'mongorestore', '--quiet', '--archive', '--stopOnError'],
    }[backend]
    with (snapshot / 'database.dump').open('rb') as source:
        subprocess.run(compose + restore, stdin=source, check=True)
    subprocess.run(compose + ['run', '--rm', '-T', '--no-deps', 'relay', 'python', '-m', 'relay.server', 'reset', '--bootstrap-out', '/data/restored-bootstrap'], check=True)
    fresh = subprocess.check_output(compose + ['run', '--rm', '-T', '--no-deps', 'relay', 'python', '-c', "from pathlib import Path; print(Path('/data/restored-bootstrap').read_text().strip()); Path('/data/restored-bootstrap').unlink()"])
    secret = runtime / 'secrets/bootstrap'
    secret.chmod(0o600)
    secret.write_bytes(fresh)
    secret.chmod(0o444)
    print('Restored offline. Old devices invalidated; use up only after checking configuration and TLS.')
