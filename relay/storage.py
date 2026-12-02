"""按类型和键独立存储；所有协议写操作由同一事务内的元数据锁排序。"""
import contextlib
import json
import os
import sqlite3
from pathlib import Path
from urllib.parse import unquote, urlsplit


class Store:
    def __init__(self):
        self.driver = os.environ.get('PROTOORIGIN_DB_DRIVER', 'sqlite')
        if self.driver not in ('sqlite', 'pgsql', 'mysql', 'mongodb'):
            raise ValueError('unsupported database driver')
        self.url = None
        if self.driver != 'sqlite':
            path = os.environ.get('PROTOORIGIN_DB_URL_FILE')
            if not path:
                raise ValueError('PROTOORIGIN_DB_URL_FILE is required')
            self.url = Path(path).read_text(encoding='utf-8').strip()
            if not self.url:
                raise ValueError('empty database connection secret')
        self.path = os.environ.get('PROTOORIGIN_SQLITE_PATH', '/data/relay.sqlite')
        self.mongo = None
        if self.driver == 'mongodb':
            from pymongo import MongoClient
            self.mongo = MongoClient(self.url, serverSelectionTimeoutMS=4000, connectTimeoutMS=4000, socketTimeoutMS=4000)
            self.database = self.mongo.get_default_database()
            hello = self.mongo.admin.command('hello')
            if not hello.get('setName'):
                raise ValueError('MongoDB requires an initialized replica set')
            self.database.documents.create_index([('kind', 1), ('key', 1)], unique=True)
            self.database.documents.update_one({'kind': '_lock', 'key': 'global'}, {'$setOnInsert': {'value': '{}', 'tick': 0}}, upsert=True)
        else:
            with self.connection() as conn:
                cursor = conn.cursor()
                if self.driver == 'sqlite':
                    cursor.execute('PRAGMA journal_mode=WAL')
                if self.driver == 'mysql':
                    cursor.execute('CREATE TABLE IF NOT EXISTS documents (kind VARCHAR(32) NOT NULL, `key` VARCHAR(255) NOT NULL, value LONGTEXT NOT NULL, PRIMARY KEY (kind, `key`)) ENGINE=InnoDB')
                    cursor.execute("INSERT IGNORE INTO documents VALUES ('_lock','global','{}')")
                else:
                    cursor.execute('CREATE TABLE IF NOT EXISTS documents (kind VARCHAR(32) NOT NULL, key VARCHAR(255) NOT NULL, value TEXT NOT NULL, PRIMARY KEY (kind,key))')
                    cursor.execute("INSERT INTO documents VALUES ('_lock','global','{}') ON CONFLICT DO NOTHING")
                conn.commit()

    @contextlib.contextmanager
    def connection(self):
        if self.driver == 'sqlite':
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.path, timeout=20)
        elif self.driver == 'pgsql':
            import psycopg
            conn = psycopg.connect(self.url, connect_timeout=4)
        else:
            import pymysql
            p = urlsplit(self.url)
            if p.scheme not in ('mysql', 'mysql+pymysql') or not p.path.strip('/'):
                raise ValueError('MySQL URI requires database name')
            conn = pymysql.connect(host=p.hostname, port=p.port or 3306, user=unquote(p.username or ''), password=unquote(p.password or ''), database=unquote(p.path[1:]), charset='utf8mb4', connect_timeout=4)
        try:
            yield conn
        finally:
            conn.close()

    def run(self, callback, *, write=True):
        if self.driver == 'mongodb':
            # with_transaction 重试瞬时事务冲突；回调内没有网络交付或文件写入。
            with self.mongo.start_session() as session:
                def transaction(s):
                    self.database.documents.update_one({'kind': '_lock', 'key': 'global'}, {'$inc': {'tick': 1}}, session=s)
                    return callback(Documents(self, session=s))
                return session.with_transaction(transaction)
        with self.connection() as conn:
            cursor = conn.cursor()
            if self.driver == 'sqlite':
                # GET 在同一份 WAL 快照中检查授权和读取数据，无需等待正在同步的写设备。
                cursor.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            else:
                cursor.execute("SELECT value FROM documents WHERE kind='_lock' AND " + ('`key`' if self.driver == 'mysql' else 'key') + "='global' FOR UPDATE")
                cursor.fetchone()
            try:
                result = callback(Documents(self, conn=conn))
                conn.commit()
                return result
            except BaseException:
                conn.rollback()
                raise

    def health(self):
        # 探针只读单份元数据；不得进入事务写锁或驱动的事务重试循环。
        if self.driver == 'mongodb':
            from pymongo import timeout
            with timeout(5):
                row = self.database.documents.find_one({'kind': 'meta', 'key': 'state'})
                return json.loads(row['value']) if row else None
        if self.driver == 'sqlite':
            uri = Path(self.path).resolve().as_uri() + '?mode=ro'
            with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=4)) as conn:
                return Documents(self, conn=conn).get('meta', 'state')
        with self.connection() as conn:
            return Documents(self, conn=conn).get('meta', 'state')


class Documents:
    def __init__(self, store, conn=None, session=None):
        self.store, self.conn, self.session = store, conn, session
        self.placeholder = '?' if store.driver == 'sqlite' else '%s'
        self.key_column = '`key`' if store.driver == 'mysql' else 'key'

    def get(self, kind, key):
        if self.session:
            row = self.store.database.documents.find_one({'kind': kind, 'key': key}, session=self.session)
            return json.loads(row['value']) if row else None
        c = self.conn.cursor()
        c.execute(f'SELECT value FROM documents WHERE kind={self.placeholder} AND {self.key_column}={self.placeholder}', (kind, key))
        row = c.fetchone()
        return json.loads(row[0]) if row else None

    def put(self, kind, key, value):
        raw = json.dumps(value, separators=(',', ':'), ensure_ascii=False)
        if self.session:
            self.store.database.documents.update_one({'kind': kind, 'key': key}, {'$set': {'value': raw}}, upsert=True, session=self.session)
            return
        c = self.conn.cursor()
        p = self.placeholder
        query = f'INSERT INTO documents (kind,{self.key_column},value) VALUES ({p},{p},{p}) '
        query += 'ON DUPLICATE KEY UPDATE value=VALUES(value)' if self.store.driver == 'mysql' else 'ON CONFLICT (kind,key) DO UPDATE SET value=excluded.value'
        c.execute(query, (kind, key, raw))

    def all(self, kind):
        if self.session:
            return [json.loads(r['value']) for r in self.store.database.documents.find({'kind': kind}, session=self.session)]
        c = self.conn.cursor()
        c.execute(f'SELECT value FROM documents WHERE kind={self.placeholder}', (kind,))
        return [json.loads(r[0]) for r in c.fetchall()]

    def clear(self, kind):
        if self.session:
            self.store.database.documents.delete_many({'kind': kind}, session=self.session)
        else:
            self.conn.cursor().execute(f'DELETE FROM documents WHERE kind={self.placeholder}', (kind,))
