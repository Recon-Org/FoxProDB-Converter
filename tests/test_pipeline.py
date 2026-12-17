import csv
from datetime import date
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import psycopg

from etl.common.files import digest
from etl.load import load
from tests.test_analyze import cdx_fixture

HERE = Path(__file__).resolve().parents[1]


def write_dbf(path, version, driver, fields, rows, memos=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    header = bytearray(32)
    width = 1 + sum(f[2] for f in fields)
    header[0], header[29] = version, driver
    struct.pack_into('<IHH', header, 4, len(rows), 33 + 32 * len(fields), width)
    if path.with_suffix('.cdx').exists():
        header[28] = 1
    body = bytearray()
    for name, kind, length, decimals, flags in fields:
        desc = bytearray(32)
        desc[:len(name)] = name.encode('ascii')
        desc[11], desc[16], desc[17], desc[18] = ord(kind), length, decimals, flags
        body += desc
    for row in rows:
        assert len(b''.join(row)) == width, (path, len(b''.join(row)), width)
    path.write_bytes(header + body + b'\r' + b''.join(map(b''.join, rows)) + b'\x1a')
    if memos:
        data = bytearray(512)
        struct.pack_into('>H', data, 6, 64)
        for signature, payload in memos:
            block = struct.pack('>II', signature, len(payload)) + payload
            data += block.ljust(-(-len(block) // 64) * 64, b'\0')
        path.with_suffix('.fpt').write_bytes(data)


def build_source(root):
    root.mkdir()
    cdx_fixture(root / 'order.cdx')
    i32, i64, f64 = (lambda v: struct.pack('<i', v)), (lambda v: struct.pack('<q', v)), (lambda v: struct.pack('<d', v))
    stamp = struct.pack('<II', date(2024, 2, 29).toordinal() + 1721425, 45_296_789)
    fields = [('ID', 'I', 4, 0, 0), ('PRICE', 'Y', 8, 0, 0), ('WEIGHT', 'B', 8, 3, 2), ('NOTE', 'V', 10, 0, 2),
              ('BLOB', 'Q', 6, 0, 0), ('RATIO', 'F', 8, 3, 0), ('TIGHT', 'N', 4, 2, 0), ('PAID', 'L', 1, 0, 2),
              ('DUE', 'D', 8, 0, 2), ('AT', 'T', 8, 0, 0), ('MEMO', 'M', 4, 0, 2), ('FILE', 'W', 4, 0, 0),
              ('XMIN', 'C', 5, 0, 0), ('RAWC', 'C', 3, 0, 4), ('_NullFlags', '0', 1, 0, 5)]
    rows = [
        [b' ', i32(1), i64(123456789), f64(0.1), b'caf\xe9     \x04', b'\x00\xff\0\0\0\x02', b'   1.500', b'9999',
         b'T', b'20240229', stamp, i32(8), i32(9), b'a    ', b'\x00\xfe ', bytes([0b0001011])],
        [b' ', i32(-2), i64(-1), bytes(8), bytes(10), b'\x01' * 6, b'        ', b'1.25', b' ', b' ' * 8, bytes(8),
         bytes(4), bytes(4), b'     ', b'   ', bytes([0b1110101])],
        [b'*', i32(3), i64(0), f64(2.5), b'full width', b'\x02' * 6, b'   0.000', b' .50', b'F', b'20200101', stamp,
         bytes(4), bytes(4), b'gone ', b'abc', bytes(1)],
    ]
    write_dbf(root / 'order.dbf', 0x32, 3, fields, rows, [(1, b'na\xefve'), (0, b'\x00\x01\x02')])
    write_dbf(root / 'user.dbf', 0x30, 3, [('ID', 'I', 4, 0, 0), ('NAME', 'C', 6, 0, 0)],
              [[b' ', i32(1), b'Ana   '], [b' ', i32(7), b'Bob   ']])
    write_dbf(root / 'archive' / 'user.dbf', 0x03, 1, [('NAME', 'C', 4, 0, 0)], [[b' ', b'\x82t\x82 ']])
    write_dbf(root / '2024 sales.dbf', 0xF5, 0x65, [('CODE', 'C', 2, 0, 0), ('TXT', 'M', 10, 0, 0)],
              [[b' ', b'\x8f ', b'         8'], [b' ', b'B ', b' ' * 10]], [(1, b'\x8f\xe0')])
    write_dbf(root / 'empty.dbf', 0x30, 3, [('CODE', 'C', 2, 0, 0)], [])


class PipelineTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source, self.root = Path(temp.name) / 'source', Path(temp.name) / 'reports'
        build_source(self.source)
        self.root.mkdir()
        r, s = self.root, self.source
        phase1 = r / 'phase1-final/assessment.json'
        self.script('assess', s, '--output', r / 'phase1-final', code=2)
        self.script('analyze', s, '--assessment', phase1, '--output', r / 'phase2-final')
        self.script('extract', s, '--assessment', phase1, '--output', r / 'phase3')
        self.script('raw', r / 'phase3', '--output', r / 'phase4')
        self.script('mapping', r / 'phase3', r / 'phase4', '--output', r / 'phase5/specification')
        self.script('quality', r)
        (r / 'names.json').write_text(json.dumps({'tables': {'empty': 'nothing'}, 'columns': {'DUE': 'due_date'}}))
        self.script('design', r)
        self.config = r / 'etl.json'
        self.config.write_text(json.dumps(dict(
            reports='.', batch_size=2, retries=0, database='foxpro_pipeline_test',
            package_sha256=digest(r / 'phase4/package.json'), proposal_sha256=digest(r / 'phase7/proposal.sql'))))

    def script(self, *args, code=0):
        run = subprocess.run([sys.executable, '-m', 'etl', *map(str, args)], cwd=HERE, capture_output=True, text=True)
        self.assertEqual(run.returncode, code, run.stdout + run.stderr)

    def rows(self, name):
        with (self.root / name).open(encoding='utf-8') as stream:
            return list(csv.DictReader(stream))

    def test_unrelated_schema_reaches_the_load_step(self):
        spec = json.loads((self.root / 'phase7/design.json').read_bytes())
        self.assertEqual({t['source_file']: t['destination'] for t in spec['tables']}, {
            'order.dbf': 'production.order', 'user.dbf': 'production.user_2', 'archive/user.dbf': 'production.user',
            '2024 sales.dbf': 'production.t_2024_sales', 'empty.dbf': 'production.nothing'})
        types = {c['source_field']: (c['column'], c['sql_type']) for c in spec['columns'] if c['source_file'] == 'order.dbf'}
        self.assertEqual(types['TIGHT'], ('tight', 'numeric'))
        self.assertEqual(types['RATIO'], ('ratio', 'numeric(7,3)'))
        self.assertEqual(types['DUE'], ('due_date', 'date'))
        self.assertEqual(types['XMIN'][0], 'legacy_xmin')
        self.assertEqual(types['RAWC'][1], 'bytea')
        self.assertIsNone(types['_NullFlags'][0])
        self.assertIn('CREATE INDEX ON production.order ("id");', (self.root / 'phase7/proposal.sql').read_text())
        relation, = self.rows('phase2-final/relationships.csv')
        self.assertEqual((relation['parent_table'], relation['child_table'], relation['unmatched_nonblank_records']),
                         ('order.dbf', 'user.dbf', '1'))
        self.assertTrue(load.run(self.config, False))

    @unittest.skipUnless(os.getenv('FOXPRO_TEST_DB') == '1', 'Requires a PostgreSQL test server')
    def test_load_and_reconcile(self):
        name = 'foxpro_pipeline_test'
        with psycopg.connect(autocommit=True) as admin:
            admin.execute(f'CREATE DATABASE {name} TEMPLATE template0 ENCODING \'UTF8\'')
            try:
                with patch.dict(os.environ, PGDATABASE=name):
                    env = dict(os.environ)
                    for _ in range(2):
                        run = subprocess.run([sys.executable, '-m', 'etl', 'load', '--config', self.config, '--apply'],
                                             cwd=HERE, env=env, capture_output=True, text=True)
                        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    self.script('reconcile', self.root, '--output', self.root / 'phase9')
                    with psycopg.connect(dbname=name, autocommit=True) as db:
                        self.assertEqual(db.execute('SELECT id,price::text,weight,note,"blob",paid,due_date::text,memo,file '
                                                    'FROM production.order ORDER BY source_recno').fetchall(), [
                            (1, '12345.6789', None, 'café', b'\x00\xff', True, '2024-02-29', 'naïve', b'\x00\x01\x02'),
                            (-2, '-0.0001', None, None, b'\x01' * 6, None, None, None, None)])
                        self.assertEqual(db.execute('SELECT name FROM production.user').fetchall(), [('été ',)])
                        self.assertEqual(db.execute('SELECT code,txt FROM production.t_2024_sales ORDER BY 1').fetchall()[0][0], 'B ')
                        db.execute('ALTER TABLE production.order DROP CONSTRAINT order_source_recno_fkey')
                        db.execute('UPDATE production.order SET price = price + 1 WHERE id = 1')
                    bad = subprocess.run([sys.executable, '-m', 'etl', 'reconcile', self.root, '--output', self.root / 'tampered'],
                                         cwd=HERE, env=env, capture_output=True, text=True)
                    self.assertNotEqual(bad.returncode, 0)
                    self.assertEqual(json.loads((self.root / 'tampered/discrepancies.json').read_text())[0]['field'], 'PRICE')
            finally:
                admin.execute(f'DROP DATABASE {name} WITH (FORCE)')


if __name__ == '__main__':
    unittest.main()
