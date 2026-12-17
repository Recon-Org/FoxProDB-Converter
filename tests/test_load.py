import gzip
import io
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg

from etl.load import load


class ReplayTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        p = self.root / 'phase4'
        p.mkdir()
        (p/'validate.sql').write_text('SELECT 1;')
        self.data = (b'BEGIN;\nCOPY foxpro_raw."sample" ("_source_recno", "_is_deleted", '
                     b'"A", "_source_unspecified") FROM STDIN;\n1\tf\tprivate\t{}\n'
                     b'2\tt\tother\t{}\n\\.\nSELECT 1;COMMIT;\n')
        self.spec = dict(migration_id='test', tables=[dict(source_file='sample.dbf',
                         active=1,deleted=1,destination='production.sample')],
                         columns=[dict(source_file='sample.dbf',source_field='A',
                                       raw_table='foxpro_raw.sample')])
        self.cfg = dict(reports='.',batch_size=1,retries=1,package_sha256='hash',database='test')
        self.config = self.root/'config.json'
        self.config.write_text(json.dumps(self.cfg))
        self.package(self.data)

    def package(self, data):
        p = self.root / 'phase4'
        archive = p/'load.sql.gz'
        archive.write_bytes(gzip.compress(data))
        (p/'package.json').write_text(json.dumps({'sha256':{'load.sql.gz':load.digest(archive)}}))

    def test_dry_run_offline(self):
        with patch('etl.load.load.prepare',return_value=(self.spec,'','')), patch('etl.load.load.psycopg.connect') as connect:
            self.assertTrue(load.run(self.config,False))
            connect.assert_not_called()

    def test_quarantine_and_redaction(self):
        self.package(self.data.replace(b'2\tt',b'1\tt'))
        with patch('etl.load.load.prepare',return_value=(self.spec,'','')):
            self.assertFalse(load.run(self.config,False))
        q = next(self.root.rglob('quarantine.json'))
        self.assertEqual(json.loads(q.read_text())['first'],2)
        for path in q.parent.iterdir():
            self.assertNotIn('private',path.read_text())

    def test_pin_and_mutated_stream(self):
        with self.assertRaises(ValueError):
            load.prepare(self.root,self.cfg)
        for bad in [self.data[:-5],self.data.replace(b'2\tt',b'2\tf'),self.data+b'unexpected']:
            with self.assertRaises(ValueError):
                load.consume(io.BytesIO(bad),self.spec,'',self.root,self.cfg,None,dict(tables=[]),lambda *a,**kw:None)

    def test_transient_retry(self):
        from unittest.mock import MagicMock
        db = MagicMock()
        db.execute.return_value.fetchone.side_effect = [None,(2,),(1,)]
        with patch('etl.load.load.batch',side_effect=[psycopg.errors.DeadlockDetected(),None,None]) as call, patch('etl.load.load.time.sleep'):
            load.consume(io.BytesIO(self.data),self.spec,'',self.root,self.cfg,db,
                        dict(tables=[],run_id='test'),lambda *a,**kw:None)
            self.assertEqual(call.call_count,3)


@unittest.skipUnless(os.getenv('FOXPRO_TEST_DB')=='1','Requires a PostgreSQL test server')
class PostgresReplay(unittest.TestCase):
    def test_rollback_resume_and_corruption(self):
        with psycopg.connect(autocommit=True) as db, db.transaction(force_rollback=True):
            db.execute("""CREATE SCHEMA IF NOT EXISTS foxpro_raw;
                CREATE SCHEMA IF NOT EXISTS foxpro_migration;
                CREATE SCHEMA IF NOT EXISTS production;
                CREATE TABLE IF NOT EXISTS foxpro_migration.etl_state (
                source_file text PRIMARY KEY, migration_id text NOT NULL, package_hash text NOT NULL,
                last_recno bigint NOT NULL DEFAULT 0, run_id uuid NOT NULL);
                CREATE TABLE foxpro_raw.etl_probe (
                _migration_id text DEFAULT 'test',_source_file text DEFAULT 'probe',
                _source_recno bigint PRIMARY KEY,_is_deleted boolean,
                _source_unspecified jsonb,"A" numeric);
                CREATE TABLE production.etl_probe (
                row_id bigint GENERATED ALWAYS AS IDENTITY, migration_id text,
                source_file text, source_recno bigint UNIQUE, amount numeric(4,2))""")
            table = dict(source_file='probe',destination='production.etl_probe')
            fields = [dict(raw_table='foxpro_raw.etl_probe',source_field='A',column='amount',
                           sql_type='numeric(4,2)',source_type='N')]
            def replay(data, last, prior):
                load.batch(db,table,fields,data,1,last,prior,uuid4(),'test','test')
                # The outer rollback fixture defers ON COMMIT DROP across savepoints.
                db.execute('DROP TABLE pg_temp.incoming')
            first = b'1\tf\t1.25\t{}\n'
            two = first+b'2\tf\t1.25\t{}\n'
            replay(first,1,0)
            with self.assertRaises(ValueError):
                replay(first+b'2\tf\t1.256\t{}\n',2,1)
            self.assertEqual(db.execute("SELECT last_recno FROM foxpro_migration.etl_state WHERE source_file='probe'").fetchone(),(1,))
            replay(two,2,1)
            ids = db.execute('SELECT row_id FROM production.etl_probe ORDER BY row_id').fetchall()
            replay(two,2,2)
            self.assertEqual(db.execute('SELECT row_id FROM production.etl_probe ORDER BY row_id').fetchall(),ids)
            self.assertEqual(len(ids),2)
            for mutation in ['UPDATE foxpro_raw.etl_probe SET _is_deleted=NOT _is_deleted',
                             'UPDATE foxpro_raw.etl_probe SET "A"=NULL',
                             'UPDATE production.etl_probe SET amount=NULL']:
                with db.transaction(force_rollback=True):
                    db.execute(mutation)
                    with self.assertRaises(ValueError):
                        replay(two,2,2)
