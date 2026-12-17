from base64 import b64decode
import gzip
import json
from pathlib import Path
import struct
import tempfile
import unittest

from etl.extract.assess import run as assess
from etl.extract.snapshot import run
from tests.test_assess import fixture


class ExtractionTests(unittest.TestCase):
    def test_snapshot_round_trip_and_quarantine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            dbf = fixture(source, broken=True)
            memo = dbf.with_suffix('.FPT')
            body = bytearray(memo.read_bytes())
            struct.pack_into('>I', body, 512, 0)
            body[520:524] = b'\x00\xff\x10\x00'
            memo.write_bytes(body)
            records = dbf.read_bytes()
            assess(source, root / 'assessment')
            target = root / 'export'
            self.assertEqual(run(source, root / 'assessment' / 'assessment.json', target), 2)
            manifest = json.loads((target / 'manifest.json').read_bytes())
            self.assertTrue(manifest['source_and_snapshot_verified'])
            self.assertTrue(manifest['tables'][0]['reconciled'])
            self.assertEqual(manifest['counts']['quarantined'], 1)
            self.assertEqual((target / 'snapshot' / dbf.name).read_bytes(), records)
            self.assertEqual(dbf.read_bytes(), records)
            with gzip.open(target / manifest['tables'][0]['file'], 'rt') as stream:
                active, deleted, rejected = map(json.loads, stream)
            self.assertEqual(active[2][:2], ['1', 'café '])
            self.assertEqual(b64decode(active[2][2]['value']['base64']), body[520:524])
            self.assertEqual(deleted, [2, 'deleted', ['2', 'gone ', {'memo_pointer': 0}]])
            self.assertEqual(b64decode(rejected[2]['raw']['base64']), records[-15:-1])
            with self.assertRaises(FileExistsError):
                run(source, root / 'assessment' / 'assessment.json', target)
            dbf.write_bytes(records + b'\x00')
            with self.assertRaisesRegex(ValueError, 'differs from assessment'):
                run(source, root / 'assessment' / 'assessment.json', root / 'changed')
