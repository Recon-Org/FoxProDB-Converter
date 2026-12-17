from base64 import b64decode
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from etl.extract.assess import run as assess
from etl.extract.snapshot import run as extract
from etl.transform.raw import generate, raw_values
from tests.test_assess import fixture


class RawPackageTests(unittest.TestCase):
    def test_package_retains_deleted_and_quarantined_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            fixture(source, broken=True)
            assess(source, root / 'assessment')
            self.assertEqual(extract(source, root / 'assessment' / 'assessment.json', root / 'extract'), 2)
            generate(root / 'extract', root / 'raw')
            package = json.loads((root / 'raw' / 'package.json').read_bytes())
            self.assertEqual(package['counts']['deleted'], 1)
            self.assertEqual(package['counts']['quarantined'], 1)
            with gzip.open(root / 'raw' / 'load.sql.gz', 'rt') as stream:
                sql = stream.read()
            self.assertIn('2\tt\t2\t', sql)
            self.assertIn('COPY foxpro_migration.quarantine FROM STDIN;', sql)
            self.assertIn('3\tactive\t{"quarantined":', sql)
            self.assertTrue(sql.endswith('COMMIT;\n'))
            archive = next((root / 'extract' / 'records').iterdir())
            with archive.open('ab') as stream:
                stream.write(b'modified')
            with self.assertRaisesRegex(ValueError, 'hash or path mismatch'):
                generate(root / 'extract', root / 'modified')

    def test_raw_encoding_preserves_padding_nuls_and_blank_metadata(self):
        fields = [{'name': 'C', 'type': 'C'}, {'name': 'M', 'type': 'M'}, {'name': 'N', 'type': 'N'}]
        character, memo, number, markers = raw_values(fields, [
            'é\0 ', {'memo_pointer': 9, 'signature': 1, 'value': 'é\0'},
            {'source_blank_or_unspecified': {'base64': 'ICA='}},
        ], 'cp1252')
        self.assertEqual(character, r'\xe90020')
        self.assertEqual(b64decode(json.loads(memo)['value']['base64']), b'\xe9\0')
        self.assertIsNone(number)
        self.assertEqual(json.loads(markers), {'N': {'base64': 'ICA='}})
