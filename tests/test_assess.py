from decimal import Decimal
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from etl.extract.assess import Profile, assess_table, library_probe, run


def fixture(root, name='sample', broken=False):
    root.mkdir(parents=True, exist_ok=True)
    fields = [('ID', 'N', 4, 0), ('LABEL', 'C', 5, 0), ('NOTE', 'M', 4, 0)]
    header = bytearray(32)
    header[0], header[28], header[29] = 0x30, 3, 3
    struct.pack_into('<IHH', header, 4, 3, 32 + 32 * len(fields) + 1, 14)
    descriptors = bytearray()
    for field_name, kind, width, decimals in fields:
        desc = bytearray(32)
        desc[:len(field_name)] = field_name.encode()
        desc[11], desc[16], desc[17] = ord(kind), width, decimals
        descriptors += desc
    rows = [b' ' + b'   1' + b'caf\xe9 ' + struct.pack('<I', 1),
            b'*' + b'   2' + b'gone ' + struct.pack('<I', 0),
            b' ' + (b'bad!' if broken else b'   3') + b'     ' + struct.pack('<I', 9 if broken else 0)]
    path = root / f'{name}.DBF'
    path.write_bytes(header + descriptors + b'\r' + b''.join(rows) + b'\x1a')
    memo = bytearray(1024)
    struct.pack_into('>H', memo, 6, 512)
    struct.pack_into('>II', memo, 512, 1, 4)
    memo[520:524] = b'test'
    (root / f'{name}.FPT').write_bytes(memo)
    return path


class AssessmentTests(unittest.TestCase):
    def test_numeric_key_equality_preserves_precision(self):
        profile = Profile()
        for value in ('1.0', '1.00', '-0', '0.00', '9007199254740993.01'):
            profile.add(Decimal(value), True)
        report = profile.report(5)
        self.assertEqual(report['active_distinct_values_including_empty_and_unspecified'], 3)
        self.assertFalse(report['potential_key'])
        self.assertEqual(report['maximum'], Decimal('9007199254740993.01'))
        precise = Profile()
        precise.add(Decimal('12345678901234567890123456789.01'), True)
        precise.add(Decimal('12345678901234567890123456789.02'), True)
        self.assertTrue(precise.report(2)['potential_key'])

    def test_capped_distinct_is_never_a_key(self):
        with patch('etl.extract.assess.LIMIT', 2):
            profile = Profile()
            for value in ('a', 'b', 'c', 'd'):
                profile.add(value, True)
            report = profile.report(4)
            self.assertTrue(report['distinct_is_lower_bound'])
            self.assertEqual(report['active_distinct_values_including_empty_and_unspecified'], 2)
            self.assertFalse(report['potential_key'])

    def test_strict_encoding_and_nullable_limitations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = fixture(root)
            t, fields, issues = assess_table(path, path.name, ['sample.FPT'], 'ascii')
            self.assertEqual(fields[1]['encoding_error'], 1)
            self.assertFalse(t['library_values_compatible'])
            data = bytearray(path.read_bytes())
            data[32 + 18] = 2
            path.write_bytes(data)
            t, fields, _ = assess_table(path, path.name, ['sample.FPT'], None)
            self.assertIsNone(fields[0]['verified_null_count'])
            self.assertEqual(fields[0]['unprofiled'], 3)
            self.assertTrue(t['limitations'])

    def test_dbc_companion_library_gap(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = fixture(root)
            dbc = path.with_suffix('.DBC')
            path.rename(dbc)
            path.with_suffix('.FPT').rename(path.with_suffix('.DCT'))
            t, _, _ = assess_table(dbc, dbc.name, ['sample.DCT'], None)
            self.assertTrue(t['library_values_compatible'])
            self.assertEqual(library_probe(dbc, 'cp1252')['status'], 'failed')

    def test_full_scan_and_source_preservation(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            path = fixture(base / 'source')
            fixture(base / 'source' / 'nested')
            before = {p: hashlib.sha256(p.read_bytes()).digest() for p in path.parent.rglob('*') if p.is_file()}
            report = run(path.parent, base / 'reports')
            self.assertEqual(len(report['tables']), 2)
            t = report['tables'][0]
            self.assertEqual(t['counts']['active'], 2)
            self.assertEqual(t['counts']['deleted'], 1)
            self.assertEqual(t['counts']['fully_parsed'], 3)
            self.assertTrue(t['counts_reconcile'])
            self.assertTrue(report['fields'][0]['potential_key'])
            self.assertEqual(report['fields'][1]['high_byte_records'], 1)
            self.assertEqual(len(report['missing_files']), 2)
            self.assertEqual(before, {p: hashlib.sha256(p.read_bytes()).digest() for p in before})
            self.assertTrue(all(e['unchanged'] for e in report['inventory']))
            self.assertTrue((base / 'reports' / 'assessment.md').exists())
            json.loads((base / 'reports' / 'assessment.json').read_text())
            with self.assertRaises(ValueError):
                run(path.parent, path.parent / 'reports')
            with self.assertRaises(ValueError):
                run(path.parent, base / 'reports')

    def test_errors_are_counted_without_stopping(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = fixture(root, broken=True)
            t, fields, issues = assess_table(path, path.name, ['sample.FPT'], None)
            self.assertEqual(t['counts']['physical'], 3)
            self.assertEqual(t['counts']['fully_parsed'], 2)
            self.assertEqual(sum(i['affected_records'] for i in issues), 2)
            self.assertFalse(fields[0]['potential_key'])
            self.assertFalse(t['library_values_compatible'])
            path.with_suffix('.FPT').unlink()
            t, fields, issues = assess_table(path, path.name, [], None)
            self.assertEqual(t['memo_status'], 'missing')
            self.assertEqual(t['counts']['physical'], 3)

    def test_truncation_extra_records_and_unknown_version(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = fixture(root)
            data = bytearray(path.read_bytes())
            struct.pack_into('<I', data, 4, 1)
            path.write_bytes(data[:-3])
            t, _, _ = assess_table(path, path.name, ['sample.FPT'], None)
            self.assertFalse(t['counts_reconcile'])
            self.assertEqual(t['counts']['physical'], 2)
            self.assertTrue(t['errors'])
            data[0] = 0x02
            path.write_bytes(data)
            t, fields, _ = assess_table(path, path.name, ['sample.FPT'], None)
            self.assertEqual(t['counts']['fully_parsed'], 0)
            self.assertFalse(fields[0]['potential_key'])


if __name__ == '__main__':
    unittest.main()
