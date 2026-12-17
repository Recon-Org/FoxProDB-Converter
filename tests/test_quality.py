from pathlib import Path
import struct
import tempfile
import unittest

from etl.validate.quality import scan_table, year_of


class QualityTests(unittest.TestCase):
    def test_memo_duplicate_and_deletion(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            rows = [b' '+struct.pack('<I', ptr) for ptr in (1, 2, 2, 0)]
            (p/'test.dbf').write_bytes(b''.join(rows) + b'*'+rows[0][1:])
            header = struct.pack('>6xH', 512).ljust(512, b'\0')
            block = (struct.pack('>II', 1, 3) + b'a\0b').ljust(512, b'\0')
            (p/'test.fpt').write_bytes(header + block * 2)
            t = dict(path='test.dbf', companions=['test.fpt'], header_length=0,
                     record_length=5, counts=dict(physical=5))
            f = dict(name='A', type='M', offset=1, length=4, binary=False)
            found = {x['category']: x['records'] for x in scan_table(p, t, [f], [])}
            self.assertEqual(found, dict(raw_duplicate=2, content_duplicate=3, nul=4,
                                         zero_pointer=1, deleted=1))
            self.assertEqual((p/'test.dbf').read_bytes()[:5], rows[0])

    def test_date_screen(self):
        self.assertEqual(year_of('D', b'00130701'), 13)
        self.assertIsNone(year_of('D', b'        '))
        self.assertIsNone(year_of('T', bytes(8)))
        self.assertEqual(year_of('T', struct.pack('<II', 2451545, 86399999)), 2000)
        with self.assertRaises(ValueError):
            year_of('T', struct.pack('<II', 2451545, 86400000))
