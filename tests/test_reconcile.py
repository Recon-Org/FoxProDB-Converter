from datetime import datetime
from decimal import Decimal
import struct
import unittest

from etl.validate.compare import expected, stored


class ReconcileTests(unittest.TestCase):
    def value(self,raw,k):
        return expected(raw,k,None,0)

    def test_blank_padding_and_scale(self):
        self.assertEqual(self.value(b'  ','N'),(None,None))
        self.assertEqual(self.value(b' 0.00','N')[1],Decimal('0.00'))
        self.assertEqual(self.value(b'\x80  ','C')[1],b'\x80  ')
        self.assertEqual(self.value(b'?', 'L'),(None,None))
        self.assertEqual(self.value(b'00130701','D')[0].year,13)

    def test_millis(self):
        v=struct.pack('<II',2451545,86399999)
        self.assertEqual(self.value(v,'T')[1],datetime(2000,1,1,23,59,59,999000))
        with self.assertRaises(ValueError):
            self.value(struct.pack('<II',0,1),'T')

    def test_memo_bytes(self):
        pointer=struct.pack('<I',1)
        block=bytes(512)+struct.pack('>II',0,2)+b'\xff\0'
        raw,typed=expected(pointer,'M',block,512)
        self.assertEqual(typed,b'\xff\0')
        self.assertEqual(raw['value']['base64'],'/wA=')
        self.assertEqual(self.value(bytes(4),'M'),({'memo_pointer':0},None))
        with self.assertRaises(ValueError):
            expected(pointer,'M',block[:-1],512)

    def test_null_and_variable_length_bits(self):
        f=dict(length_bit=0,null_bit=1)
        self.assertEqual(stored(b'ab\x02',f,1),b'ab')
        self.assertEqual(stored(b'abc',f,0),b'abc')
        self.assertIsNone(stored(b'ab\x02',f,3))
