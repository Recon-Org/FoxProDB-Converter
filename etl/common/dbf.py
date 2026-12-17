"""Decode FoxPro table records."""
from decimal import Decimal
from dbfread import FieldParser

FORMATS = {3: 'dBASE III compatible (origin unverified)', 0x30: 'Visual FoxPro',
           0x31: 'Visual FoxPro autoincrement', 0x32: 'Visual FoxPro variable fields',
           0xF5: 'FoxPro 2.x memo', 0x83: 'dBASE III memo (unsupported)'}
VFP = {0x30, 0x31, 0x32}
MEMO = 'MGPW'


class ExactParser(FieldParser):
    def parseN(self, field, data):
        text = data.strip(b' \0')
        if not text:
            return None
        value = Decimal(text.decode('ascii'))
        if not value.is_finite():
            raise ValueError('nonfinite numeric')
        return value

    parseF = parseN
    parseW = FieldParser.parseM

    def parseV(self, field, data):
        return self.decode_text(data)

    def parseQ(self, field, data):
        return data
