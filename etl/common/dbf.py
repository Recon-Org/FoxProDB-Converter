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


def assign_bits(fields):
    bitmap = next((f for f in fields if f['type'] == '0'), None)
    bit = 0
    for f in fields:
        f['length_bit'] = f['null_bit'] = None
        if f['type'] in 'VQ':
            f['length_bit'], bit = bit, bit + 1
        if f['nullable']:
            f['null_bit'], bit = bit, bit + 1
    if bit > (bitmap['length'] * 8 if bitmap else 0):
        for f in fields:
            f['length_bit'] = f['null_bit'] = None


def needs_bits(f):
    return bool(f['nullable'] or f['type'] in 'VQ') and f.get('null_bit') is None and f.get('length_bit') is None


def bitmap_slice(fields):
    return next((slice(f['offset'], f['offset'] + f['length']) for f in fields if f['type'] == '0'), slice(0, 0))


def unpack(field, data, bits):
    null, length = field.get('null_bit'), field.get('length_bit')
    if null is not None and bits >> null & 1:
        return None
    if length is not None and bits >> length & 1:
        if data[-1] >= len(data):
            raise ValueError('invalid variable length')
        return data[:data[-1]]
    return data


def memo_pointer(data):
    if len(data) == 4:
        return int.from_bytes(data, 'little')
    if len(data) == 10:
        return int(data.strip(b' \0') or 0)
    raise ValueError('unsupported memo pointer width')


def is_blank(kind, data):
    return kind not in 'IY' and not data.strip(b' 0\0' if kind == 'D' else b' \0')


def bounds(f):
    return slice(f['offset'], f['offset'] + f['length'])


def active(snap, source, table, fields):
    meta = next(t for t in source['tables'] if t['path'] == table)
    cols = {f['name']: bounds(f) for f in source['fields'] if f['table'] == table}
    slices = [cols[f] for f in fields]
    with (snap / table).open('rb') as stream:
        stream.seek(meta['header_length'])
        for n in range(1, meta['counts']['physical'] + 1):
            row = stream.read(meta['record_length'])
            if row[:1] == b' ':
                yield n, tuple(row[s] for s in slices)
