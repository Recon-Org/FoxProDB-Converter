import codecs

from etl.common.dbf import MEMO
from etl.common.sql import identifier, literal

PG_ENCODINGS = {'cp866': 'WIN866', 'cp874': 'WIN874', 'cp932': 'SJIS', 'gbk': 'GBK', 'cp949': 'UHC',
                'cp950': 'BIG5', 'ascii': 'UTF8', 'utf-8': 'UTF8',
                **{f'cp125{n}': f'WIN125{n}' for n in range(9)}}


def decoded(value, encoding):
    codec = codecs.lookup(encoding).name
    if codec in PG_ENCODINGS:
        return f"convert_from({value},'{PG_ENCODINGS[codec]}')"
    pairs = {}
    for byte in range(128, 256):
        try:
            pairs[chr(byte)] = bytes([byte]).decode(codec)
        except UnicodeDecodeError:
            pass
    if len(pairs) < 64:
        raise ValueError(f'No PostgreSQL conversion for code page {encoding}')
    return f"translate(convert_from({value},'LATIN1'),{literal(''.join(pairs))},{literal(''.join(pairs.values()))})"


def projection(f):
    value = 's.' + identifier(f['source_field'])
    if f['source_type'] in MEMO:
        value = f"decode({value} #>> '{{value,base64}}','base64')"
    if f['sql_type'] == 'text':
        value = decoded(value, f['encoding'])
    return value
