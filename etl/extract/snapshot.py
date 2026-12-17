import argparse
from base64 import b64encode
from collections import Counter
from contextlib import ExitStack
from datetime import date, datetime, timezone
from decimal import Decimal
import gzip
import json
from math import isfinite
from pathlib import Path
import shutil
import struct

from dbfread import DBF, __version__ as dbfread_version

from etl.common.dbf import ExactParser, MEMO, bitmap_slice, memo_pointer, needs_bits, unpack
from etl.common.files import digest, write_csv


def binary(data):
    return {'base64': b64encode(data).decode('ascii')}


def snapshot_files(source, destination, entries):
    for entry in entries:
        relative = Path(entry['path'])
        original = (source / relative).resolve(strict=True)
        if not original.is_relative_to(source) or original != source / relative or relative.is_absolute():
            raise ValueError(f"Unsafe inventory path: {relative}")
        copy = destination / relative
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, copy)
        if digest(copy) != entry['sha256_after']:
            raise ValueError(f"Snapshot differs from assessment: {relative}")


def field_value(field, descriptor, raw, parser, memo, block_size, memo_size):
    kind = field['type']
    if kind in MEMO:
        pointer = memo_pointer(raw)
        if not pointer:
            return {'memo_pointer': 0}
        offset = pointer * block_size
        if memo is None or offset < 512 or offset + 8 > memo_size:
            raise ValueError('missing memo file or memo pointer outside file')
        memo.seek(offset)
        signature, length = struct.unpack('>II', memo.read(8))
        if signature not in (0, 1, 2) or offset + 8 + length > memo_size:
            raise ValueError('unsupported memo signature or length')
        data = memo.read(length)
        if len(data) != length:
            raise ValueError('truncated memo payload')
        value = data.decode(parser.encoding, 'strict') if signature == 1 and kind == 'M' and not field['binary'] else binary(data)
        return {'memo_pointer': pointer, 'signature': signature, 'value': value}
    if kind in 'Q0':
        return binary(raw)
    if kind in 'CV':
        return binary(raw) if field['binary'] else raw.decode(parser.encoding, 'strict')
    value = parser.parse(descriptor, raw)
    if value is None:
        return {'source_blank_or_unspecified': binary(raw)}
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, float) and not isfinite(value):
        raise ValueError('nonfinite double')
    if isinstance(value, date):
        return value.isoformat()
    return value
