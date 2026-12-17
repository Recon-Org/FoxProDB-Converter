import argparse
from base64 import b64decode, b64encode
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from etl.common.files import digest
from etl.common.sql import TYPES, identifier, literal

METADATA = {'_migration_id', '_source_file', '_source_recno', '_is_deleted', '_source_unspecified'}
STATES = ('active', 'deleted', 'invalid')


def table_names(paths):
    names, used = {}, set()
    for path in paths:
        base = re.sub(r'\W', '_', PurePosixPath(path).stem.lower())
        if base[0].isdigit():
            base = 't_' + base
        base = base.encode()[:56].decode(errors='ignore')
        name, n = base, 2
        while name in used:
            name, n = f'{base}_{n}', n + 1
        used.add(name)
        names[path] = name
    return names


def copy_row(values):
    return '\t'.join(r'\N' if v is None else str(v).replace('\\', '\\\\').replace(
        '\t', r'\t').replace('\r', r'\r').replace('\n', r'\n') for v in values) + '\n'


def raw_values(fields, values, encoding):
    result, unspecified = [], {}
    for field, value in zip(fields, values, strict=True):
        kind, name = field['type'], field['name']
        if isinstance(value, dict) and 'source_blank_or_unspecified' in value:
            unspecified[name] = value['source_blank_or_unspecified']
            value = None
        elif isinstance(value, dict) and 'source_null' in value:
            unspecified[name] = dict(value['source_null'], null=True)
            value = None
        elif kind in 'CVQ0':
            data = value.encode(encoding, 'strict') if isinstance(value, str) else b64decode(value['base64'], validate=True)
            value = r'\x' + data.hex()
        elif kind in 'MGPW':
            if isinstance(value.get('value'), str):
                value = dict(value, value={'base64': b64encode(value['value'].encode(encoding, 'strict')).decode('ascii')})
            value = json.dumps(value, separators=(',', ':'))
        elif value is None:
            raise ValueError('Unexpected untagged null in Phase 3')
        result.append(value)
    return result + [json.dumps(unspecified, separators=(',', ':'))]
