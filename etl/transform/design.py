import argparse
from collections import defaultdict
import csv
import json
from pathlib import Path
import re

from etl.common.files import digest, write_csv
from etl.common.metadata import base_path, index_fields, load_metadata
from etl.common.sql import TYPES, identifier, literal

RESERVED = {'row_id', 'migration_id', 'source_file', 'source_recno',
            'tableoid', 'xmin', 'cmin', 'xmax', 'cmax', 'ctid'}


def load_names(root):
    path = root / 'names.json'
    names = json.loads(path.read_bytes()) if path.exists() else {}
    if names.keys() - {'tables', 'columns'}:
        raise ValueError('names.json accepts only tables and columns')
    for name in [n for group in names.values() for n in group.values()]:
        if not re.fullmatch(r'[a-z_][a-z0-9_]{0,62}', name) or name in RESERVED:
            raise ValueError(f'Unusable name in names.json: {name!r}')
    return names.get('tables', {}), names.get('columns', {})


def column(field, renames):
    name = renames.get(field, field.lower())
    return 'legacy_' + name if name in RESERVED else name


def target_type(f):
    k = f['source_type']
    if k in 'NF':
        scale = f['scale']
        expected = f"numeric({f['width'] - int(scale > 0)},{scale})"
        if f['target_type'] == 'numeric':
            return 'numeric'
    elif k in 'CVM':
        expected = 'bytea' if (f['nul_text'] or f['binary'] or
                               bytes.fromhex(f['descriptor_hex'])[18] & 4) else 'text'
    else:
        expected = {'D': 'date', 'T': 'timestamp(3) without time zone', 'L': 'boolean', 'I': 'integer',
                    'Y': 'numeric(19,4)', 'B': 'double precision',
                    'Q': 'bytea', 'G': 'bytea', 'P': 'bytea', 'W': 'bytea', '0': 'bytea'}[k]
    if expected != f['target_type']:
        raise ValueError(f"Unexpected type for {f['source_field']}")
    return expected
