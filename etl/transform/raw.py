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


def table_sql(target, relative, migration_id, fields):
    columns = [
        f"_migration_id text NOT NULL DEFAULT {literal(migration_id)} CHECK (_migration_id = {literal(migration_id)})",
        f"_source_file text NOT NULL DEFAULT {literal(relative)} CHECK (_source_file = {literal(relative)})",
        '_source_recno bigint PRIMARY KEY CHECK (_source_recno > 0)',
        '_is_deleted boolean NOT NULL',
        '_source_unspecified jsonb NOT NULL',
    ]
    columns += [f"{identifier(f['name'])} {TYPES[f['type']]}" for f in fields]
    return f"CREATE TABLE {target} (\n    " + ',\n    '.join(columns) + '\n);\n'


def validation_sql(target, relative, table, migration):
    delimiter = '$validate$'
    while delimiter in relative or delimiter in target:
        delimiter = delimiter[:-1] + '_$'
    counts = table['counts']
    total = sum(counts.get(s, 0) for s in STATES)
    return f"""
DO {delimiter}
BEGIN
    IF EXISTS (
        SELECT 1 FROM (
            SELECT count(*) n, count(*) FILTER (WHERE _is_deleted) deleted,
                   min(_source_recno) lo, max(_source_recno) hi FROM {target}
        ) r CROSS JOIN (
            SELECT count(*) n, count(*) FILTER (WHERE source_state = 'deleted') deleted,
                   count(*) FILTER (WHERE source_state = 'invalid') invalid,
                   min(source_recno) lo, max(source_recno) hi
            FROM foxpro_migration.quarantine
            WHERE migration_id = {literal(migration)} AND source_file = {literal(relative)}
        ) q
        WHERE r.n <> {counts.get('extracted', 0)} OR q.n <> {counts.get('quarantined', 0)}
           OR r.deleted + q.deleted <> {counts.get('deleted', 0)} OR q.invalid <> {counts.get('invalid', 0)}
           OR (r.n + q.n > 0 AND (least(r.lo, q.lo) <> 1 OR greatest(r.hi, q.hi) <> {total}))
    ) OR EXISTS (
        SELECT 1 FROM foxpro_migration.quarantine q JOIN {target} r ON r._source_recno = q.source_recno
        WHERE q.migration_id = {literal(migration)} AND q.source_file = {literal(relative)}
    ) THEN
        RAISE EXCEPTION 'Record reconciliation failed for %', {literal(relative)};
    END IF;
END
{delimiter};
"""


def archive_rows(archive, table):
    observed = Counter()
    with gzip.open(archive, 'rb') as stream:
        for expected, line in enumerate(stream, 1):
            number, state, values = json.loads(line)
            if number != expected or state not in STATES:
                raise ValueError(f"Invalid record provenance: {table['source_file']}:{expected}")
            observed[state] += 1
            observed['quarantined' if isinstance(values, dict) else 'extracted'] += 1
            yield number, state, values
    if observed != Counter(table['counts']):
        raise ValueError(f"Archive counts differ from manifest: {table['source_file']}")
