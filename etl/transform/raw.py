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


def generate(phase3, output):
    phase3, output = phase3.resolve(strict=True), output.resolve()
    if output == phase3 or phase3 in output.parents or output in phase3.parents:
        raise ValueError('Phase 3 input and Phase 4 output must be separate')
    manifest_data = (phase3 / 'manifest.json').read_bytes()
    manifest = json.loads(manifest_data)
    migration = hashlib.sha256(manifest_data).hexdigest()
    assessment = (phase3 / 'source-assessment.json').read_bytes()
    if not manifest['source_and_snapshot_verified'] or hashlib.sha256(assessment).hexdigest() != manifest['assessment_sha256']:
        raise ValueError('Phase 3 source verification or assessment signature mismatch')
    source = json.loads(assessment)
    fields_by_table = defaultdict(list)
    for f in source['fields']:
        fields_by_table[f['table']].append(f)
    expected = {t['path']: t for t in source['tables']}
    tables = manifest['tables']
    if len(tables) != len(expected) or {t['source_file'] for t in tables} != expected.keys() or not tables:
        raise ValueError('Manifest must contain each assessed table exactly once')
    setup = ["SET standard_conforming_strings = on;\nCREATE SCHEMA foxpro_raw;\nCREATE SCHEMA foxpro_migration;\n",
             """CREATE TABLE foxpro_migration.snapshot (
    migration_id text PRIMARY KEY, extracted_at timestamptz NOT NULL,
    assessment_sha256 text NOT NULL, source_consistency text NOT NULL
);
CREATE TABLE foxpro_migration.source_table (
    migration_id text REFERENCES foxpro_migration.snapshot,
    source_file text, raw_table text NOT NULL UNIQUE, archive_sha256 text NOT NULL,
    source_sha256 text NOT NULL, encoding text NOT NULL,
    expected_counts jsonb NOT NULL, source_fields jsonb NOT NULL,
    PRIMARY KEY (migration_id, source_file)
);
CREATE TABLE foxpro_migration.quarantine (
    migration_id text, source_file text, source_recno bigint CHECK (source_recno > 0),
    source_state text NOT NULL CHECK (source_state IN ('active', 'deleted', 'invalid')),
    error_payload jsonb NOT NULL,
    PRIMARY KEY (migration_id, source_file, source_recno),
    FOREIGN KEY (migration_id, source_file) REFERENCES foxpro_migration.source_table
);
"""]
    provenance = [migration, manifest['completed_utc'], manifest['assessment_sha256'], manifest['snapshot_consistency']]
    setup.append('INSERT INTO foxpro_migration.snapshot VALUES (' + ', '.join(map(literal, provenance)) + ');\n')
    source_hashes = {f['path']: f['snapshot'] for f in manifest['files']}
    plan, mapping, checks = [], [], []
    names = table_names(t['source_file'] for t in tables)
    for t in tables:
        relative = t['source_file']
        name = names[relative]
        target = 'foxpro_raw.' + identifier(name)
        fields = sorted(fields_by_table[relative], key=lambda f: f['ordinal'])
        if not t['reconciled'] or [f['name'] for f in fields] != t['fields'] or not fields:
            raise ValueError(f"Unreconciled archive or field definitions: {relative}")
        if METADATA.intersection(t['fields']) or len(t['fields']) != len(set(t['fields'])):
            raise ValueError(f"Ambiguous raw columns: {relative}")
        counts = t['counts']
        if any(counts.get(state, 0) != expected[relative]['counts'].get(state if state != 'invalid' else 'invalid_marker', 0)
               for state in STATES):
            raise ValueError(f"Assessment and archive row totals differ: {relative}")
        archive = (phase3 / t['file']).resolve(strict=True)
        if not archive.is_relative_to(phase3) or digest(archive) != t['sha256']:
            raise ValueError(f"Archive hash or path mismatch: {relative}")
        definitions = [{k: f[k] for k in ('name', 'type', 'length', 'decimal_precision', 'descriptor_hex')} for f in fields]
        meta = [migration, relative, name, t['sha256'], source_hashes[relative], t['encoding'], json.dumps(counts), json.dumps(definitions)]
        setup.append('INSERT INTO foxpro_migration.source_table VALUES (' + ', '.join(map(literal, meta)) + ');\n')
        setup.append(table_sql(target, relative, migration, fields))
        checks.append(validation_sql(target, relative, t, migration))
        plan.append((target, archive, t, fields))
        mapping.extend(dict(source_file=relative, raw_table=name, postgresql_type=TYPES[f['type']], **d)
                       for f, d in zip(fields, definitions, strict=True))
    output.mkdir(parents=True, exist_ok=False)
    schema = ''.join(setup)
    validation = "SET standard_conforming_strings = on;\n" + ''.join(checks)
    (output / 'schema.sql').write_text(schema, encoding='utf-8')
    (output / 'validate.sql').write_text(validation, encoding='utf-8')
    with (output / 'mapping.csv').open('w', encoding='utf-8', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(mapping[0]))
        writer.writeheader()
        writer.writerows(mapping)
    with gzip.open(output / 'load.sql.gz', 'wt', encoding='utf-8', newline='\n', compresslevel=1) as sql:
        sql.write('BEGIN;\n' + schema)
        for target, archive, t, fields in plan:
            print(f"Packaging {t['source_file']}", flush=True)
            columns = ', '.join(map(identifier, ['_source_recno', '_is_deleted', *t['fields'], '_source_unspecified']))
            sql.write(f'COPY {target} ({columns}) FROM STDIN;\n')
            quarantine = []
            for number, state, values in archive_rows(archive, t):
                if isinstance(values, dict) and 'quarantined' in values:
                    quarantine.append(copy_row([migration, t['source_file'], number, state, json.dumps(values)]))
                elif isinstance(values, list) and state in {'active', 'deleted'}:
                    sql.write(copy_row([number, 't' if state == 'deleted' else 'f', *raw_values(fields, values, t['encoding'])]))
                else:
                    raise ValueError(f"Unsupported record payload: {t['source_file']}:{number}")
            sql.write('\\.\n')
            if quarantine:
                sql.write('COPY foxpro_migration.quarantine FROM STDIN;\n')
                sql.writelines(quarantine)
                sql.write('\\.\n')
            if digest(archive) != t['sha256']:
                raise ValueError(f"Archive changed during packaging: {t['source_file']}")
        sql.write(validation + 'COMMIT;\n')
    files = {name: digest(output / name) for name in ('schema.sql', 'validate.sql', 'mapping.csv', 'load.sql.gz')}
    (output / 'package.json').write_text(json.dumps(dict(migration_id=migration, counts=manifest['counts'],
        tables=len(plan), columns=len(mapping), sha256=files), indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('phase3', type=Path)
    cli.add_argument('--output', required=True, type=Path)
    args = cli.parse_args()
    generate(args.phase3, args.output)
