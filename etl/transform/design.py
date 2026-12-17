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


def source_indexes(root):
    result = defaultdict(list)
    for index in load_metadata(root)['indexes']:
        result[base_path(index['index_file'])].append(index['expression'])
    return result


def design(root):
    phase4 = root / 'phase4'
    package = json.loads((phase4 / 'package.json').read_bytes())
    mapping = json.loads((root / 'phase5/specification/mapping.json').read_bytes())
    quality = json.loads((root / 'phase6/quality.json').read_bytes())
    mid = digest(root / 'phase3/manifest.json')
    if any(d['migration_id'] != mid for d in (package, mapping, quality)):
        raise ValueError('Inconsistent migration IDs')
    for name in ('schema.sql', 'mapping.csv'):
        if digest(phase4 / name) != package['sha256'][name]:
            raise ValueError(name)
    manifest = json.loads((root / 'phase3/manifest.json').read_bytes())
    counts = {t['source_file']: t['counts'] for t in manifest['tables']}
    with (phase4 / 'mapping.csv').open(encoding='utf8') as stream:
        raw = list(csv.DictReader(stream))
    renamed_tables, renamed_columns = load_names(root)
    expressions = source_indexes(root)
    tables, columns = defaultdict(list), []
    if len(raw) != package['columns']:
        raise ValueError('Column inventory mismatch')
    for r, f in zip(raw, mapping['fields'], strict=True):
        stem, name = r['raw_table'], r['name']
        if (r['source_file'], name, stem, r['type'], int(r['length']), int(r['decimal_precision']),
            r['descriptor_hex'], TYPES[r['type']]) != (f['source_file'], f['source_field'],
            f['target_table'], f['source_type'], f['width'], f['scale'], f['descriptor_hex'], f['raw_type']):
            raise ValueError(f'Field mismatch {stem}.{name}')
        db = r['source_file'].lower().endswith('.dbc')
        destination = 'foxpro_raw.' + stem if db else 'production.' + renamed_tables.get(stem, stem)
        spec = dict(source_file=r['source_file'], source_field=name, raw_table='foxpro_raw.'+stem,
                    source_type=f['source_type'], width=f['width'], scale=f['scale'],
                    raw_type=f['raw_type'], destination=destination, column=name if db else None if r['type'] == '0' else column(name, renamed_columns),
                    sql_type=f['raw_type'] if db else target_type(f),
                    conversion='Retain catalog metadata in raw' if db else f['conversion'],
                    null_handling='Preserve raw state' if db else f['null_handling'],
                    review=f['review'], validation=f['validation'] if not db else 'Compare with DBC archive')
        columns.append(spec)
        tables[stem].append(spec)
    unknown = set(renamed_tables) - set(tables) | set(renamed_columns) - {c['source_field'] for c in columns}
    if unknown:
        raise ValueError(f'names.json refers to missing tables or fields: {sorted(unknown)}')
    if len({f[0]['destination'] for f in tables.values()}) != len(tables):
        raise ValueError('Two tables share a production name')
    ddl = ['-- Design rehearsal only. Requires the matching Phase 4 schema.','BEGIN;',
           'CREATE SCHEMA production;']
    catalog, edges = [], ['erDiagram']
    for stem, fields in tables.items():
        src, dest = fields[0]['source_file'], fields[0]['destination']
        db = dest.startswith('foxpro_raw.')
        typed = {f['source_field']: f['column'] for f in fields if f['column']}
        if len(set(typed.values())) != len(typed):
            raise ValueError(f'Two fields of {src} share a column name')
        indexes = [] if db else list(dict.fromkeys(
            tuple(typed[n] for n in index_fields(e, typed)) for e in expressions[base_path(src)]))
        indexes = [i for i in indexes if i]
        catalog.append(dict(source_file=src, destination=dest, columns=len(fields),
                            active=counts[src].get('active', 0), deleted=counts[src].get('deleted', 0),
                            purpose='Database metadata only' if db else 'Typed projection of '+src,
                            indexes=indexes))
        if db:
            continue
        definitions = ['row_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY',
                       'migration_id text NOT NULL CHECK (migration_id = '+literal(mid)+')',
                       'source_file text NOT NULL CHECK (source_file = '+literal(src)+')',
                       'source_recno bigint NOT NULL UNIQUE CHECK (source_recno > 0)',
                       'FOREIGN KEY (migration_id, source_file) REFERENCES foxpro_migration.source_table',
                       'FOREIGN KEY (source_recno) REFERENCES foxpro_raw.'+identifier(stem)+' (_source_recno)']
        definitions.extend(identifier(f['column'])+' '+f['sql_type'] for f in fields if f['column'])
        ddl.append('CREATE TABLE '+dest+' (\n    '+',\n    '.join(definitions)+'\n);')
        for index in indexes:
            names = ', '.join(map(identifier, index))
            ddl.append(f'CREATE INDEX ON {dest} ({names});')
        name = dest.split('.')[1]
        edges.extend([f'    source_table ||--o{{ {name} : catalog',
                      f'    raw_{stem} ||--o| {name} : provenance'])
    ddl.append('COMMIT;')
    return dict(migration_id=mid, tables=catalog, columns=columns), '\n'.join(ddl), '\n'.join(edges)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('reports', type=Path)
    args = cli.parse_args()
    spec, sql, diagram = design(args.reports)
    out = args.reports / 'phase7'
    out.mkdir()
    for name in ('columns', 'tables'):
        write_csv(out / (name+'.csv'), spec[name])
    for name, body in [('design.json',json.dumps(spec, indent=2)), ('proposal.sql',sql), ('lineage.mmd',diagram)]:
        (out / name).write_text(body+'\n', encoding='utf8')
