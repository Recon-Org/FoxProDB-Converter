import argparse
from base64 import b64decode
from collections import Counter
import csv
from decimal import Decimal
import json
from pathlib import Path

from etl.common.dbf import MEMO
from etl.common.files import digest, write_csv
from etl.transform.raw import archive_rows


def profile(phase3, phase4):
    pkg = json.loads((phase4 / 'package.json').read_bytes())
    manifest = phase3 / 'manifest.json'
    data = json.loads(manifest.read_bytes())
    assessment = phase3 / 'source-assessment.json'
    if (digest(manifest) != pkg['migration_id'] or not data['success']
            or not data['source_and_snapshot_verified'] or digest(assessment) != data['assessment_sha256']
            or digest(phase4 / 'mapping.csv') != pkg['sha256']['mapping.csv']):
        raise ValueError('Unverified inputs')
    fields = json.loads(assessment.read_bytes())['fields']
    results = []
    for t in data['tables']:
        name = t['source_file']
        print(name, flush=True)
        fs = [f for f in fields if f['table'] == name]
        path = (phase3 / t['file']).resolve(strict=True)
        if (not path.is_relative_to(phase3.resolve()) or digest(path) != t['sha256']
                or [f['name'] for f in fs] != t['fields'] or not t['reconciled']):
            raise ValueError(name)
        stats = [Counter() for f in fs]
        checks = [(i, f['type'], c) for i, (f, c) in enumerate(zip(fs, stats))]
        for number, state, values in archive_rows(path, t):
            if state == 'invalid' or not isinstance(values, list) or len(values) != len(fs):
                raise ValueError((name, number))
            for i, kind, c in checks:
                v = values[i]
                if isinstance(v, dict) and 'source_blank_or_unspecified' in v:
                    c['unspecified'] += 1
                elif isinstance(v, dict) and 'source_null' in v:
                    c['null'] += 1
                elif kind in 'CVQ0' or kind in MEMO:
                    if kind in MEMO:
                        if not v['memo_pointer']:
                            c['zero_pointer'] += 1
                            continue
                        v = v['value']
                    if isinstance(v, dict):
                        c['binary'] += 1
                        size = len(b64decode(v['base64'], validate=True))
                    else:
                        if '\x00' in v:
                            c['nul_text'] += 1
                        if not v.isascii():
                            c['non_ascii'] += 1
                            if v.encode(t['encoding']).decode(t['encoding']) != v:
                                raise ValueError((name, number, i))
                        size = len(v.encode(t['encoding'])) if not v.isascii() else len(v)
                    if size > c['max_bytes']:
                        c['max_bytes'] = size
                elif kind in 'NF':
                    value = Decimal(v)
                    scale = -value.as_tuple().exponent
                    if scale > c['max_scale']:
                        c['max_scale'] = scale
                    if value.adjusted() + 1 > c['integer_digits']:
                        c['integer_digits'] = value.adjusted() + 1
                elif kind == 'L':
                    if type(v) is not bool:
                        raise ValueError((name, number, i))
                    c[str(v)] += 1
                elif kind == 'T' and '.' in v:
                    if v.split('.')[1][3:].strip('0'):
                        raise ValueError((name, number, i))
                    c['fractional_seconds'] += 1
        for f, c in zip(fs, stats):
            if (f.get('parsed', 0) != t['counts'].get('extracted', 0)
                    or c['unspecified'] != f.get('blank_or_unspecified_not_verified_null', 0)
                    or c['null'] != f.get('null', 0)
                    or c['zero_pointer'] != f.get('zero_memo_pointer', 0)):
                raise ValueError((name, f['name'], c))
            results.append(dict(source_file=name, name=f['name'], **c))
    if len(results) != len(fields) or len(results) != pkg['columns']:
        raise ValueError('Incomplete mapping')
    return dict(migration_id=pkg['migration_id'], fields=results)
