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


def specification(f, stats, encoding):
    k, width, scale = f['type'], f['length'], f['decimal_precision']
    c = Counter(stats)
    review = []
    if not f.get('parsed'):
        review.append('Empty table')
    nulls = 'NULL flags and tagged blanks become NULL. Retain _source_unspecified and original bytes.'
    if k in 'CVQ0' or k in MEMO:
        memo = k in MEMO
        binary = k in 'Q0GPW' or f['binary'] or c['binary'] or c['nul_text']
        target = 'bytea' if binary else 'text'
        conversion = 'Decode base64 payload. ' if memo else 'Keep all fixed-width bytes. '
        conversion += 'Keep bytes unchanged.' if binary else f'Decode strictly as {encoding} without trimming.'
        precision = 'Entire payload' if memo else f'{width} source bytes including padding'
        loss = 'Text decoding can alter binary data or reject NUL.' if binary else 'Trimming or substitution alters bytes.'
        validation = 'Compare bytes after reverse conversion. Reject replacement characters introduced by conversion.'
        nulls = ('Zero pointer maps to NULL with raw pointer retained. Preserve empty payloads and signatures.'
                 if memo else 'Preserve all-space values and padding. No NULL substitution.')
        if not binary and c['non_ascii']:
            review.append('Confirm code page')
        if memo and not f.get('memo_payloads_read'):
            review.append('No memo payload observed')
    elif k in 'NF':
        p = width - int(scale > 0)
        if not 0 <= scale < p or c['max_scale'] > scale or c['integer_digits'] > p - scale:
            target, precision = 'numeric', 'Unconstrained because stored values exceed the declared precision'
            review.append('Values exceed declared precision')
        else:
            target = f'numeric({p},{scale})'
            precision = f'{p - scale} integral digits and {scale} decimal places'
        conversion = 'Cast exact raw numeric only after checking fit.'
        loss = 'Floating point or automatic scale rounding can change amounts.'
        validation = 'Reject overflow and extra scale. Compare exact values and totals by source.'
    elif k == 'I':
        target, precision = 'integer', 'Signed 32 bit'
        conversion, loss = 'Copy integer unchanged.', 'Narrowing may overflow.'
        validation = 'Check signed range and exact equality.'
        if any(v is not None and not -2**31 <= int(v) < 2**31 for v in (f['minimum'], f['maximum'])):
            raise ValueError('Integer overflow')
    elif k == 'Y':
        target, precision = 'numeric(19,4)', 'Four decimal places'
        conversion, loss = 'Copy exact value unchanged.', 'Floating point can change amounts.'
        validation = 'Compare exact values and totals by source.'
    elif k == 'B':
        target, precision = 'double precision', 'IEEE 754 double'
        conversion, loss = 'Copy the double unchanged.', 'Rounding for display can hide differences.'
        validation = 'Compare exact binary values.'
    elif k in ('D', 'T'):
        target = 'date' if k == 'D' else 'timestamp(3) without time zone'
        precision = 'Calendar day' if k == 'D' else 'Milliseconds'
        conversion = 'Copy typed value unchanged. Preserve the year and local clock.'
        loss = 'Year correction, zone conversion or truncation can change the value.'
        validation = 'Compare all calendar and time components. Review unusual years separately.'
        if any(v and not '1900' <= v[:4] <= '2100' for v in (f['minimum'], f['maximum'])):
            review.append('Year outside 1900-2100')
    elif k == 'L':
        target, precision = 'boolean', 'True, false or unspecified'
        conversion, loss = 'Copy true and false exactly.', 'Defaulting blanks to false loses state.'
        validation = 'Compare each state by record and reconcile all three counts.'
        if c['True'] + c['False'] + c['unspecified'] + c['null'] != f.get('parsed', 0):
            raise ValueError('Logical counts differ')
    else:
        raise ValueError(f'Unassessed source type {k}')
    return dict(target_type=target, conversion=conversion, precision=precision, potential_loss=loss,
                null_handling=nulls, validation=validation, review=' | '.join(review))


def write_mapping(phase3, phase4, output, scanned):
    output = output.resolve()
    if digest(phase3 / 'manifest.json') != scanned['migration_id']:
        raise ValueError('Snapshot changed')
    with (phase4 / 'mapping.csv').open(encoding='utf8', newline='') as stream:
        raw = list(csv.DictReader(stream))
    source = json.loads((phase3 / 'source-assessment.json').read_bytes())
    for protected in (phase3, phase4, Path(source['source'])):
        if output.is_relative_to(protected.resolve()):
            raise ValueError('Output must be separate from migration inputs')
    encodings = {t['path']: t['encoding'] for t in source['tables']}
    definitions = {(f['table'], f['name']): f for f in source['fields']}
    rows = []
    for r, stats in zip(raw, scanned['fields'], strict=True):
        key = r['source_file'], r['name']
        f = definitions.pop(key)
        if (key != (stats['source_file'], stats['name'])
                or any(r[k] != str(f[k]) for k in ('type', 'length', 'decimal_precision', 'descriptor_hex'))):
            raise ValueError(f'Field mismatch {key}')
        encoding = encodings[key[0]]
        rule = specification(f, stats, encoding)
        rows.append(dict(source_file=key[0], source_field=key[1], source_type=f['type'],
                         width=f['length'], scale=f['decimal_precision'], raw_type=r['postgresql_type'],
                         target_table=r['raw_table'], target_field=key[1], **rule,
                         encoding=encoding, records=f.get('parsed', 0), minimum=f['minimum'], maximum=f['maximum'],
                         empty_or_unspecified=f.get('empty_or_unspecified', 0),
                         **{k: stats.get(k, 0) for k in ('unspecified', 'null', 'zero_pointer', 'nul_text', 'binary',
                            'non_ascii', 'max_bytes', 'max_scale', 'integer_digits', 'fractional_seconds',
                            'True', 'False')}, descriptor_hex=f['descriptor_hex']))
    if definitions or not rows:
        raise ValueError('Missing fields')
    output.mkdir(parents=True, exist_ok=False)
    write_csv(output / 'mapping.csv', rows)
    (output / 'mapping.json').write_text(json.dumps(dict(migration_id=scanned['migration_id'],
        fields=rows), indent=2), encoding='utf8')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('phase3', type=Path)
    cli.add_argument('phase4', type=Path)
    cli.add_argument('--output', required=True, type=Path)
    args = cli.parse_args()
    write_mapping(args.phase3, args.phase4, args.output, profile(args.phase3, args.phase4))
