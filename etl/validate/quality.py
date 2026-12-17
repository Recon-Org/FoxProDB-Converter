from collections import Counter, defaultdict
from contextlib import ExitStack
import csv
from datetime import date
from hashlib import sha256
import json
from pathlib import Path
import struct

from etl.common.dbf import MEMO, active, bitmap_slice, bounds, is_blank, memo_pointer, unpack
from etl.common.files import digest, opened, write_csv
from etl.common.metadata import load_metadata


def inputs(root):
    phase = root / 'phase3'
    manifest = json.loads((phase / 'manifest.json').read_bytes())
    migration = digest(phase / 'manifest.json')
    mapping = json.loads((root / 'phase5/specification/mapping.json').read_bytes())
    if not manifest['success'] or migration != mapping['migration_id'] or not manifest['source_and_snapshot_verified']:
        raise ValueError('Snapshot identity mismatch')
    if digest(phase / 'source-assessment.json') != manifest['assessment_sha256']:
        raise ValueError('Assessment mismatch')
    source = json.loads((phase / 'source-assessment.json').read_bytes())
    snap = phase / 'snapshot'
    for item in manifest['files']:
        path = (snap / item['path']).resolve(strict=True)
        if not path.is_relative_to(snap.resolve()) or digest(path) != item['snapshot']:
            raise ValueError(item['path'])
    return snap, source, mapping


def year_of(kind, v):
    if kind == 'D':
        return int(v[:4]) if v.strip(b' 0') else None
    day, ms = struct.unpack('<II', v)
    if ms >= 86400000 or (not day and ms):
        raise ValueError('Invalid millisecond component')
    return date.fromordinal(day - 1721425).year if day else None


def scan_table(snap, t, fields, dates):
    table = t['path']
    print(table, flush=True)
    checks = [(f, f['name'], f['type'], bounds(f), f['binary']) for f in fields if f['type'] != '0']
    bitmap = bitmap_slice(fields)
    counts, examples = Counter(), defaultdict(list)
    def hit(category, field, n):
        key = category, field
        counts[key] += 1
        if counts[key] <= 3:
            examples[key].append(n)
    with ExitStack() as stack:
        data = opened(stack, snap / table)
        memo = None
        for name in t['companions']:
            if Path(name).suffix.lower() in ('.fpt', '.dct'):
                memo = opened(stack, snap / name)
                block = int.from_bytes(memo[6:8], 'big')
        start, width = t['header_length'], t['record_length']
        seen, repeated, raw_repeats = {}, set(), set()
        for index in range(t['counts']['physical']):
            pos = start + width * index
            row = data[pos:pos+width]
            n = index + 1
            if len(row) != width or row[:1] not in (b'*', b' '):
                raise ValueError((table, n))
            deleted = row[:1] == b'*'
            if deleted:
                hit('deleted', '*', n)
            parts = []
            last = 1
            bits = int.from_bytes(row[bitmap], 'little')
            for definition, field, kind, sl, binary in checks:
                v = unpack(definition, row[sl], bits)
                if v is None:
                    continue
                if kind == 'Q' or kind in 'CV' and binary:
                    hit('binary', field, n)
                elif kind in 'CV':
                    if b'\0' in v:
                        hit('nul', field, n)
                    if kind == 'C' and v.endswith(b' '):
                        hit('padding' if v.strip(b' ') else 'spaces', field, n)
                    if v.startswith(b' ') and v.strip(b' '):
                        hit('leading', field, n)
                    if not v.isascii():
                        hit('encoding', field, n)
                elif kind in ('D', 'T'):
                    year = year_of(kind, v)
                    if year is None:
                        hit('blank_date', field, n)
                    elif not 1900 <= year <= 2100:
                        hit('year', field, n)
                        dates.append(dict(table=table, field=field, recno=n, year=year, deleted=deleted))
                elif kind in 'NF' and not v.strip(b' \0'):
                    hit('blank_numeric', field, n)
                elif kind == 'L' and v in (b'?', b' '):
                    hit('blank_logical', field, n)
                elif kind in MEMO:
                    parts.append(row[last:sl.start])
                    last = sl.stop
                    ptr = memo_pointer(v)
                    if not ptr:
                        hit('zero_pointer', field, n)
                        parts.append(b'0')
                        continue
                    offset = ptr * block
                    sig, size = struct.unpack_from('>II', memo, offset)
                    payload = memo[offset+8:offset+8+size]
                    if len(payload) != size or sig not in (0, 1, 2):
                        raise ValueError((table, field, n))
                    parts.extend((b'1', memo[offset:offset+8], payload))
                    if binary or sig != 1 or kind != 'M':
                        hit('binary', field, n)
                    else:
                        if not payload.isascii():
                            hit('encoding', field, n)
                        if b'\0' in payload:
                            hit('nul', field, n)
            if deleted:
                continue
            key = sha256(b''.join(parts) + row[last:]).digest()
            first = seen.setdefault(key, n)
            if first != n:
                if first not in repeated:
                    hit('content_duplicate', '*', first)
                    repeated.add(first)
                hit('content_duplicate', '*', n)
                p = start + width * (first - 1)
                original = data[p:p+width]
                if row == original:
                    if first not in raw_repeats:
                        hit('raw_duplicate', '*', first)
                        raw_repeats.add(first)
                    hit('raw_duplicate', '*', n)
                else:
                    prior = seen.setdefault(row, n)
                    if prior != n:
                        if prior not in raw_repeats:
                            hit('raw_duplicate', '*', prior)
                            raw_repeats.add(prior)
                        hit('raw_duplicate', '*', n)
    return [dict(category=k, table=table, field=f, records=count, examples=examples[k,f])
            for (k, f), count in counts.items()]


def scan(root):
    snap, source, mapping = inputs(root)
    dates, issues = [], []
    for t in source['tables']:
        fields = [f for f in source['fields'] if f['table'] == t['path']]
        issues.extend(scan_table(snap, t, fields, dates))
    return dict(migration_id=mapping['migration_id'], issues=issues, dates=dates)


def keys(root, snap, source):
    load_metadata(root)
    with (root / 'phase2-final/relationships.csv').open(encoding='utf8') as stream:
        relations = list(csv.DictReader(stream))
    definitions = defaultdict(list)
    for r in relations:
        definitions[r['parent_table'], tuple(json.loads(r['parent_fields']))].append(r)
    types = {(f['table'], f['name']): f['type'] for f in source['fields']}
    def blank(table, fields, parts):
        return any(is_blank(types[table, f], x) for f, x in zip(fields, parts))
    issues, summary = [], []
    for (table, fields), checks in definitions.items():
        print(table, fields, flush=True)
        seen, repeated, forms = {}, set(), {}
        dup_count, samples = 0, []
        for n, parts in active(snap, source, table, fields):
            if blank(table, fields, parts):
                continue
            k = b''.join(parts)
            first = seen.setdefault(k, n)
            if first != n:
                if first not in repeated:
                    repeated.add(first)
                    dup_count += 1
                    if not samples:
                        samples.append(first)
                dup_count += 1
                if len(samples) < 3:
                    samples.append(n)
            if len(fields) == 1:
                forms.setdefault(k.strip().upper(), set()).add(k)
        summary.append(dict(table=table, fields=fields, distinct=len(seen),
                            repeated_keys=len(repeated), rows_in_repeats=dup_count))
        if dup_count:
            issues.append(dict(category='candidate', table=table, field=','.join(fields),
                               records=dup_count, examples=samples, groups=len(repeated)))
        collisions = {k for group in forms.values() if len(group)>1 for k in group}
        if collisions:
            hits = [n for n,(k,) in active(snap, source, table, fields) if k in collisions]
            issues.append(dict(category='collision', table=table, field=fields[0],
                               records=len(hits), examples=hits[:3]))
        for r in checks:
            expected = json.loads(r['parent_profile'])
            if len(seen) != expected['distinct_nonblank'] or len(repeated) != expected['duplicate_key_values']:
                raise ValueError(r['id'])
            missing, ambig = int(r['unmatched_nonblank_records']), int(r['ambiguous_parent_match_records'])
            child = r['child_table']
            if not (missing or ambig):
                continue
            names = json.loads(r['child_fields'])
            counts, examples = Counter(), defaultdict(list)
            for n, parts in active(snap, source, child, names):
                if blank(child, names, parts):
                    continue
                first = seen.get(b''.join(parts))
                if first is not None and first not in repeated:
                    continue
                category = 'unmatched' if first is None else 'ambiguous'
                counts[category] += 1
                if counts[category] <= 3:
                    examples[category].append(n)
            if (counts['unmatched'], counts['ambiguous']) != (missing, ambig):
                raise ValueError(r['id'])
            for category, count in counts.items():
                issues.append(dict(category=category, table=child, field=','.join(names), records=count,
                                   examples=examples[category], relationship=r['id'],
                                   proposed_parent=table+' ('+','.join(fields)+')'))
    return dict(issues=issues, keys=summary)

RULES = {
    'padding': ('low', 'Trimming changes byte comparisons', 'Keep fixed-width padding'),
    'spaces': ('medium', 'Blank may be meaningful', 'Confirm optionality before treating as missing'),
    'leading': ('medium', 'Leading whitespace may distinguish identifiers', 'Check alignment and matching rules'),
    'encoding': ('medium', 'Wrong code page can change characters', 'Verify the code page against application display'),
    'blank_date': ('medium', 'Unknown date could become a real date', 'Keep tagged blanks separate'),
    'year': ('high', 'Atypical year can distort periods', 'Verify against original document before correction'),
    'blank_numeric': ('high', 'Zero substitution changes totals', 'Keep unspecified distinct from zero'),
    'blank_logical': ('medium', 'Default false loses unknown state', 'Preserve unspecified marker'),
    'zero_pointer': ('medium', 'Absent memo may be optional', 'Preserve pointer and confirm expected content'),
    'binary': ('high', 'Text conversion can corrupt bytes', 'Preserve binary payload and signature'),
    'nul': ('high', 'Embedded NUL prevents text projection', 'Keep bytes intact in bytea'),
    'deleted': ('high', 'Filtering or restoring alters snapshot state', 'Preserve row and flag'),
    'raw_duplicate': ('high', 'Deduplication may remove legitimate repetitions', 'Compare record provenance and retain all'),
    'content_duplicate': ('high', 'Identical content may represent separate events', 'Review physical records without merging'),
    'candidate': ('high', 'Uniqueness enforcement would reject rows', 'Review key scope and index filters'),
    'collision': ('high', 'Case or whitespace normalization merges identifiers', 'Keep original identifiers'),
    'unmatched': ('medium', 'An inferred join may drop rows', 'Check source-specific lookup before enforcement'),
    'ambiguous': ('high', 'A join can multiply rows and amounts', 'Resolve key scope before joining'),
}


def publish(folder, scanned, checks, mapping):
    if scanned['migration_id'] != mapping['migration_id']:
        raise ValueError('Phase 5 and scan differ')
    counts = {(i['table'], i['field'], i['category']): i['records'] for i in scanned['issues']}
    for f in mapping['fields']:
        if f['source_type'] == '0':
            continue
        def count(k):
            return counts.get((f['source_file'], f['source_field'], k), 0)
        for key, actual in [('zero_pointer', count('zero_pointer')), ('binary', count('binary')),
                            ('non_ascii', count('encoding')), ('nul_text', count('nul')),
                            ('unspecified', sum(count(k) for k in ['blank_date','blank_numeric','blank_logical']))]:
            if f[key] != actual:
                raise ValueError((f['source_file'], f['source_field'], key, actual, f[key]))
    issues, registry = [], []
    for x in scanned['issues'] + checks['issues']:
        risk, impact, proposal = RULES[x['category']]
        ident = f'Q{len(issues)+1:04}'
        approval = 'Explicit approval before any change'
        issues.append(dict(issue_id=ident, **x, risk=risk, impact=impact, proposed_resolution=proposal,
                           approval=approval))
        refs = [f"{x['table']}#{n}/{x['field']}" for n in x['examples']]
        registry.append(dict(issue_id=ident, table=x['table'], field=x['field'],
                             original_value=refs, transformation_rule='Preserve unchanged',
                             resulting_value=refs, justification=impact,
                             proposed_action=proposal, status='No change applied', approval=approval))
    date_ids = {(x['table'], x['field']): x['issue_id'] for x in issues if x['category']=='year'}
    for item in scanned['dates']:
        item['issue_id'] = date_ids[item['table'], item['field']]
    write_csv(folder / 'issues.csv', issues)
    write_csv(folder / 'transformations.csv', registry)
    write_csv(folder / 'date_review.csv', scanned['dates'])
    write_csv(folder / 'candidate_keys.csv', checks['keys'])
    report = dict(migration_id=mapping['migration_id'], issues=issues, keys=checks['keys'],
                  date_review=scanned['dates'], transformations=registry)
    (folder / 'quality.json').write_text(json.dumps(report, indent=2), encoding='utf8')


if __name__ == '__main__':
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('reports', type=Path)
    args = cli.parse_args()
    root = args.reports.resolve(strict=True)
    folder = root / 'phase6'
    if folder.exists() or folder.is_symlink():
        cli.error('Use a fresh phase6 output directory')
    scanned = scan(root)
    snap, source, mapping = inputs(root)
    if folder.is_relative_to(Path(source['source']).resolve()):
        cli.error('Output under source directory')
    checks = keys(root, snap, source)
    folder.mkdir()
    publish(folder, scanned, checks, mapping)
