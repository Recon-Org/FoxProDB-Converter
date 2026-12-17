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
