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


def export_table(snapshot, output, table, fields):
    relative = table['path']
    if (table['version_hex'] not in {'0x03', '0x30', '0x31', '0x32', '0xF5'} or
            table['encryption_flag'] or table['incomplete_transaction'] or
            sum(f['length'] for f in fields) + 1 != table['record_length'] or
            any(needs_bits(f) or f['type'] not in 'CNFDILTMGPYBVQW0' for f in fields)):
        raise ValueError(f"Unsupported table layout: {relative}")
    path = snapshot / relative
    dbf = DBF(str(path), encoding=table['encoding'], ignore_missing_memofile=True, parserclass=ExactParser)
    if [(d.name, d.type, d.length) for d in dbf.fields] != [(f['name'], f['type'], f['length']) for f in fields]:
        raise ValueError(f"Field descriptors disagree: {relative}")
    parser = ExactParser(dbf)
    bitmap = bitmap_slice(fields)
    slices = [(f, d, f['offset'], f['offset'] + f['length']) for f, d in zip(fields, dbf.fields)]
    memo_ext = '.dct' if path.suffix.lower() == '.dbc' else '.fpt'
    companions = [snapshot / p for p in table['companions'] if Path(p).suffix.lower() == memo_ext]
    if len(companions) > 1:
        raise ValueError(f"Ambiguous memo companion: {relative}")
    data_path = output / 'records' / (relative + '.jsonl.gz')
    data_path.parent.mkdir(parents=True, exist_ok=True)
    counts, memo_counts = Counter(), Counter()
    block_size = memo_size = 0
    memo = None
    with ExitStack() as stack:
        source = stack.enter_context(path.open('rb'))
        export = stack.enter_context(gzip.open(data_path, 'wb', compresslevel=1))
        if companions:
            memo = stack.enter_context(companions[0].open('rb'))
            header = memo.read(512)
            if len(header) != 512 or not (block_size := struct.unpack_from('>H', header, 6)[0]):
                raise ValueError(f"Invalid memo header: {relative}")
            memo_size = companions[0].stat().st_size
        source.seek(table['header_length'])
        width = table['record_length']
        for recno, raw in enumerate(iter(lambda: source.read(width), b''), 1):
            if raw == b'\x1a':
                break
            state = {b' ': 'active', b'*': 'deleted'}.get(raw[:1], 'invalid')
            counts[state] += 1
            name = None
            try:
                if len(raw) != width or state == 'invalid':
                    raise ValueError('invalid record marker or truncated record')
                values = []
                bits = int.from_bytes(raw[bitmap], 'little')
                for field, descriptor, start, end in slices:
                    name = field['name']
                    data = unpack(field, raw[start:end], bits)
                    if data is None:
                        values.append({'source_null': binary(raw[start:end])})
                        continue
                    value = field_value(field, descriptor, data, parser, memo, block_size, memo_size)
                    values.append(value)
                    if field['type'] in MEMO:
                        memo_counts['references' if value['memo_pointer'] else 'zero_pointers'] += 1
                        if 'value' in value:
                            memo_counts['binary_payloads' if isinstance(value['value'], dict) else 'text_payloads'] += 1
                row = [recno, state, values]
                counts['extracted'] += 1
            except (ValueError, UnicodeError, ArithmeticError, struct.error) as exc:
                row = [recno, state, {'quarantined': type(exc).__name__, 'field': name, 'raw': binary(raw)}]
                counts['quarantined'] += 1
            export.write((json.dumps(row, ensure_ascii=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii'))
    verified = Counter()
    with gzip.open(data_path, 'rb') as stream:
        for expected_recno, line in enumerate(stream, 1):
            recno, state, values = json.loads(line)
            if recno != expected_recno or state not in {'active', 'deleted', 'invalid'}:
                raise ValueError(f"Invalid exported provenance: {relative}:{expected_recno}")
            verified[state] += 1
            if isinstance(values, list) and len(values) == len(fields):
                verified['extracted'] += 1
            elif isinstance(values, dict) and 'quarantined' in values:
                verified['quarantined'] += 1
            else:
                raise ValueError(f"Invalid exported row: {relative}:{recno}")
    expected = table['counts']
    reconciled = (verified == counts and counts['active'] == expected['active'] and
                  counts['deleted'] == expected['deleted'] and
                  sum(counts[state] for state in ('active', 'deleted', 'invalid')) == expected['physical'])
    return dict(source_file=relative, file=data_path.relative_to(output).as_posix(), encoding=table['encoding'],
                fields=[f['name'] for f in fields], sha256=digest(data_path), counts=dict(counts),
                memo_counts=dict(memo_counts), reconciled=reconciled)


def run(source, assessment_path, output):
    source, output = source.resolve(strict=True), output.resolve()
    if output == source or source in output.parents or output in source.parents:
        raise ValueError('Output and source directories must be separate')
    assessment_data = assessment_path.read_bytes()
    assessment = json.loads(assessment_data)
    if Path(assessment['source']).resolve() != source or not assessment['tables']:
        raise ValueError('Assessment source mismatch or no assessed tables')
    entries = assessment['inventory']
    expected_paths = {e['path'] for e in entries}
    for table in assessment['tables']:
        if not {table['path'], *table['companions']} <= expected_paths:
            raise ValueError('Table or companion missing from assessed file inventory')
    if expected_paths != {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_file()}:
        raise ValueError('Source file inventory differs from assessment')
    output.mkdir(parents=True, exist_ok=False)
    snapshot = output / 'snapshot'
    print('Copying and verifying the assessed source files', flush=True)
    snapshot_files(source, snapshot, entries)
    (output / 'source-assessment.json').write_bytes(assessment_data)
    exports = []
    for table in assessment['tables']:
        if Path(table['path']).suffix.lower() not in {'.dbf', '.dbc'}:
            raise ValueError('Unexpected assessed table extension')
        print(f"Extracting and reconciling {table['path']}", flush=True)
        fields = sorted((f for f in assessment['fields'] if f['table'] == table['path']), key=lambda f: f['ordinal'])
        exports.append(export_table(snapshot, output, table, fields))
    hashes = []
    for entry in entries:
        relative = entry['path']
        hashes.append(dict(path=relative, expected=entry['sha256_after'],
                           snapshot=digest(snapshot / relative), source_after=digest(source / relative)))
    stable = (expected_paths == {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_file()} and
              all(h['expected'] == h['snapshot'] == h['source_after'] for h in hashes))
    counts, memos = Counter(), Counter()
    for result in exports:
        counts.update(result['counts'])
        memos.update(result['memo_counts'])
    success = stable and all(t['reconciled'] for t in exports) and not counts['quarantined']
    report = dict(completed_utc=datetime.now(timezone.utc).isoformat(), source=str(source),
                  assessment_sha256=digest(output / 'source-assessment.json'),
                  dbfread=dbfread_version, source_and_snapshot_verified=stable,
                  snapshot_consistency='Byte identity verified; application transaction consistency unverified',
                  record_format=['source_recno_1_based', 'state', 'values_in_original_field_order_or_quarantine'],
                  counts=counts, memo_counts=memos, tables=exports, files=hashes, success=success)
    write_csv(output / 'reconciliation.csv', exports)
    with (output / 'manifest.json').open('w', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
    print(json.dumps({'success': success, 'counts': counts, 'memo_counts': memos}), flush=True)
    return 0 if success else 2


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('source', type=Path)
    cli.add_argument('--assessment', type=Path, required=True)
    cli.add_argument('--output', type=Path, required=True)
    args = cli.parse_args()
    raise SystemExit(run(args.source, args.assessment, args.output))
