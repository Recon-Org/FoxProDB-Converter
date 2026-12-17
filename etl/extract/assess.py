import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import date, datetime, timezone
from decimal import Decimal
import hashlib
from itertools import islice
import os
from pathlib import Path
import struct
import sys

import dbfread
from dbfread import DBF
from dbfread.codepages import guess_encoding

from etl.common.dbf import ExactParser, FORMATS, MEMO, VFP, assign_bits, bitmap_slice, memo_pointer, needs_bits, unpack
from etl.common.files import digest
from etl.extract.assess_report import SOURCES, write_reports

LIMIT = 100_000


class Profile:
    def __init__(self):
        self.counts = Counter()
        self.seen = set()
        self.capped = False
        self.low = self.high = None

    def add(self, value, active):
        self.counts['parsed'] += 1
        empty = value is None or value == '' or value == b''
        if empty:
            self.counts['empty_or_unspecified'] += 1
        if active:
            self.counts['active_parsed'] += 1
            if empty:
                self.counts['active_empty_or_unspecified'] += 1
            if not self.capped:
                canonical = str(value)
                if isinstance(value, Decimal):
                    sign, digits, exponent = value.as_tuple()
                    while digits and digits[-1] == 0:
                        digits, exponent = digits[:-1], exponent + 1
                    canonical = str((sign, digits, exponent)) if digits else '0'
                token = hashlib.sha256(type(value).__name__.encode() + b':' +
                                       (value if isinstance(value, bytes) else canonical.encode())).digest()
                if len(self.seen) < LIMIT:
                    self.seen.add(token)
                elif token not in self.seen:
                    self.capped = True
        if isinstance(value, (Decimal, int, date)) and not isinstance(value, bool):
            self.low = value if self.low is None else min(self.low, value)
            self.high = value if self.high is None else max(self.high, value)

    def report(self, active_count):
        return dict(self.counts, active_distinct_values_including_empty_and_unspecified=len(self.seen),
                    active_repeated_values_count=None if self.capped else self.counts['active_parsed'] - len(self.seen),
                    distinct_is_lower_bound=self.capped, minimum=self.low, maximum=self.high,
                    potential_key=(active_count > 0 and not self.capped and
                                   self.counts['active_parsed'] == active_count and
                                   not self.counts['active_empty_or_unspecified'] and
                                   len(self.seen) == active_count))


def proposed_type(kind, binary):
    return {'C': 'BYTEA' if binary else 'TEXT', 'N': 'NUMERIC', 'F': 'NUMERIC',
            'I': 'INTEGER', 'Y': 'NUMERIC(19,4)', 'B': 'DOUBLE PRECISION',
            'D': 'DATE', 'T': 'TIMESTAMP WITHOUT TIME ZONE', 'L': 'BOOLEAN',
            'M': 'BYTEA' if binary else 'TEXT', 'G': 'BYTEA', 'P': 'BYTEA',
            'V': 'BYTEA' if binary else 'TEXT', 'Q': 'BYTEA', 'W': 'BYTEA', '0': 'internal bitmap; no target proposal'}.get(kind, 'UNVERIFIED')


def assess_table(path, rel, companions, encoding):
    result = dict(path=rel, name=path.stem, companions=companions, errors=[], limitations=[],
                  counts=dict(physical=0, active=0, deleted=0, invalid_marker=0,
                              fully_parsed=0, active_fully_parsed=0, deleted_fully_parsed=0))
    fields, issues = [], Counter()
    profiles = []
    with ExitStack() as stack:
        stream = stack.enter_context(path.open('rb'))
        header = stream.read(32)
        if len(header) != 32:
            raise ValueError('truncated 32-byte DBF header')
        version = header[0]
        count, hlen, rlen = struct.unpack_from('<IHH', header, 4)
        result.update(version_hex=f'0x{version:02X}', format=FORMATS.get(version, 'UNSUPPORTED'),
                      declared_records=count, header_length=hlen, record_length=rlen,
                      language_driver=header[29], table_flags=header[28],
                      incomplete_transaction=header[14], encryption_flag=header[15])
        size = path.stat().st_size
        if hlen < 33 or hlen > size or rlen < 1:
            raise ValueError('invalid header/record length')
        try:
            selected_encoding = encoding or guess_encoding(header[29])
            encoding_verified = bool(encoding or header[29])
        except LookupError:
            selected_encoding, encoding_verified = 'ascii', False
        offset = 1
        while stream.tell() < hlen:
            descriptor = stream.read(1)
            if descriptor == b'\r':
                break
            descriptor += stream.read(31)
            if len(descriptor) != 32 or stream.tell() > hlen:
                raise ValueError('truncated field descriptor or missing terminator')
            name = descriptor[:11].split(b'\0')[0].decode(selected_encoding, errors='backslashreplace')
            kind = chr(descriptor[11])
            length = descriptor[16]
            if kind == 'C' and version not in VFP:
                length += descriptor[17] * 256
            flags = descriptor[18] if version in VFP else None
            field = dict(table=rel, ordinal=len(fields), name=name, type=kind,
                         length=length, decimal_precision=descriptor[17], offset=offset,
                         descriptor_hex=descriptor.hex(), flags=flags,
                         nullable=bool(flags & 2) if flags is not None else None,
                         binary=bool(flags & 4) if flags is not None else None,
                         autoincrement_next=struct.unpack_from('<i', descriptor, 19)[0]
                         if flags is not None and flags & 12 == 12 else None,
                         autoincrement_step=descriptor[23]
                         if flags is not None and flags & 12 == 12 else None)
            field['proposed_postgresql_type'] = proposed_type(kind, field['binary'])
            fields.append(field)
            profiles.append(Profile())
            offset += length
        else:
            raise ValueError('missing field descriptor terminator')
        result['field_count'] = len(fields)
        if offset != rlen:
            result['errors'].append('field widths do not reconcile with record length')
        if len({f['name'] for f in fields}) != len(fields):
            result['errors'].append('duplicate field names')
        if header[14] or header[15]:
            result['errors'].append('incomplete transaction or encryption flag set')
        assign_bits(fields)
        result.update(encoding=selected_encoding, encoding_basis='user override' if encoding else
                      'header mapping; semantic correctness UNVERIFIED', encoding_verified=False)
        if not encoding_verified:
            result['limitations'].append('unknown/zero code page: ASCII only; non-ASCII fails strictly')
        memo_needed = any(f['type'] in MEMO for f in fields)
        memo_ext = '.dct' if path.suffix.lower() == '.dbc' else '.fpt'
        memos = [path.parent / Path(p).name for p in companions if Path(p).suffix.lower() == memo_ext]
        result['memo_required'] = memo_needed
        result['memo_status'] = 'not required'
        memo, blocksize, memo_size = None, 0, 0
        if memo_needed:
            result['memo_status'] = 'missing'
            if len(memos) == 1:
                try:
                    memo = stack.enter_context(memos[0].open('rb'))
                    mh = memo.read(512)
                    if len(mh) < 512:
                        raise ValueError('short memo header')
                    blocksize = struct.unpack_from('>H', mh, 6)[0]
                    if not blocksize:
                        raise ValueError('zero memo block size')
                    memo_size = memos[0].stat().st_size
                    result.update(memo_status='header readable; pointers checked during scan', memo_block_size=blocksize)
                except (OSError, ValueError) as exc:
                    memo = None
                    result['memo_status'] = f'unreadable: {type(exc).__name__}'
            elif len(memos) > 1:
                result['memo_status'] = 'ambiguous companions'
        try:
            table = DBF(str(path), encoding=selected_encoding, ignore_missing_memofile=True,
                        char_decode_errors='strict', parserclass=ExactParser)
            parser = ExactParser(table)
            parser_fields = table.fields
            if len(parser_fields) != len(fields):
                raise ValueError('library field count mismatch')
            result['library_header_compatible'] = True
        except Exception as exc:
            result['library_header_compatible'] = False
            result['errors'].append(f'dbfread header: {type(exc).__name__}; values redacted')
            parser, parser_fields = None, []
        supported = version in {3, 0x30, 0x31, 0x32, 0xF5} and offset == rlen and not header[15]
        if not supported:
            result['limitations'].append('unsupported format/layout/encryption: physical counts only')
        unsupported_fields = {i for i, f in enumerate(fields) if needs_bits(f)}
        if unsupported_fields:
            result['limitations'].append('nullable or variable-length fields without a usable NULL bitmap are unprofiled')
        bitmap = bitmap_slice(fields)
        rows = set()
        duplicate_rows, rows_capped = 0, False
        stream.seek(hlen)
        while True:
            raw = stream.read(rlen)
            if not raw or raw == b'\x1a':
                break
            if len(raw) != rlen:
                result['trailing_bytes'] = len(raw)
                result['errors'].append('partial trailing record or unexpected trailer')
                break
            counts = result['counts']
            counts['physical'] += 1
            marker = raw[:1]
            if marker not in (b' ', b'*'):
                counts['invalid_marker'] += 1
                continue
            active = marker == b' '
            counts['active' if active else 'deleted'] += 1
            if active and not rows_capped:
                digest = hashlib.sha256(raw[1:]).digest()
                if digest in rows:
                    duplicate_rows += 1
                elif len(rows) < LIMIT:
                    rows.add(digest)
                else:
                    rows_capped = True
            complete = bool(supported and parser)
            bits = int.from_bytes(raw[bitmap], 'little')
            for i, field in enumerate(fields):
                profile = profiles[i]
                if not supported or parser is None or i in unsupported_fields:
                    profile.counts['unprofiled'] += 1
                    complete = False
                    continue
                data = raw[field['offset']:field['offset'] + field['length']]
                kind = field['type']
                if kind == 'C':
                    profile.counts['high_byte_records'] += int(any(b >= 128 for b in data))
                    profile.counts['space_padded_records'] += int(data.endswith(b' '))
                    profile.counts['leading_space_records'] += int(data.startswith(b' '))
                try:
                    data = unpack(field, data, bits)
                    if data is None:
                        profile.counts['null'] += 1
                        profile.add(None, active)
                        continue
                    if kind in MEMO:
                        pointer = memo_pointer(data)
                        if pointer == 0:
                            profile.counts['zero_memo_pointer'] += 1
                            value = b'' if field['binary'] else ''
                        else:
                            if memo is None:
                                raise ValueError('memo unavailable')
                            position = pointer * blocksize
                            if position < 512 or position + 8 > memo_size:
                                raise ValueError('memo pointer outside file')
                            memo.seek(position)
                            memo_kind, length = struct.unpack('>II', memo.read(8))
                            if position + 8 + length > memo_size:
                                raise ValueError('truncated memo payload')
                            payload = memo.read(length)
                            if memo_kind not in {0, 1, 2}:
                                raise ValueError('unsupported memo block type')
                            value = payload.decode(selected_encoding, 'strict') if (
                                memo_kind == 1 and not field['binary'] and kind == 'M') else payload
                            profile.counts['memo_payloads_read'] += 1
                    elif kind == '0' or kind in 'CV' and field['binary']:
                        value = data
                    else:
                        value = parser.parse(parser_fields[i], data)
                    if value is None:
                        profile.counts['blank_or_unspecified_not_verified_null'] += 1
                    profile.add(value, active)
                except Exception as exc:
                    category = 'encoding_error' if isinstance(exc, UnicodeError) else 'parse_error'
                    profile.counts[category] += 1
                    issues[(i, category, type(exc).__name__)] += 1
                    complete = False
            if complete:
                counts['fully_parsed'] += 1
                counts['active_fully_parsed' if active else 'deleted_fully_parsed'] += 1
        result['counts_reconcile'] = result['counts']['physical'] == count
        if not result['counts_reconcile']:
            result['errors'].append('declared and physical record counts differ')
        result.update(duplicate_active_raw_records_observed=duplicate_rows,
                      duplicate_record_count_is_lower_bound=rows_capped)
        for i, (field, profile) in enumerate(zip(fields, profiles)):
            field.update(profile.report(result['counts']['active']))
            field['verified_null_count'] = None if i in unsupported_fields else profile.counts['null']
            if field['type'] in 'MGPW0Q' or (field['type'] == 'C' and field['binary']):
                field['potential_key'] = False
        result['library_values_compatible'] = (result['counts']['physical'] > 0 and supported and
                                             result['counts']['fully_parsed'] == result['counts']['physical'])
        result['compatibility_scope'] = 'dbfread field decoding plus strict custom numeric/memo decoding'
    return result, fields, [dict(table=rel, field=fields[i]['name'], category=c, exception=e,
                                affected_records=n, examples='REDACTED')
                            for (i, c, e), n in issues.items()]
