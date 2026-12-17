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
