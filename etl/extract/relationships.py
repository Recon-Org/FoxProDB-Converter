from collections import Counter
from contextlib import closing
from pathlib import Path
import re
import sqlite3
import struct
import tempfile

from dbfread import DBF

from etl.common.dbf import is_blank
from etl.common.files import digest
from etl.common.metadata import base_path, companion, index_fields, memo_payload, read_at


def application_evidence(root, table_names):
    evidence, files, errors = [], [], []
    patterns = {'relation': r'\bSET\s+RELATION\b', 'join': r'\bJOIN\b',
                'collation': r'\bSET\s+COLLATE\b', 'index_definition': r'\bINDEX\s+ON\b',
                'lookup': r'\b(?:SEEK|LOCATE\s+FOR)\b',
                'relation_property': r'\b(?:ChildAlias|ParentAlias|RelationalExpr|ChildOrder)\s*='}
    def inspect(text, path, record, column):
        selected_alias = None
        for number, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(('*', '&&')):
                continue
            if re.match(r'^\s*(PROCEDURE|FUNCTION)\b', line, re.I):
                selected_alias = None
            selected = re.fullmatch(r'\s*SELECT\s+([A-Za-z_]\w*)\s*(?:&&.*)?', line, re.I)
            if selected:
                selected_alias = selected.group(1)
            elif re.match(r'^\s*SELECT\s*\(', line, re.I):
                selected_alias = 'DYNAMIC; unresolved'
            kinds = [k for k, pattern in patterns.items() if re.search(pattern, line, re.I)]
            if kinds:
                tables = sorted(name for name in table_names if re.search(r'\b' + re.escape(name) + r'\b', line, re.I))
                comparisons = re.findall(r'\b(\w+\.\w+)\s*=\s*(\w+\.\w+)\b', line)
                item = dict(path=path, record=record, column=column, line=number,
                            categories=kinds, mentioned_tables=tables, comparisons=comparisons,
                            status='VERIFIED source-text occurrence; execution and alias meaning UNVERIFIED')
                relation = re.match(r'^\s*SET\s+RELATION\s+TO\s+(.+?)\s+INTO\s+([A-Za-z_]\w*)\b', line, re.I)
                if relation:
                    item.update(source_alias=selected_alias, target_alias=relation.group(2),
                                relation_expression=relation.group(1),
                                alias_scope='nearest literal SELECT within source method; USE and dynamic aliases not resolved')
                elif 'relation' in kinds:
                    item['relation_interpretation'] = 'clear, dynamic target or unsupported statement; no edge recovered'
                evidence.append(item)
    for path in sorted(root.rglob('*')):
        if not path.is_file() or path.is_symlink() or 'update' in [p.casefold() for p in path.relative_to(root).parts]:
            continue
        if path.suffix.lower() not in {'.prg', '.vcx', '.scx'}:
            continue
        rel = path.relative_to(root).as_posix()
        involved = [path]
        try:
            if path.suffix.lower() == '.prg':
                before = digest(path)
                inspect(path.read_text(encoding='cp1252', errors='strict'), rel, None, 'text')
                files.append(dict(path=rel, before=before, after=digest(path)))
                continue
            memo = companion(path, '.vct' if path.suffix.lower() == '.vcx' else '.sct')
            involved.append(memo)
            hashes = {p: digest(p) for p in involved}
            table = DBF(str(path), raw=True, ignore_missing_memofile=True)
            with memo.open('rb') as stream:
                size = memo.stat().st_size
                blocksize = struct.unpack_from('>H', read_at(stream, 0, 512, size), 6)[0]
                if not blocksize:
                    raise ValueError('zero application memo block size')
                for recno, row in enumerate(table.records, 1):
                    for column in ('METHODS', 'PROPERTIES'):
                        if column in row:
                            payload = memo_payload(stream, struct.unpack('<I', row[column])[0], blocksize, size)
                            inspect(payload.decode('cp1252', 'strict'), rel, recno, column)
            files.extend(dict(path=p.relative_to(root).as_posix(), before=value, after=digest(p))
                         for p, value in hashes.items())
        except (OSError, ValueError, UnicodeError, struct.error) as exc:
            errors.append(dict(path=rel, error=type(exc).__name__, detail='source decoding failed; values redacted'))
    return dict(root=str(root), scope='PRG, active VCX/SCX METHODS and PROPERTIES; update subtree excluded',
                evidence=evidence, files=files, errors=errors,
                limitations=['PRGs/class text may contain comments, strings or unused code; hits are not confirmed runtime relationships.',
                             'Class record numbers are active-iteration ordinals, not physical FoxPro record numbers.',
                             'Compiled EXE/APP/FXP, dynamic SQL, includes, and archived update versions are not decompiled.',
                             'Current application version and effective collation remain UNVERIFIED.'])
