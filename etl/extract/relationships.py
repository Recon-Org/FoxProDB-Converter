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


def relationship_plan(assessment, indexes):
    fields, keys = {}, {}
    for t in assessment['tables']:
        path = t['path']
        if not path.lower().endswith('.dbf'):
            continue
        fields[path] = {f['name']: f for f in assessment['fields'] if f['table'] == path}
        keys[path] = {}
        for index in indexes:
            if base_path(index['index_file']) != base_path(path) or index['filter_expression']:
                continue
            names = index_fields(index['expression'], fields[path])
            if not names or any(fields[path][n]['type'] not in 'CNFDTIY' or fields[path][n]['nullable'] for n in names):
                continue
            single = fields[path][names[0]]
            if (len(names) > 1 or index.get('dbc_primary_or_candidate_flag') == '01'
                    or single.get('potential_key') or single.get('distinct_is_lower_bound')):
                keys[path].setdefault(names, index['tag'])
    def shape(path, names):
        return [(f['type'], f['length'], f['decimal_precision']) for f in map(fields[path].get, names) if f]
    plan = []
    for parent, candidates in keys.items():
        for names, tag in candidates.items():
            for child in fields:
                if child != parent and names not in keys[child] and shape(child, names) == shape(parent, names):
                    plan.append(dict(id=f'R{len(plan) + 1:03d}', parent_table=parent, parent_fields=list(names),
                                     child_table=child, child_fields=list(names),
                                     selection_evidence=f'same field names and definitions as parent index tag {tag}',
                                     status='UNVERIFIED hypothesis; no relationship asserted'))
    return plan


def profile_relationships(source, assessment, plan, workdir):
    definitions, mapping = [], {}
    for relation in plan:
        for side in ('parent', 'child'):
            definition = (relation[f'{side}_table'], tuple(relation[f'{side}_fields']))
            if definition not in mapping:
                mapping[definition] = len(definitions)
                definitions.append(definition)
    field_map = {(f['table'], f['name']): f for f in assessment['fields']}
    metadata = {t['path']: t for t in assessment['tables']}
    stats = [dict(active_records=0, blank_component_records=0, deleted_records=0) for _ in definitions]
    with tempfile.TemporaryDirectory(prefix='key-profile-', dir=workdir) as temp:
        with closing(sqlite3.connect(str(Path(temp) / 'keys.sqlite'))) as db:
            db.execute('CREATE TABLE keys (id INTEGER, value BLOB, n INTEGER, PRIMARY KEY(id,value)) WITHOUT ROWID')
            insert = 'INSERT INTO keys VALUES (?,?,?) ON CONFLICT(id,value) DO UPDATE SET n=n+excluded.n'
            for table in dict.fromkeys(d[0] for d in definitions):
                print(f'Profiling keys: {table}', flush=True)
                needed = [(i, [field_map[(table, name)] for name in names])
                          for i, (t, names) in enumerate(definitions) if t == table]
                if any(f['type'] not in 'CNFDTIY' or f.get('nullable') for _, fs in needed for f in fs):
                    raise ValueError(f'unsupported key field type/nullability in {table}')
                meta = metadata[table]
                buffered = Counter()
                with (source / table).open('rb') as stream:
                    stream.seek(meta['header_length'])
                    for recno in range(meta['counts']['physical']):
                        raw = stream.read(meta['record_length'])
                        if len(raw) != meta['record_length'] or raw[:1] not in {b' ', b'*'}:
                            raise ValueError(f'changed or invalid record {table}:{recno + 1}')
                        for i, fs in needed:
                            if raw[:1] == b'*':
                                stats[i]['deleted_records'] += 1
                                continue
                            stats[i]['active_records'] += 1
                            components = [raw[f['offset']:f['offset'] + f['length']] for f in fs]
                            if any(is_blank(f['type'], value) for f, value in zip(fs, components)):
                                stats[i]['blank_component_records'] += 1
                            else:
                                buffered[(i, b''.join(components))] += 1
                        if (recno + 1) % 20000 == 0:
                            db.executemany(insert, ((i, key, n) for (i, key), n in buffered.items()))
                            buffered.clear()
                    db.executemany(insert, ((i, key, n) for (i, key), n in buffered.items()))
                    db.commit()
            for i, stat in enumerate(stats):
                distinct, rows, duplicates, excess = db.execute(
                    'SELECT COUNT(*),COALESCE(SUM(n),0),COALESCE(SUM(n>1),0),COALESCE(SUM(n-1),0) FROM keys WHERE id=?', (i,)).fetchone()
                stat.update(distinct_nonblank=distinct, nonblank_records=rows,
                            duplicate_key_values=duplicates, duplicate_record_excess=excess,
                            unique_nonblank=bool(rows and not duplicates),
                            potential_required_key=bool(rows and not duplicates and not stat['blank_component_records']))
            for relation in plan:
                parent_id = mapping[(relation['parent_table'], tuple(relation['parent_fields']))]
                child_id = mapping[(relation['child_table'], tuple(relation['child_fields']))]
                parent, child = stats[parent_id], stats[child_id]
                matched, unmatched, ambiguous, matched_distinct = db.execute('''
                    SELECT COALESCE(SUM(CASE WHEN p.value IS NOT NULL THEN c.n ELSE 0 END),0),
                           COALESCE(SUM(CASE WHEN p.value IS NULL THEN c.n ELSE 0 END),0),
                           COALESCE(SUM(CASE WHEN p.n>1 THEN c.n ELSE 0 END),0),
                           COALESCE(SUM(p.value IS NOT NULL),0)
                    FROM keys c LEFT JOIN keys p ON p.id=? AND p.value=c.value WHERE c.id=?''',
                    (parent_id, child_id)).fetchone()
                relation.update(parent_profile=parent, child_profile=child, matched_records=matched,
                                unmatched_nonblank_records=unmatched, ambiguous_parent_match_records=ambiguous,
                                matched_distinct_child_keys=matched_distinct,
                                nonblank_match_rate=matched / child['nonblank_records'] if child['nonblank_records'] else None,
                                comparison='full active scan; exact concatenated fixed-width source bytes; no collation or FoxPro expression evaluation')
                if not child['nonblank_records'] or not parent['nonblank_records'] or not matched:
                    classification = 'UNVERIFIED'
                elif parent['unique_nonblank'] and not unmatched:
                    classification = 'INFERRED — MEDIUM CONFIDENCE'
                else:
                    classification = 'INFERRED — LOW CONFIDENCE'
                relation['classification'] = classification
                relation['status'] = 'Hypothesis profiled; business relationship and constraint eligibility UNVERIFIED'
    return plan
