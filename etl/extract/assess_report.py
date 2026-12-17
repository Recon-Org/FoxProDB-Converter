from collections import Counter
from datetime import datetime, timezone
import json
import sys

import dbfread

from etl.common.files import write_csv

SOURCES = ['https://www.vfphelp.com/help/html/465e7a94-51b7-4e0c-98f9-432864fe5bcc.htm',
           'https://dbfread.readthedocs.io/en/latest/field_types.html',
           'https://github.com/olemb/dbfread/blob/master/dbfread/field_parser.py']


def write_reports(report, output):
    inventory, tables, fields = report['inventory'], report['tables'], report['fields']
    quality = [q for q in report['data_quality'] if q['category'] in {'parse_error', 'encoding_error'}]
    missing, discovery_errors = report['missing_files'], report['discovery_errors']
    path_set_changed = report['source_path_set_changed']
    for table in tables:
        for category, n in [('deleted_records', table.get('counts', {}).get('deleted', 0)),
                            ('invalid_record_marker', table.get('counts', {}).get('invalid_marker', 0)),
                            ('duplicate_active_raw_records', table.get('duplicate_active_raw_records_observed', 0))]:
            if n:
                quality.append(dict(table=table['path'], field=None, category=category, affected_records=n,
                                    is_lower_bound=table.get('duplicate_record_count_is_lower_bound', False)
                                    if category == 'duplicate_active_raw_records' else False))
        for error in table.get('errors', []):
            quality.append(dict(table=table['path'], category='table_integrity', detail=error))
    for field in fields:
        for category in ('empty_or_unspecified', 'space_padded_records', 'leading_space_records', 'unprofiled'):
            if field.get(category):
                quality.append(dict(table=field['table'], field=field['name'], category=category,
                                    affected_records=field[category], scope='active and deleted'))
    for i, issue in enumerate(quality, 1):
        issue.update(issue_id=f'DQ{i:04d}', examples='REDACTED', approval_required=True,
                     recommendation='Review with source owner; preserve original values and deletion flags. No automatic correction.',
                     risk='high' if issue['category'] in {'parse_error', 'encoding_error', 'table_integrity',
                                                        'invalid_record_marker', 'unprofiled'} else 'review',
                     potential_impact='May block faithful extraction or affect business interpretation; not an approved defect classification.')
    report['data_quality'] = quality
    report['report_generated_utc'] = datetime.now(timezone.utc).isoformat()
    profile_note = 'Character profiles use dbfread trailing space/NUL removal; raw duplicate-row checks retain the bytes. Profiling does not modify source values.'
    if profile_note not in report['limitations']:
        report['limitations'].append(profile_note)
    output.mkdir(parents=True)
    (output / 'assessment.json').write_text(json.dumps(report, indent=2, default=str), encoding='utf-8')
    for name, rows in [('files', inventory), ('tables', tables), ('fields', fields),
                       ('data_quality', quality), ('missing_files', missing),
                       ('discovery_errors', discovery_errors),
                       ('compatibility', [{k: t.get(k) for k in ('path', 'format', 'library_header_compatible',
                        'library_values_compatible', 'compatibility_scope', 'unmodified_dbfread_probe', 'memo_status', 'errors', 'limitations')} for t in tables]),
                       ('potential_keys', [f for f in fields if f.get('potential_key')])]:
        write_csv(output / f'{name}.csv', rows)
    counts = Counter()
    for table in tables:
        counts.update(table.get('counts', {}))
    unchanged = all(e.get('unchanged') for e in inventory) and not path_set_changed and not discovery_errors
    lines = ['# Phase 1 FoxPro database assessment', '',
             f"Source: `{report['source']}`", f"Scan completed (UTC): {report['created_utc']}", '',
             '## 1. Objective', '',
             'Read-only discovery, metadata extraction and full physical-record profiling. No source writes, cleaning or schema creation.', '',
             '## 2. Verified findings', '', f'- Files: {len(inventory)}; DBF/DBC tables: {len(tables)}; field definitions: {len(fields)}.',
             f'- Record counts: {dict(counts)}.', f'- Missing/ambiguous companions: {len(missing)}.',
             f'- Data quality observations (including padding/empty/deleted values): {len(quality)}.',
             f'- All inventoried source hashes unchanged and discovery complete: {unchanged}.', '',
             '| Table | Declared | Physical | Active | Deleted | Fully parsed | Issues |',
             '|---|---:|---:|---:|---:|---:|---|']
    for t in tables:
        c = t.get('counts', {})
        lines.append(f"| {t['path']} | {t.get('declared_records', 'UNKNOWN')} | {c.get('physical', 'UNKNOWN')} | {c.get('active', 'UNKNOWN')} | {c.get('deleted', 'UNKNOWN')} | {c.get('fully_parsed', 'UNKNOWN')} | {'; '.join(t['errors']) or 'none detected'} |")
    lines += ['', f"File extensions: {dict(Counter(e['extension'] for e in inventory))}.", '',
              f"Potential single-field keys: {sum(bool(f.get('potential_key')) for f in fields)}; observational only, not verified primary keys.",
              f"Capped field distinct counts: {sum(bool(f.get('distinct_is_lower_bound')) for f in fields)}.",
              f"Field decoding errors: {sum(f.get('parse_error', 0) for f in fields)}; strict text decoding errors: {sum(f.get('encoding_error', 0) for f in fields)}.",
              f"Observed duplicate active raw records: {sum(t.get('duplicate_active_raw_records_observed', 0) for t in tables)} (lower bound where capped).", '',
              'Unmodified dbfread compatibility smoke tests:', '']
    for t in tables:
        probe = t.get('unmodified_dbfread_probe', {})
        lines.append(f"- {t['path']}: {probe.get('status', 'not tested')}; active sample {probe.get('active_read', 0)}, deleted sample {probe.get('deleted_read', 0)}. {probe.get('error', '')}")
    lines += ['', 'Samples are at most 10 records per deletion state. Full-record results above concern the combined assessment reader.', '']
    lines += ['', '## 3. Supporting evidence', '',
              'See assessment.json for original field descriptor bytes, file SHA-256 hashes, library version, record reconciliation and errors. CSV files provide the inventories and data dictionary.', '',
              '## 4. Technical approach', '',
              'Stream all physical records, including deleted records and records beyond header counts. Decode text strictly; preserve decimal precision. Associate companions only by stem within the same directory. Hash every source file before and after.', '',
              '## 5. Implementation', '', f'Python {sys.version.split()[0]}, dbfread {dbfread.__version__}; CLI python -m etl assess. Actual compatibility is recorded per table and field; numeric and memo decoding include custom validation.', '',
              '## 6. Risks and limitations', '']
    lines += [f'- {s}' for s in report['limitations']]
    lines += ['', 'File formats receiving inventory/checksum checks only: ' +
              ', '.join(sorted({e['extension'] for e in inventory} - {'.dbf', '.dbc'})) + '.',
              'CDX/DCX internal metadata, MEM variables, document contents and media contents remain unextracted.',
              'The combined reader reads DCT companions directly; stock library compatibility results are listed above.']
    for t in tables:
        lines += [f"- {t['path']}: {s}" for s in t.get('limitations', [])]
    lines += ['', '## 7. Unresolved questions', '',
              '- Confirm source application is stopped or provide a consistent snapshot; unchanged files alone do not prove cross-file consistency.',
              '- Confirm business encoding, collation, deleted-record policy, and whether this directory is a complete authoritative dataset.',
              '- Resolve every missing companion, parse error, unsupported field and count discrepancy before extraction.', '',
              '## 8. Deliverables', '',
              'assessment.json; files.csv; tables.csv; fields.csv (legacy data dictionary and preliminary type proposals); potential_keys.csv; missing_files.csv; data_quality.csv; compatibility.csv; discovery_errors.csv; assessment.md.', '',
              '## 9. Acceptance criteria', '',
              f'- Stable source inventory and hashes: {"PASS" if unchanged else "FAIL"}.',
              f'- Every table reconciles and every physical record parses: {"PASS" if tables and all(t.get("counts_reconcile") and t.get("library_values_compatible") for t in tables) else "FAIL / UNVERIFIED"}.',
              '- Encoding, snapshot consistency, business semantics and native metadata validation: UNVERIFIED pending owner review.', '',
              '## 10. Recommended next steps', '',
              'Phase 2: recover CDX/DCX tags, expressions, filters, uniqueness and collation using native Visual FoxPro or a separately verified reader. Inspect DBC property blobs and application source. Review single-field key candidates in fields.csv; uniqueness is observational and never proves a primary key. Only then test value overlap and referential integrity. Resolve reader limitations and approve source preservation/deleted-record policy before designing raw extraction.', '',
              'References:', '']
    lines += [f'- {url}' for url in SOURCES]
    (output / 'assessment.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return report
