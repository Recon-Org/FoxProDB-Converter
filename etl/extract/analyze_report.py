from collections import Counter

REFERENCES = [
    'https://www.vfphelp.com/help/_5WN12PBYU.htm',
    'https://www.vfphelp.com/vfp9/html/80436e86-f457-4d02-8362-47cf599182da.htm',
    'https://www.vfphelp.com/vfp9/html/242d1feb-d43e-4831-9e4b-d0bb0b5fe4ae.htm',
    'https://github.com/harbour/core/blob/master/include/hbrddcdx.h',
    'https://github.com/harbour/core/blob/master/src/rdd/dbfcdx/dbfcdx1.c',
    'https://doughennig.com/papers/Pub/200311dhen.pdf',
]


def write_phase2_report(report, assessment, output):
    indexes, relationships = report['indexes'], report['relationships']
    objects = report['dbc_objects']
    active = [o for o in objects if not o['deleted']]
    app = report['application']
    stable = all(h['unchanged'] for h in report['hashes']) and (not app or all(f['unchanged'] for f in app['files']))
    medium = [r for r in relationships if r['classification'] == 'INFERRED — MEDIUM CONFIDENCE']
    lines = ['# Phase 2: index and relationship analysis', '',
             f"Source: `{report['source']}`", f"Completed UTC: {report['created_utc']}", '',
             '## 1. Objective', '',
             'Recover index and DBC metadata; profile explicitly selected relationship hypotheses without changing source data or creating constraints.', '',
             '## 2. Verified findings', '',
             f'- Inspected index tags: {len(indexes)}; index files: {len(set(i["index_file"] for i in indexes))}.',
             f'- DBC active object types: {dict(Counter(o["object_type"] for o in active))}.',
             f'- DBC deleted objects retained separately: {sum(o["deleted"] for o in objects)}.',
             f'- Metadata parsing errors: {len(report["errors"])}; source hashes unchanged: {stable}.',
             f'- Unique-subset flag present: {sum(i["unique_subset"] for i in indexes)}; filtered tags: {sum(bool(i["filter_expression"]) for i in indexes)}.',
             f'- Sort orders: {dict(Counter(i["sort_order"] for i in indexes))}.',
             f'- CDX tags reconciled with active DBC index objects: {sum(i["dbc_match_count"] == 1 for i in indexes)}.',
             f'- DBC index property 17 values: {dict(Counter(i.get("dbc_primary_or_candidate_flag", "not matched") for i in indexes))}.',
             f'- Relationship hypotheses profiled: {len(relationships)}; classifications: {dict(Counter(r["classification"] for r in relationships))}.', '',
             'No persistent relationship is claimed unless a DBC Relation object is recovered and interpreted. Metadata existence and observed matching are separate findings.', '',
             '## 3. Supporting evidence', '',
             'metadata.json retains exact tag-header bytes, offsets, index expressions, filter expressions, raw DBC properties, deleted status, full key-frequency statistics and before/after hashes. indexes.csv and dbc_objects.csv expose the same metadata.', '',
             'Selected hypotheses with a nonzero nonblank match rate:', '',
             '| ID | Parent key | Child key | Parent duplicate values | Child unmatched nonblank rows | Child blank rows | Classification |',
             '|---|---|---|---:|---:|---:|---|']
    for r in relationships:
        if not r['matched_records']:
            continue
        lines.append(f"| {r['id']} | {r['parent_table']} ({', '.join(r['parent_fields'])}) | {r['child_table']} ({', '.join(r['child_fields'])}) | {r['parent_profile']['duplicate_key_values']} | {r['unmatched_nonblank_records']} | {r['child_profile']['blank_component_records']} | {r['classification']} |")
    lines += ['', 'Full results, including zero-overlap and empty-table hypotheses, are in relationships.csv.', '',
              'Priority findings from the uncapped profiles:', '']
    reported_parents = set()
    for r in relationships:
        key = (r['parent_table'], tuple(r['parent_fields']))
        if r['parent_profile']['duplicate_key_values'] and key not in reported_parents:
            p = r['parent_profile']
            lines.append(f"- {r['parent_table']} ({', '.join(r['parent_fields'])}): {p['duplicate_key_values']} duplicate nonblank key value(s), {p['duplicate_record_excess']} excess record(s). This proposed key cannot be made unique without an approved interpretation.")
            reported_parents.add(key)
    for r in relationships:
        if r['unmatched_nonblank_records'] >= 1000 or r['ambiguous_parent_match_records']:
            lines.append(f"- {r['id']}: {r['unmatched_nonblank_records']} nonblank child rows fail the proposed match; {r['ambiguous_parent_match_records']} child rows match a duplicated parent key. These are hypothesis-specific results, not proof of broken business references.")
    lines += ['',
              '## 4. Technical approach', '',
              'Read compact compound-index directory pages and referenced tag headers. Validate bounds, compression counters and free-space accounting. Decode DBC property framing; interpret only documented property 1 (Table path) and 17 (Index primary/candidate indicator). Unknown properties remain hex data.', '',
              'Stream selected active table keys into a temporary SQLite frequency store. Count every distinct nonblank key without the Phase 1 cap, then compare exact fixed-width field bytes. Temporary key data is removed after profiling. Blank-component rows are counted separately, not silently treated as NULL or approved exclusions. Deleted record counts are retained; matching uses active records only.', '',
              'Hypotheses are chosen from inspected index prefixes, matching field definitions and explicitly stated names. No FoxPro expressions or application code are executed. Relationships between differently named fields are not proposed.', '',
              '## 5. Implementation', '',
              'The analyze step uses Python standard-library parsing/SQLite plus the installed dbfread raw table reader. No new dependency or production schema was added. The reader is corroborated by directory-to-DBC reconciliation; this is not independent native-engine certification.', '',
              '## 6. Risks and limitations', '',
              '- All collation names and effective comparison rules remain UNVERIFIED. Byte equality cannot reproduce unknown case folding, padding, cultural sorting or expression conversion.',
              '- Key-tree contents, sort order consistency and index freshness against every DBF record are not validated; only tag-directory structure and header/root bounds are checked.',
              '- Primary versus candidate index designation is not guessed from a regular tag or observed uniqueness. Property 17 is retained as its documented combined indicator; native PRIMARY()/CANDIDATE() confirmation remains outstanding.',
              '- FoxPro UNIQUE selects a subset and does not enforce table uniqueness; never translate it directly into a PostgreSQL UNIQUE constraint.',
              '- Numeric and timestamp keys are compared as fixed-width source bytes. FoxPro TRANSFORM/DTOC/TTOC, partial seeks, filters and runtime SET options are not evaluated.',
              '- Blank key components, unmatched rows and ambiguous parent matches need owner review; no values or records are cleaned or excluded from the source.',
              '- MEDIUM means full nonblank overlap with an observed unique nonblank parent, not a verified relationship. HIGH confidence is withheld pending native/application/business corroboration.',
              '- Hash stability does not prove a consistent application snapshot. Table hashes are also compared to the completed Phase 1 assessment.', '']
    if app:
        lines += [f"Application source files inspected: {len(app['files'])}; source-text evidence hits: {len(app['evidence'])}; decoding errors: {len(app['errors'])}.",
                  f"Scope: {app['scope']}."]
        lines += [f'- {s}' for s in app['limitations']]
        relations = [e for e in app['evidence'] if e.get('target_alias')]
        lines += ['', f"Statically recoverable SET RELATION targets: {len(relations)}. Source and target aliases are not assumed to be persistent tables."]
        for e in relations:
            if e['mentioned_tables']:
                lines.append(f"- `{e['path']}` active ordinal {e['record']}, {e['column']} line {e['line']}: alias `{e.get('source_alias')}` -> `{e['target_alias']}`; expression `{e['relation_expression']}`. Runtime alias binding UNVERIFIED.")
    else:
        lines.append('Application source was not provided to this run.')
    if report.get('native_environment_checks'):
        lines += ['', 'Native-tool availability checks:', '']
        lines += [f'- {name}: {value}' for name, value in report['native_environment_checks'].items()]
    lines += ['', '## 7. Unresolved questions', '',
              '- Which application build and source tree are authoritative? Confirm runtime collation and code page.',
              '- Confirm the meaning and optionality of each proposed key and whether temporary/reporting tables belong in the migration.',
              '- Review unmatched and ambiguous keys; establish composite business identifiers and any polymorphic mappings.',
              '- Confirm deleted-record handling and provide a consistent source snapshot before extraction.', '',
              '## 8. Deliverables', '',
              'metadata.json; indexes.csv; dbc_objects.csv; relationships.csv; errors.csv; phase2.md; legacy_erd.mmd; application evidence/files/errors CSVs when application source is supplied.', '',
              'The preliminary ERD is a relationship hypothesis map with table record counts. Solid links would represent VERIFIED relationships; blue dashed links are inferred MEDIUM and amber dashed links inferred LOW. Unverified/zero-overlap hypotheses are omitted. Cardinalities and constraints are not invented.', '',
              '## 9. Acceptance criteria', '',
              f'- Metadata recovery without parser errors: {"PASS" if not report["errors"] else "FAIL"}.',
              f'- Stable inspected source hashes: {"PASS" if stable else "FAIL"}.',
              '- Relationship/native collation validation: UNVERIFIED. No production constraints are approved by this phase.', '',
              '## 10. Recommended next steps', '',
              'Review relationships.csv, prioritizing duplicate parent keys, unmatched nonblank rows and blank components. Use native ATAGINFO(), KEY(), FOR(), PRIMARY(), CANDIDATE() and DBGETPROP() on a disposable snapshot to cross-check all tags and collations. Do not run REINDEX, PACK, VALIDATE DATABASE RECOVER, or the legacy application on the originals.', '',
              'Before Phase 3, agree snapshot and deletion policy, preserve original record provenance, and implement/test extraction including memo and binary data, quarantine and exact decimal handling. Do not design a production schema from these hypotheses.', '',
              'References:', '']
    lines += [f'- {url}' for url in REFERENCES]
    (output / 'phase2.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    tables = [t for t in assessment['tables'] if t['path'].lower().endswith('.dbf')]
    ids = {t['path']: f't{i}' for i, t in enumerate(tables)}
    diagram = ['flowchart LR', '  legend["Solid: VERIFIED; dashed blue: inferred MEDIUM; dashed amber: inferred LOW. Cardinalities UNVERIFIED."]']
    for t in tables:
        diagram.append(f'  {ids[t["path"]]}["{t["path"]}<br/>{t["counts"]["active"]} active records"]')
    n = 0
    for r in relationships:
        if r['classification'] == 'UNVERIFIED':
            continue
        label = f"{r['id']}: {','.join(r['parent_fields'])} to {','.join(r['child_fields'])}"
        diagram.append(f'  {ids[r["parent_table"]]} -. "{label}" .-> {ids[r["child_table"]]}')
        color = '#2471a3' if r in medium else '#b9770e'
        diagram.append(f'  linkStyle {n} stroke:{color}')
        n += 1
    (output / 'legacy_erd.mmd').write_text('\n'.join(diagram) + '\n', encoding='utf-8')
