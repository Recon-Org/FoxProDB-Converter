import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import struct

from etl.common.files import digest, write_csv
from etl.common.metadata import cdx_headers, dbc_objects
from etl.extract.analyze_report import REFERENCES, write_phase2_report
from etl.extract.relationships import application_evidence, profile_relationships, relationship_plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--assessment', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--application-root', type=Path, help='FoxPro application source to scan for relationship clues')
    args = parser.parse_args()
    source, output = args.source.resolve(strict=True), args.output.resolve()
    if output.exists() or output == source or source in output.parents or output in source.parents:
        parser.error('output must be a new directory outside the source tree')
    assessment = json.loads(args.assessment.read_text(encoding='utf-8'))
    if Path(assessment['source']).resolve() != source:
        parser.error('Phase 1 assessment source does not match')
    before = {e['path']: digest(source / e['path']) for e in assessment['inventory']}
    if any(before[e['path']] != e['sha256_after'] for e in assessment['inventory']):
        parser.error('source differs from Phase 1; repeat assessment before Phase 2')
    indexes, objects, errors = [], [], []
    for entry in assessment['inventory']:
        rel = entry['path']
        path = source / rel
        try:
            if path.suffix.lower() in {'.cdx', '.dcx'}:
                tags, pages = cdx_headers(path)
                for tag in tags:
                    tag.update(index_file=rel, directory_pages=pages)
                indexes.extend(tags)
            elif path.suffix.lower() == '.dbc':
                objects.extend(dbc_objects(path))
        except (OSError, ValueError, UnicodeError, struct.error) as exc:
            errors.append(dict(path=rel, error=str(exc), exception=type(exc).__name__))
    active = [o for o in objects if not o['deleted']]
    tables_by_id = {o['object_id']: o for o in active if o['object_type'] == 'Table'}
    for index in indexes:
        matches = [o for o in active if o['object_type'] == 'Index' and
                   o['object_name'].casefold() == index['tag'].casefold() and
                   o['parent_id'] in tables_by_id and
                   tables_by_id[o['parent_id']]['object_name'].casefold() == Path(index['index_file']).stem.casefold()]
        index['dbc_match_count'] = len(matches)
        if len(matches) == 1:
            obj = matches[0]
            index['dbc_object_id'] = obj['object_id']
            flags = [p for p in obj['properties'] if p['id'] == 17]
            index['dbc_primary_or_candidate_flag'] = flags[0]['value_hex'] if len(flags) == 1 else 'UNVERIFIED'
    output.mkdir(parents=True)
    application = application_evidence(args.application_root.resolve(strict=True),
                                       [Path(t['path']).stem.casefold() for t in assessment['tables']]) if args.application_root else None
    plan = relationship_plan(assessment, indexes)
    relationships = profile_relationships(source, assessment, plan, output)
    after = {rel: digest(source / rel) for rel in before}
    if application:
        for entry in application['files']:
            entry['after'] = digest(Path(application['root']) / entry['path'])
            entry['unchanged'] = entry['before'] == entry['after']
    report = dict(created_utc=datetime.now(timezone.utc).isoformat(), source=str(source),
                  phase1_assessment=str(args.assessment.resolve()), indexes=indexes, dbc_objects=objects,
                  errors=errors, application=application, relationships=relationships,
                  hashes=[dict(path=rel, before=value, after=after[rel], unchanged=value == after[rel])
                          for rel, value in before.items()], references=REFERENCES)
    (output / 'metadata.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    write_csv(output / 'indexes.csv', indexes)
    write_csv(output / 'dbc_objects.csv', objects)
    write_csv(output / 'errors.csv', errors)
    write_csv(output / 'relationships.csv', relationships)
    if application:
        write_csv(output / 'application_evidence.csv', application['evidence'])
        write_csv(output / 'application_files.csv', application['files'])
        write_csv(output / 'application_errors.csv', application['errors'])
    write_phase2_report(report, assessment, output)
    print(json.dumps(dict(index_tags=len(indexes), active_dbc_objects=len(active),
                          active_dbc_types=dict(Counter(o['object_type'] for o in active)), errors=errors,
                          unchanged=before == after), indent=2))


if __name__ == '__main__':
    main()
