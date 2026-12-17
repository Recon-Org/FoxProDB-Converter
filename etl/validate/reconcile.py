import csv
import json
from pathlib import Path

import psycopg

from etl.common.files import digest, write_csv
from etl.common.sql import identifier
from etl.validate.compare import compare, require


def load(root):
    m = json.loads((root/'phase3/manifest.json').read_bytes())
    a = json.loads((root/'phase3/source-assessment.json').read_bytes())
    d = json.loads((root/'phase7/design.json').read_bytes())
    require(digest(root/'phase3/manifest.json') == d['migration_id'] and m['success'], 'migration identity')
    require(digest(root/'phase3/source-assessment.json') == m['assessment_sha256'], 'assessment')
    return m, a, d


def files(root, out, m, a):
    snap = root/'phase3/snapshot'
    src = Path(m['source'])
    entries = {f['path']:f['snapshot'] for f in m['files']}
    companions = {x for t in a['tables'] for x in t['companions']}
    names = set(entries) | companions
    for folder in [src,snap]:
        names.update(f.relative_to(folder).as_posix() for f in folder.rglob('*') if f.is_file())
    results = []
    for name in sorted(names):
        expected = entries.get(name)
        live = digest(src/name) if (src/name).is_file() else None
        copy = digest(snap/name) if (snap/name).is_file() else None
        results.append(dict(file=name, companion=name in companions, expected=expected, original=live,
                            snapshot=copy, passed=bool(expected and expected==live==copy)))
    write_csv(out/'files.csv',results)
    require(not a['missing_files'] and all(r['passed'] for r in results),'file inventory')
    for t in m['tables']:
        require(digest(root/'phase3'/t['file'])==t['sha256'],t['source_file'])


def connect(spec):
    db=psycopg.connect(connect_timeout=10)
    db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
    db.execute("SET search_path TO pg_catalog")
    require(db.execute('SELECT migration_id FROM foxpro_migration.snapshot').fetchall()==[(spec['migration_id'],)],'target')
    require(db.execute('SELECT count(*) FROM foxpro_migration.quarantine').fetchone()==(0,),'quarantine')
    return db


def physical(root,out):
    m,a,d=load(root)
    files(root,out,m,a)
    results,issues,totals=[],[],[]
    with connect(d) as db:
        for t in a['tables']:
            name=t['path']
            fs=[f for f in a['fields'] if f['table']==name]
            archive=next(x for x in m['tables'] if x['source_file']==name)
            r=compare(db,root/'phase3/snapshot',t,fs,d,archive,issues,totals)
            results.append(r)
            print(name,r['raw_rows'],r['mismatches'],flush=True)
            write_csv(out/'tables.csv',results)
            write_csv(out/'totals.csv',totals)
            (out/'discrepancies.json').write_text(json.dumps(issues,indent=2))
    require(len(results)==len(d['tables']) and all(r['passed'] for r in results+totals),'physical mismatch')
