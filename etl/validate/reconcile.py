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


def relationships(root,out):
    _,_,d=load(root)
    cols={(c['source_file'],c['source_field']):c for c in d['columns']}
    with (root/'phase2-final/relationships.csv').open(encoding='utf8') as stream:
        plan=list(csv.DictReader(stream))
    results=[]
    with connect(d) as db:
        types={(s+'.'+t,c):typ for s,t,c,typ in db.execute("""
            SELECT nspname,relname,attname,format_type(atttypid,atttypmod)
            FROM pg_attribute JOIN pg_class ON attrelid=pg_class.oid
            JOIN pg_namespace ON relnamespace=pg_namespace.oid
            WHERE nspname IN ('production','foxpro_raw') AND relkind='r'
              AND attnum>0 AND NOT attisdropped""")}
        for c in cols.values():
            require(types.get((c['raw_table'],c['source_field']))==c['raw_type'],'raw type')
            if c['column']:
                require(types.get((c['destination'],c['column']))==c['sql_type'],'typed type')
        lineage=[]
        for t in d['tables']:
            src=t['source_file']
            raw=next(c['raw_table'] for c in d['columns'] if c['source_file']==src)
            for layer,target in [('raw',raw),('typed',t['destination'])]:
                if layer=='typed' and target==raw:
                    continue
                prefix='_' if layer=='raw' else ''
                pk='row_id' if prefix=='' else '_source_recno'
                constraints=db.execute("""SELECT contype,convalidated,pg_get_constraintdef(oid)
                  FROM pg_constraint WHERE conrelid=%s::regclass""",(target,)).fetchall()
                require(all(v for _,v,_ in constraints),'unvalidated constraint')
                require(('p',True,'PRIMARY KEY ('+pk+')') in constraints,'primary key')
                fk=sum(k=='f' for k,_,_ in constraints)
                require(fk==(2 if layer=='typed' else 0),'foreign key count')
                join=f'LEFT JOIN {raw} r ON r._source_recno=x.source_recno' if layer=='typed' else ''
                orphan='OR r._source_recno IS NULL' if join else ''
                sql=f"""SELECT count(*),count(distinct x.{pk}),count(*) FILTER(WHERE
                    x.{prefix}migration_id IS DISTINCT FROM %s OR x.{prefix}source_file IS DISTINCT FROM %s
                    OR c.source_file IS NULL {orphan})
                    FROM {target} x {join} LEFT JOIN foxpro_migration.source_table c
                    ON c.migration_id=x.{prefix}migration_id AND c.source_file=x.{prefix}source_file"""
                n,unique,invalid=db.execute(sql,(d['migration_id'],src)).fetchone()
                lineage.append(dict(target=target,rows=n,unique_pk=unique,foreign_keys=fk,
                                    broken_provenance=invalid,passed=n==unique and invalid==0))
        write_csv(out/'lineage.csv',lineage)
        for r in plan:
            def side(key):
                file=r[key+'_table']
                names=json.loads(r[key+'_fields'])
                fields=[cols[file,n] for n in names]
                parts=[identifier(n) for n in names]
                filters=[f"length(btrim({part},decode('2000','hex')))>0" if f['source_type']=='C'
                         else part+' IS NOT NULL' for part,f in zip(parts,fields)]
                return ','.join(parts),fields[0]['raw_table']+' WHERE NOT _is_deleted AND '+' AND '.join(filters)
            pk,parent=side('parent')
            ck,child=side('child')
            aliases=','.join('k'+str(i) for i in range(len(json.loads(r['parent_fields']))))
            values=db.execute(f"""SELECT count(n),count(*) FILTER(WHERE n IS NULL),
                count(*) FILTER(WHERE n>1)
                FROM (SELECT {ck} FROM {child}) c({aliases})
                LEFT JOIN (SELECT {pk},count(*) FROM {parent} GROUP BY {pk}) p({aliases},n)
                USING ({aliases})""").fetchone()
            original=tuple(int(r[k]) for k in ['matched_records','unmatched_nonblank_records','ambiguous_parent_match_records'])
            results.append(dict(id=r['id'],child=r['child_table'],parent=r['parent_table'],
                         source_matched=original[0],matched=values[0],source_unmatched=original[1],
                         unmatched=values[1],source_ambiguous=original[2],ambiguous=values[2],passed=original==values))
    write_csv(out/'relationships.csv',results)
    require(len(results)==len(plan) and all(r['passed'] for r in lineage+results),'relationship mismatch')


def finish(root,out):
    m,_,spec=load(root)
    def read(name):
        with (out/(name+'.csv')).open(encoding='utf8') as f:
            return list(csv.DictReader(f))
    rows=read('tables')
    require({r['source_file'] for r in rows}=={t['source_file'] for t in m['tables']},'missing table')
    for group in ('files','tables','totals','relationships','lineage'):
        data=read(group)
        require(all(r['passed']=='True' for r in data),'failed '+group)
    with (root/'phase2-final/relationships.csv').open(encoding='utf8') as f:
        planned=sum(1 for _ in csv.DictReader(f))
    layers=sum(2 if t['destination'].startswith('production.') else 1 for t in spec['tables'])
    require(len(read('relationships'))==planned and len(read('lineage'))==layers,'coverage')
    totals={k:sum(int(r[k]) for r in rows) for k in
            'physical active deleted extracted rejected raw_rows typed_rows raw_only raw_values typed_values payloads zero_pointer unspecified null mismatches'.split()}
    require(totals['physical']==totals['raw_rows']==totals['typed_rows']+totals['raw_only']
            ==m['counts']['extracted'] and not totals['mismatches'],'disposition')
    result=dict(migration_id=spec['migration_id'],technical_status='passed',counts=totals,
                files=len(read('files')),companions=sum(r['companion']=='True' for r in read('files')),
                totals=len(read('totals')),relationships=planned,
                evidence={f.name:digest(f) for f in out.iterdir() if f.suffix in ('.csv','.json') and f.name!='summary.json'})
    (out/'summary.json').write_text(json.dumps(result,indent=2),encoding='utf8')


if __name__=='__main__':
    import argparse
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('reports',type=Path)
    cli.add_argument('--output',type=Path,required=True)
    args=cli.parse_args()
    folder=args.output.resolve()
    manifest,_,_=load(args.reports)
    for protected in (Path(manifest['source']),args.reports/'phase3'):
        require(not folder.is_relative_to(protected.resolve()),'output inside source')
    folder.mkdir()
    for check in (physical,relationships,finish):
        check(args.reports,folder)
