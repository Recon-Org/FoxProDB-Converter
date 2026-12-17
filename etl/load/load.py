import argparse
from collections import Counter
import gzip
from itertools import islice
import json
import os
from pathlib import Path
import time
from uuid import uuid4

import psycopg

from etl.common.files import digest
from etl.common.sql import identifier
from etl.load.database import batch, initialize
from etl.transform.design import design


def prepare(root, cfg):
    p = root / 'phase4'
    if digest(p/'package.json') != cfg['package_sha256'] or digest(root/'phase7/proposal.sql') != cfg['proposal_sha256']:
        raise ValueError('package pin')
    pkg = json.loads((p/'package.json').read_bytes())
    for file in ('load.sql.gz', 'validate.sql', 'schema.sql', 'mapping.csv'):
        if digest(p/file) != pkg['sha256'][file]:
            raise ValueError('artifact hash')
    spec, sql, _ = design(root)
    if sql.strip() != (root/'phase7/proposal.sql').read_text(encoding='utf8').strip():
        raise ValueError('design mismatch')
    if json.loads(json.dumps(spec)) != json.loads((root/'phase7/design.json').read_bytes()):
        raise ValueError('mapping mismatch')
    manifest = json.loads((root/'phase3/manifest.json').read_bytes())
    encodings = {t['source_file']: t['encoding'] for t in manifest['tables']}
    for column in spec['columns']:
        column['encoding'] = encodings[column['source_file']]
    _, begin, body = sql.partition('\nBEGIN;\n')
    if not begin or not body.endswith('\nCOMMIT;'):
        raise ValueError('unexpected transaction wrapper')
    return spec, (p/'schema.sql').read_text(encoding='utf8'), body.removesuffix('\nCOMMIT;')


def consume(stream, spec, schema, root, cfg, db, report, emit):
    header = ('BEGIN;\n'+schema).encode()
    if stream.read(len(header)) != header:
        raise ValueError('schema prefix')
    for table in spec['tables']:
        src = table['source_file']
        fields = [f for f in spec['columns'] if f['source_file']==src]
        raw = fields[0]['raw_table']
        names = ['_source_recno','_is_deleted',*(f['source_field'] for f in fields),'_source_unspecified']
        head = 'COPY foxpro_raw.'+identifier(raw.split('.')[1])+' ('+', '.join(map(identifier,names))+') FROM STDIN;\n'
        report['position'] = dict(source_file=src)
        if stream.readline() != head.encode():
            raise ValueError('COPY header')
        total = table['active']+table['deleted']
        prior = db.execute('SELECT last_recno FROM foxpro_migration.etl_state WHERE source_file=%s',(src,)).fetchone() if db else None
        checkpoint = prior[0] if prior else 0
        if not 0 <= checkpoint <= total:
            raise ValueError('checkpoint range')
        flags = Counter()
        for lo in range(1,total+1,cfg['batch_size']):
            hi = min(total,lo+cfg['batch_size']-1)
            report['position'] = dict(source_file=src, first=lo, last=hi)
            lines = list(islice(stream,hi-lo+1))
            if len(lines) != hi-lo+1:
                raise ValueError('truncated batch')
            for n,line in enumerate(lines,lo):
                number, flag, rest = line.split(b'\t',2)
                if int(number)!=n or flag not in (b't',b'f') or rest.count(b'\t')!=len(fields):
                    raise ValueError('COPY row')
                flags[flag] += 1
            if db:
                for attempt in range(cfg['retries']+1):
                    try:
                        batch(db,table,fields,b''.join(lines),lo,hi,checkpoint,report['run_id'],
                              spec['migration_id'],cfg['package_sha256'])
                        break
                    except (psycopg.errors.DeadlockDetected, psycopg.errors.SerializationFailure,
                            psycopg.errors.LockNotAvailable):
                        if attempt==cfg['retries']:
                            raise
                        emit('retry',attempt=attempt+1,**report['position'])
                        time.sleep(2**attempt)
            emit('verified' if db else 'scanned',**report['position'])
        if stream.readline()!=b'\\.\n' or flags[b't']!=table['deleted']:
            raise ValueError('COPY trailer or deletion count')
        result = dict(source_file=src, active=flags[b'f'], deleted=flags[b't'], checkpoint_at_start=checkpoint)
        if db:
            result['raw_rows'] = db.execute(f'SELECT count(*) FROM {raw}').fetchone()[0]
            if result['raw_rows']!=total:
                raise ValueError('raw total')
            dest=table['destination']
            if dest.startswith('production.'):
                result['typed_rows']=db.execute(f'SELECT count(*) FROM {dest}').fetchone()[0]
                if result['typed_rows']!=table['active']:
                    raise ValueError('typed total')
        report['tables'].append(result)
        emit('table_complete',**result)
    validation = (root/'phase4/validate.sql').read_text(encoding='utf8')
    report['position'] = dict(step='reconciliation')
    if stream.read() != (validation+'COMMIT;\n').encode():
        raise ValueError('unexpected trailer')
    if db:
        db.execute(validation)
    if digest(root/'phase4/load.sql.gz')!=json.loads((root/'phase4/package.json').read_bytes())['sha256']['load.sql.gz']:
        raise ValueError('package changed')


def run(config, apply):
    cfg=json.loads(config.read_bytes())
    root=(config.parent/cfg['reports']).resolve(strict=True)
    if (type(cfg['batch_size']) is not int or not 1<=cfg['batch_size']<=100000
            or type(cfg['retries']) is not int or not 0<=cfg['retries']<=5):
        raise ValueError('invalid configuration')
    run_id=str(uuid4())
    folder=root/'phase8'/run_id
    folder.mkdir(parents=True)
    report=dict(run_id=run_id,mode='apply' if apply else 'dry-run',tables=[],position=dict(step='preflight'))
    print(folder,flush=True)
    db=None
    with (folder/'events.jsonl').open('x',encoding='utf8') as log:
        def emit(event,**details):
            print(json.dumps(dict(time=time.time(),run_id=run_id,event=event,**details)),file=log,flush=True)
        try:
            spec,schema,proposal=prepare(root,cfg)
            report['migration_id']=spec['migration_id']
            emit('started',mode=report['mode'],migration_id=spec['migration_id'])
            if apply:
                report['position']=dict(step='database_setup')
                if not all(os.getenv(k) for k in ('PGHOST','PGUSER','PGDATABASE','PGPORT')) or os.environ['PGDATABASE']!=cfg['database']:
                    raise ValueError('explicit target required')
                if os.environ['PGHOST'] not in ('127.0.0.1','::1') and os.getenv('PGSSLMODE')!='verify-full':
                    raise ValueError('remote certificate verification required')
                db=psycopg.connect(autocommit=True,connect_timeout=10)
                db.execute("SET search_path TO pg_catalog, pg_temp")
                db.execute("SET lock_timeout TO '15s'")
                if db.info.dbname!=cfg['database'] or db.info.encoding!='utf-8':
                    raise ValueError('target mismatch')
                report['server_version']=db.info.server_version
                initialize(db,schema,proposal,spec['migration_id'],cfg['package_sha256'])
            with gzip.open(root/'phase4/load.sql.gz','rb') as stream:
                consume(stream,spec,schema,root,cfg,db,report,emit)
            report['status']='passed'
        except (Exception,KeyboardInterrupt) as exc:
            report.update(status='failed',error=type(exc).__name__,sqlstate=getattr(exc,'sqlstate',None))
            if 'first' in report['position']:
                (folder/'quarantine.json').write_text(json.dumps(dict(report['position'],run_id=run_id,
                    migration_id=report['migration_id'],error=report['error'],sqlstate=report['sqlstate'])),encoding='utf8')
        finally:
            if db:
                db.close()
        emit(report['status'],position=report['position'],error=report.get('error'))
        (folder/'validation.json').write_text(json.dumps(report,indent=2),encoding='utf8')
        print(report['status'],report.get('error',''),report['position'],flush=True)
        return report['status']=='passed'


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--config',type=Path,default=Path('etl.json'))
    cli.add_argument('--apply',action='store_true',help='write to the test database named in the config')
    args=cli.parse_args()
    raise SystemExit(0 if run(args.config,args.apply) else 1)
