import codecs

from etl.common.dbf import MEMO
from etl.common.sql import identifier, literal

PG_ENCODINGS = {'cp866': 'WIN866', 'cp874': 'WIN874', 'cp932': 'SJIS', 'gbk': 'GBK', 'cp949': 'UHC',
                'cp950': 'BIG5', 'ascii': 'UTF8', 'utf-8': 'UTF8',
                **{f'cp125{n}': f'WIN125{n}' for n in range(9)}}


def decoded(value, encoding):
    codec = codecs.lookup(encoding).name
    if codec in PG_ENCODINGS:
        return f"convert_from({value},'{PG_ENCODINGS[codec]}')"
    pairs = {}
    for byte in range(128, 256):
        try:
            pairs[chr(byte)] = bytes([byte]).decode(codec)
        except UnicodeDecodeError:
            pass
    if len(pairs) < 64:
        raise ValueError(f'No PostgreSQL conversion for code page {encoding}')
    return f"translate(convert_from({value},'LATIN1'),{literal(''.join(pairs))},{literal(''.join(pairs.values()))})"


def projection(f):
    value = 's.' + identifier(f['source_field'])
    if f['source_type'] in MEMO:
        value = f"decode({value} #>> '{{value,base64}}','base64')"
    if f['sql_type'] == 'text':
        value = decoded(value, f['encoding'])
    return value


def initialize(db, schema, proposal, mid, pin):
    if not db.execute('SELECT pg_try_advisory_lock(17408301)').fetchone()[0]:
        raise RuntimeError('concurrent run')
    with db.transaction():
        if not db.execute("SELECT to_regclass('foxpro_migration.etl_state')").fetchone()[0]:
            db.execute(schema)
            db.execute(proposal)
            db.execute("""CREATE TABLE foxpro_migration.etl_state (
                source_file text PRIMARY KEY, migration_id text NOT NULL, package_hash text NOT NULL,
                last_recno bigint NOT NULL DEFAULT 0, run_id uuid NOT NULL)""")
        if db.execute("""SELECT count(*) FROM foxpro_migration.etl_state
                         WHERE migration_id <> %s OR package_hash <> %s""", (mid, pin)).fetchone()[0]:
            raise ValueError('checkpoint mismatch')
        if db.execute('SELECT migration_id FROM foxpro_migration.snapshot').fetchall() != [(mid,)]:
            raise ValueError('database mismatch')
        if db.execute('SELECT EXISTS (SELECT FROM foxpro_migration.quarantine)').fetchone()[0]:
            raise ValueError('existing quarantine')


def batch(db, table, fields, payload, lo, hi, checkpoint, run_id, mid, pin):
    raw = fields[0]['raw_table']
    dest = table['destination']
    src = table['source_file']
    names = ', '.join(identifier(f['source_field']) for f in fields)
    with db.transaction():
        db.execute(f'CREATE TEMP TABLE incoming (LIKE {raw} INCLUDING DEFAULTS) ON COMMIT DROP')
        with db.cursor().copy(f'COPY incoming (_source_recno,_is_deleted,{names},_source_unspecified) FROM STDIN') as cp:
            cp.write(payload)
        if db.execute('SELECT count(distinct _source_recno),min(_source_recno),max(_source_recno) FROM incoming').fetchone() != (hi-lo+1,lo,hi):
            raise ValueError('record coverage')
        if hi > checkpoint:
            db.execute(f'INSERT INTO {raw} SELECT * FROM incoming WHERE _source_recno > %s', (checkpoint,))
        changed = db.execute(f"""SELECT s._source_recno FROM incoming s LEFT JOIN
             (SELECT * FROM {raw} WHERE _source_recno BETWEEN %s AND %s) r
             USING (_source_recno) WHERE ROW(s.*) IS DISTINCT FROM ROW(r.*) LIMIT 1""", (lo,hi)).fetchone()
        if changed:
            raise ValueError('raw mismatch')
        if dest.startswith('production.'):
            typed = [f for f in fields if f['column']]
            cols = ', '.join(identifier(f['column']) for f in typed)
            values = ', '.join(projection(f) for f in typed)
            if hi > checkpoint:
                db.execute(f"""INSERT INTO {dest} (migration_id,source_file,source_recno,{cols})
                    SELECT _migration_id,_source_file,_source_recno,{values} FROM incoming s
                    WHERE _source_recno > %s AND NOT _is_deleted""", (checkpoint,))
            actual = ', '.join('d.'+identifier(f['column']) for f in typed)
            changed = db.execute(f"""SELECT s._source_recno FROM incoming s LEFT JOIN
                (SELECT * FROM {dest} WHERE source_recno BETWEEN %s AND %s) d
                ON d.source_recno=s._source_recno WHERE CASE WHEN s._is_deleted THEN d.source_recno IS NOT NULL
                ELSE ROW(d.migration_id,d.source_file,{actual})
                IS DISTINCT FROM ROW(s._migration_id,s._source_file,{values}) END LIMIT 1""", (lo,hi)).fetchone()
            if changed:
                raise ValueError('projection mismatch')
        if hi > checkpoint:
            db.execute("""INSERT INTO foxpro_migration.etl_state VALUES (%s,%s,%s,%s,%s)
                ON CONFLICT(source_file) DO UPDATE SET last_recno=excluded.last_recno,run_id=excluded.run_id""",
                (src,mid,pin,hi,run_id))
