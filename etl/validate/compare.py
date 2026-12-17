from base64 import b64encode
from collections import Counter
from contextlib import ExitStack
from datetime import date, datetime, timedelta
from decimal import Decimal, localcontext
import json
from pathlib import Path
import struct

from etl.common.dbf import bounds
from etl.common.files import opened
from etl.common.sql import identifier


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def expected(v, k, memo, block):
    if k in 'CVQ0':
        return v, v
    if k in 'MGPW':
        ptr = int.from_bytes(v,'little') if len(v)==4 else int(v.strip(b' \0') or 0)
        if not ptr:
            return {'memo_pointer':0}, None
        pos = ptr*block
        sig,size = struct.unpack_from('>II',memo,pos)
        data = memo[pos+8:pos+8+size]
        require(len(data)==size and pos>=512 and sig in (0,1,2),'memo bounds')
        return dict(memo_pointer=ptr,signature=sig,value={'base64':b64encode(data).decode()}),data
    if k == 'D':
        val = date(int(v[:4]),int(v[4:6]),int(v[6:])) if v.strip(b' 0') else None
    elif k == 'T':
        day,ms = struct.unpack('<II',v)
        require(ms<86400000 and (day or not ms),'timestamp')
        val = datetime.fromordinal(day-1721425)+timedelta(milliseconds=ms) if day else None
    elif k in 'NF':
        val = Decimal(v.strip(b' \0').decode()) if v.strip(b' \0') else None
    elif k == 'Y':
        val = Decimal(int.from_bytes(v,'little',signed=True)).scaleb(-4)
    elif k == 'B':
        val, = struct.unpack('<d',v)
    elif k == 'I':
        val = int.from_bytes(v,'little',signed=True)
    elif k == 'L':
        val = {b'T':True,b'Y':True,b'F':False,b'N':False,b' ':None,b'?':None}[v.upper()]
    else:
        raise ValueError('unknown type')
    return val,val


def stored(v, f, bits):
    if f.get('null_bit') is not None and bits & (1 << f['null_bit']):
        return None
    if f.get('length_bit') is not None and bits & (1 << f['length_bit']):
        require(v[-1] < len(v), 'variable length')
        return v[:v[-1]]
    return v


def compare(db, snap, t, fs, spec, archive, discrepancies, totals):
    src=t['path']
    cols=[c for c in spec['columns'] if c['source_file']==src]
    require([c['source_field'] for c in cols]==[f['name'] for f in fs],src)
    raw,dest=cols[0]['raw_table'],cols[0]['destination']
    typed=dest.startswith('production.')
    typed_cols=[c for c in cols if typed and c['column']]
    position={c['source_field']:i for i,c in enumerate(typed_cols)}
    sums={c['source_field']:Decimal(0) for c in typed_cols if c['source_type'] in 'NFYI'}
    bitmap=next((bounds(f) for f in fs if f['type']=='0'),slice(0,0))
    select=['r._source_recno','r._is_deleted','r._source_unspecified::text']
    select.extend('r.'+identifier(f['name']) for f in fs)
    join=''
    if typed:
        join=f' LEFT JOIN {dest} d ON d.source_recno=r._source_recno'
        select.append('d.source_recno')
        select.extend('d.'+identifier(c['column']) for c in typed_cols)
    query=f"SELECT {','.join(select)} FROM {raw} r {join} ORDER BY r._source_recno"
    checks=[(i,f,f['name'],f['type'],bounds(f),c['sql_type'],position.get(f['name'])) for i,(f,c) in enumerate(zip(fs,cols))]
    count=Counter()
    n=0
    def mismatch(field,layer):
        count['mismatches']+=1
        if count['mismatches']<=20:
            discrepancies.append(dict(table=src,recno=n,field=field,layer=layer))
    with ExitStack() as stack, localcontext(prec=60):
        data=opened(stack,snap/src)
        memo,block=None,0
        for path in t['companions']:
            if Path(path).suffix.lower() in ('.dct','.fpt'):
                memo=opened(stack,snap/path)
                block=int.from_bytes(memo[6:8],'big')
        cursor=stack.enter_context(db.cursor(name='physical_readback',binary=True))
        cursor.itersize=5000
        cursor.execute(query)
        pos,width=t['header_length'],t['record_length']
        offset=4+len(fs)
        for n,row in enumerate(cursor,1):
            record=data[pos:pos+width]
            pos+=width
            if row[0]!=n or record[:1] not in (b'*',b' ') or row[1]!=(record[:1]==b'*'):
                mismatch('*','identity or deletion')
            live=typed and not row[1]
            if typed and row[offset-1]!=(n if live else None):
                mismatch('*','typed record')
            count['deleted' if row[1] else 'active']+=1
            tags={}
            bits=int.from_bytes(record[bitmap],'little')
            for i,f,name,k,sl,sqltype,column in checks:
                value=stored(record[sl],f,bits)
                if value is None:
                    original=converted=None
                    tags[name]={'base64':b64encode(record[sl]).decode(),'null':True}
                    count['null']+=1
                else:
                    original,converted=expected(value,k,memo,block)
                if value is not None and original is None:
                    tags[name]={'base64':b64encode(value).decode()}
                    count['unspecified']+=1
                if k in 'MGPW' and value is not None:
                    count['zero_pointer' if converted is None else 'payloads']+=1
                if live and sqltype=='text' and converted is not None:
                    converted=converted.decode(t['encoding'])
                if original!=row[3+i]:
                    mismatch(name,'raw')
                if live and column is not None:
                    if converted!=row[offset+column]:
                        mismatch(name,'typed')
                    if name in sums and converted is not None:
                        sums[name]+=converted
            if (row[2]!='{}' or tags) and json.loads(row[2])!=tags:
                mismatch('*','unspecified tags')
    typed_rows=db.execute(f'SELECT count(*) FROM {dest}').fetchone()[0] if typed else 0
    for name,total in sums.items():
        target=db.execute(f"SELECT coalesce(sum({identifier(typed_cols[position[name]]['column'])}),0) FROM {dest}").fetchone()[0]
        totals.append(dict(source_file=src,field=name,rows=typed_rows,source_total=total,target_total=target,passed=total==target))
    c=archive['counts']
    passed=(n==t['counts']['physical']==c.get('extracted',0)==t['declared_records']
            and count['active']==c.get('active',0)==t['counts']['active']
            and count['deleted']==c.get('deleted',0)==t['counts']['deleted']
            and not c.get('quarantined',0) and not count['mismatches'] and (not typed or typed_rows==count['active']))
    return dict(source_file=src,physical=t['counts']['physical'],active=count['active'],deleted=count['deleted'],
                extracted=c.get('extracted',0),rejected=c.get('quarantined',0),raw_rows=n,typed_rows=typed_rows,
                raw_only=n-typed_rows,fields=len(fs),raw_values=n*len(fs),
                typed_values=typed_rows*len(typed_cols),payloads=count['payloads'],zero_pointer=count['zero_pointer'],
                unspecified=count['unspecified'],null=count['null'],mismatches=count['mismatches'],passed=passed)
