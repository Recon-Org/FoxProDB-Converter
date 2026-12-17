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
