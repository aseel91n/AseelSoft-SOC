"""Sanitised CloudPanel exports only. No network, credentials or raw log files."""
import hashlib
import re
import time

from monitor import incident

def info(db):
    row = db.execute('SELECT captured, scanned, matched, oldest, newest FROM capture').fetchone()
    return dict(row) if row else None

def import_sample(db, lines, scanned, captured):
    """Accept a bounded snapshot. Duplicate observations are preserved within the sample.
    Refuse overlapping batches when there is no stream cursor to deduplicate them.
    Caller supplies an explicit transaction.
    """
    now = int(time.time())
    if not 0 < len(lines) <= scanned <= 10000 or not now-2592000 <= captured <= now+1:
        raise ValueError('Invalid sample size or date')
    records=[]
    for line in lines:
        m=re.fullmatch(r'([0-9]{10}),([pb]),([EAO]),([GHO]),([1-5][0-9]{2}),([1-9][0-9]{0,4})',line)
        if not m:
            raise ValueError('Only sanitised fields are accepted')
        t,s,c,verb,code,alias=m.groups()
        ts,status=int(t),int(code)
        if not now-2592000<=ts<=captured:
            raise ValueError('Outside retention interval')
        records.append((ts,'portfolio' if s=='p' else 'bloom',
                        dict(E='Entry',A='Asset',O='Other')[c],
                        dict(G='GET',H='HEAD',O='OTHER')[verb],status,alias))
    records.sort()
    batch=hashlib.sha256(repr(records).encode()).hexdigest()
    if db.execute('SELECT 1 FROM capture WHERE digest=?',(batch,)).fetchone():
        return 0
    if db.execute('SELECT 1 FROM events LIMIT 1').fetchone() or info(db):
        raise ValueError('A snapshot already exists. Do not merge overlapping samples.')
    for i,(ts,site,category,method,status,alias) in enumerate(records):
        source=f'S{alias.zfill(3)}'
        view=int(method=='GET' and category=='Entry' and (200<=status<300 or status==304))
        kind={403:'Access forbidden',404:'Resource not found'}.get(status,'Server error' if status>=500 else 'Status only')
        severity='Medium' if status>=500 else 'Info'
        db.execute("""INSERT INTO events(ref,ts,site,mask,source,method,category,status,kind,severity,suspicious,view)
          VALUES(?,?,?,?,?,?,?,?,?,?,NULL,?)""",
          (f'{batch}:{i}',ts,site,'Withheld',source,method,category,status,kind,severity,view))
        if status>=500:
            incident(db,site,source,kind,severity,ts)
        if status in (403,404):
            n=db.execute('SELECT count(*) FROM events WHERE site=? AND source=? AND status=? AND ts BETWEEN ? AND ?',
                         (site,source,status,ts-60,ts)).fetchone()[0]
            if n>=5:
                incident(db,site,source,f'Repeated HTTP {status}','Medium' if status==403 else 'Low',ts)
    db.execute('INSERT INTO capture VALUES (?,?,?,?,?,?)',
               (batch,captured,scanned,len(records),records[0][0],records[-1][0]))
    return len(records)
