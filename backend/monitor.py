"""Offline processing only. No file watcher, network listener or import route."""
import hashlib,hmac,ipaddress,time,re
from datetime import datetime

from log_parser import parse_log
from detector import analyze_request

SITES=('portfolio','bloom','home')
RANGES={'1h':3600,'24h':86400,'7d':604800,'30d':2592000}

def incident(db,site,source,kind,level,ts):
    row=db.execute("""SELECT id FROM incidents WHERE site=? AND source=? AND kind=?
       AND last BETWEEN ? AND ? AND state IN ('Open','Investigating') ORDER BY last DESC LIMIT 1""",
       (site,source,kind,ts-300,ts)).fetchone()
    if row:
        db.execute('UPDATE incidents SET last=?,hits=hits+1 WHERE id=?',(ts,row[0]))
    else:
        db.execute('INSERT INTO incidents(site,source,kind,severity,first,last,hits) VALUES(?,?,?,?,?,?,1)',
                   (site,source,kind,level,ts,ts))

def ingest(db, line, key, position, host, *, after=0, meta=None):
    # v4 supplies enrichment metadata only through the trusted local collector.
    if host!='example.invalid' or len(line)>8192 or not key or not position:
        return False
    record=parse_log(line)
    if not record or not re.fullmatch(r'(?:HTTP/)?[123](?:[.][0-9])?',record['protocol']):
        return False
    path=record['path'].split('?',1)[0].split('#',1)[0]
    route=re.fullmatch(r'/(portfolio|bloom)(/.*)?',path)
    if meta is not None and not route and path.startswith('/') and not path.startswith('//') and (path in ('/','/index.html','/robots.txt','/sitemap.xml','/favicon.ico')
            or path.startswith(('/assets/','/css/','/js/')) or meta['target']!='Other'):
        route=(None,'home',path)
    if not route or re.search(r'(?i)%2f|%5c|%2e|%25|\\|(?:^|/)\.{1,2}(?:/|$)', path):
        return False
    site=route[1]
    try:
        ip=ipaddress.ip_address(record['ip'])
        ts=int(datetime.strptime(record['timestamp'],'%d/%b/%Y:%H:%M:%S %z').timestamp())
    except (ValueError,OverflowError,OSError):
        return False
    status=record['status']
    if ts<=after or not 100<=status<=599 or ts>time.time()+1 or (meta is None and ts<time.time()-2592000):
        return False
    mask='Withheld' if after or meta is not None else str(ipaddress.ip_network((ip,24 if ip.version==4 else 48),strict=False))
    sign=lambda s:hmac.new(key,s.encode(),hashlib.sha256).hexdigest()
    source=sign(str(ts//86400)+':'+ip.packed.hex())[:16]
    method=record['method']
    if method not in ('GET','HEAD','POST','OPTIONS','PUT','DELETE','PATCH'):
        method='OTHER'
    category='Entry' if route[2] in (None,'/','/index.html') else 'Other'
    if path.lower().endswith(('.png','.jpg','.svg','.js','.css','.woff2','.ico','.pdf')):
        category='Asset'
    view=int(category=='Entry' and method=='GET' and (200<=status<300 or status==304))
    result=analyze_request(path,status)
    kind=result['event_type']
    level=result['severity'] if result['suspicious'] or status>=500 else 'Info'
    ref=sign('record:'+str(position))
    if meta is not None:
        from intelligence import attach
        ref=attach(db,meta,ts,site,method,category,status,ip)
        if ref is None:
            return False
        if meta['target'] not in ('Other','Login','Crawler resource'):
            kind=meta['target']
            level='High' if status<300 else 'Medium'
            result['suspicious']=True
    written=db.execute("""INSERT OR IGNORE INTO events
        (ref,ts,site,mask,source,method,category,status,kind,severity,suspicious,view)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ref,ts,site,mask,source,method,category,status,kind,level,int(result['suspicious']),view))
    if not written.rowcount:
        return False
    if meta is not None:
        from intelligence import save
        save(db,meta,written.lastrowid,ip)
    if result['suspicious'] or status>=500:
        incident(db,site,source,kind,level,ts)
    if status in (403,404):
        count=db.execute('SELECT count(*) FROM events WHERE site=? AND source=? AND status=? AND ts BETWEEN ? AND ?',
                         (site,source,status,ts-60,ts)).fetchone()[0]
        if count>=5:
            incident(db,site,source,f'Repeated HTTP {status}','Medium' if status==403 else 'Low',ts)
    return True

def record_check(db,site,ts,status,ms):
    if site not in SITES or not (status==0 or 100<=status<600) or ms<0:
        raise ValueError('Invalid check')
    if not db.execute('INSERT OR IGNORE INTO checks VALUES(?,?,?,?)',(site,ts,status,ms)).rowcount:
        return
    last=db.execute('SELECT ts,status FROM checks WHERE site=? ORDER BY ts DESC LIMIT 3',(site,)).fetchall()
    if len(last)==3 and last[0][0]-last[2][0]<=180 and all(not 200<=r[1]<400 for r in last):
        incident(db,site,'monitor','Availability failure','Critical',ts)

def summary(db,site,period,now):
    start=now-RANGES[period]
    scope="ts BETWEEN ? AND ? AND (?='all' OR site=?)"
    args=[start,now,site,site]
    def rows(sql,tail=''):
        return [dict(r) for r in db.execute(sql+' WHERE '+scope+' '+tail,args)]
    totals=rows("""SELECT site,count(*) requests,sum(view) views,count(DISTINCT source) sources,
        CASE WHEN count(suspicious)=count(*) THEN sum(suspicious) END flagged,sum(status=403) forbidden,sum(status=404) missing,
        sum(status=500) error500,sum(status>=500) errors,max(ts) latest FROM events""","GROUP BY site")
    buckets=[0]*24
    for row in db.execute("SELECT min(23,(ts-?)/?) bucket,count(*) n FROM events WHERE ts BETWEEN ? AND ? AND (?='all' OR site=?) GROUP BY bucket",
                          [start,RANGES[period]//24,*args]):
        buckets[row[0]]=row[1]
    health=[]
    for s in SITES[:2] if site=='all' else (site,):
        checks=db.execute('SELECT ts,status,ms FROM checks WHERE site=? AND ts BETWEEN ? AND ? ORDER BY ts DESC',(s,start,now)).fetchall()
        item=dict(site=s,samples=len(checks),state='Not monitored',recent=[dict(r) for r in checks[:20]])
        if checks:
            item.update(dict(checks[0]))
            item['state']='Stale' if now-item['ts']>150 else ('Online' if 200<=item['status']<400 else 'Check failed')
            item['uptime']=round(100*sum(200<=r['status']<400 for r in checks)/len(checks),2)
        health.append(item)
    return dict(start=start,end=now,sites=totals,buckets=buckets,health=health,
        responses=rows("SELECT site,status,count(*) n FROM events","GROUP BY site,status ORDER BY site,status"),
        sources=rows("SELECT source,mask,count(*) requests,CASE WHEN count(suspicious)=count(*) THEN sum(suspicious) END flagged FROM events","GROUP BY source,mask ORDER BY requests DESC LIMIT 50"),
        unique=rows("SELECT count(DISTINCT source) n FROM events")[0]['n'],
        incidents=[dict(r) for r in db.execute("SELECT * FROM incidents WHERE last BETWEEN ? AND ? AND (?='all' OR site=?) ORDER BY last DESC,id DESC LIMIT 100",args)],
        open=db.execute("SELECT count(*) FROM incidents WHERE last BETWEEN ? AND ? AND (?='all' OR site=?) AND state IN ('Open','Investigating')",args).fetchone()[0])
