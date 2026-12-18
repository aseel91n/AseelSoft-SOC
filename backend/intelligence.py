"""Local-only request enrichment and UTC+3 reporting. Never retain URLs or raw agents."""
import hashlib
import ipaddress
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote
from log_parser import parse_log
from monitor import ingest

KSA = timezone(timedelta(hours=3))
HUMAN, BOT, AUTO, UNKNOWN = ('Likely Human Visitors', 'Known Bots',
                             'Suspicious Automated Traffic', 'Unknown Traffic')
GIT, ENV, API, WP, RECON, PROBE, FORCE = (
    'Git Repository Scanning', 'Environment File Scanning', 'API Credential Scanning',
    'WordPress Scanning', 'Automated Reconnaissance', 'Directory and File Probing',
    'Brute Force Indicators')
RULES = [
    (GIT, r'/\.git(?:/|$)'),
    (ENV, r'/\.env(?:[./_-]|$)'),
    (API, r'/(?:\.aws/credentials|\.npmrc|credentials\.json|service[-_]?account\.json|api[-_]?keys?(?:\.json)?|api/(?:credentials|keys|secrets|tokens))(?:/|$)'),
    (WP, r'/(?:wp-(?:admin|login\.php|content|includes|config\.php)|xmlrpc\.php)(?:/|$)'),
    (PROBE, r'/(?:\.svn|\.ssh|backup(?:\.zip|\.sql)?|admin|server-status|config\.php|phpmyadmin|etc/passwd|\.htpasswd|vendor/phpunit)(?:/|$)'),
    ('Login', r'/(?:login|signin|auth|login\.php)(?:/|$)'),
    ('Crawler resource', r'^/(robots\.txt|sitemap\.xml)$')
]

def metadata(line, origin, stream):
    record = parse_log(line)
    if not record:
        return None
    path = unquote(record['path'].split('?')[0].split('#')[0]).lower()
    target = next((name for name, pattern in RULES if re.search(pattern,path)), 'Other')
    fields = line.split('"')
    ua = fields[5].lower() if len(fields)>=7 else ''
    def match(options):
        return next((name for token,name in options if token in ua),'Unknown')
    os = match([('android','Android'),('iphone','iOS'),('ipad','iPadOS'),
                ('windows','Windows'),('macintosh','macOS'),('linux','Linux')])
    browser = match([('edg','Edge'),('opr/','Opera'),('samsungbrowser','Samsung Internet'),
                     ('firefox/','Firefox'),('fxios/','Firefox'),('chrome/','Chrome'),
                     ('crios/','Chrome'),('safari/','Safari')])
    device = ('Tablet' if 'ipad' in ua or 'tablet' in ua or ('android' in ua and 'mobile' not in ua)
              else 'Mobile' if 'mobile' in ua or 'iphone' in ua
              else 'Desktop' if os!='Unknown' else 'Unknown')
    if re.search('googlebot|bingbot|applebot|duckduckbot|yandexbot|baiduspider|facebookexternalhit',ua):
        agent = 'crawler'
    elif re.search('curl/|wget/|python-requests|headless|scrapy|bot|spider|scanner',ua):
        agent = 'tool'
    else:
        agent = 'browser' if browser!='Unknown' else 'unknown'
    return dict(origin=origin, stream=stream, device=device, os=os, browser=browser,
                target=target, agent=agent, signature=hashlib.sha256(line.encode()).hexdigest())

def process(db, raw, stream, origin='Synthetic'):
    if len(raw)>8192:
        return False
    line=raw.decode('utf8','replace').rstrip('\r\n')
    meta=metadata(line,origin,stream)
    if not meta:
        return False
    key=db.execute("SELECT value FROM v4_meta WHERE name='source'").fetchone()
    if not key:
        import secrets
        db.execute("INSERT INTO v4_meta VALUES('source',?)",(secrets.token_hex(32),))
        key=db.execute("SELECT value FROM v4_meta WHERE name='source'").fetchone()
    return ingest(db,line,bytes.fromhex(key[0]),stream,'example.invalid',meta=meta)

def attach(db,m,ts,site,method,category,status,ip):
    # Match multiplicity, not just a timestamp or the IP. Rotated copies reuse ordinal IDs.
    sig=m['signature']
    m['n']=db.execute("""INSERT INTO stream_counts VALUES(?,?,1)
        ON CONFLICT(stream,signature) DO UPDATE SET n=n+1 RETURNING n""",
        (m['stream'],sig)).fetchone()[0]
    if db.execute('SELECT 1 FROM details WHERE signature=? AND occurrence=?',(sig,m['n'])).fetchone():
        return None
    legacy=db.execute("""SELECT id FROM events WHERE ts=? AND site=? AND method=? AND category=?
        AND status=? AND NOT EXISTS(SELECT 1 FROM details WHERE event_id=events.id)
        ORDER BY id LIMIT 1""",(ts,site,method,category,status)).fetchone()
    if legacy:
        save(db,m,legacy[0],ip)
        return None
    return f"v4:{sig}:{m['n']}"

def save(db,m,ident,ip):
    db.execute('INSERT INTO details VALUES(?,?,?,?,?,?,?,?,?,?)',
               (ident,m['signature'],m['n'],ip.packed,m['device'],m['os'],m['browser'],
                m['agent'],m['target'],m['origin']))

def classify(rows):
    n=len(rows)
    span=rows[-1]['ts']-rows[0]['ts']
    views=sum(r['view'] for r in rows)
    assets=any(r['category']=='Asset' and r['status']<400 for r in rows)
    errors=sum(r['status']>=400 for r in rows)
    agent=rows[0]['agent']
    if any(r['attack'] for r in rows):
        return AUTO, 'High' if n>=3 else 'Medium', 'Security indicators: '+next(r['attack'] for r in rows if r['attack'])
    if agent=='crawler' and any(r['method'] in ('GET','HEAD') and r['status']<400 and
            (r['view'] or r['target']=='Crawler resource') for r in rows):
        return BOT,'Medium','Named crawler and successful crawl target; identity unverified'
    if agent=='tool' and n>=3 and (span<=10 or errors>=2):
        return AUTO,'Medium','Automation client with rapid or failed requests'
    if agent=='browser' and views and (assets or (views>=2 and span>=2)) and errors*2<n:
        return HUMAN,'Medium','Browser and successful page with assets or spaced navigation'
    if agent=='browser' and views and not errors:
        return HUMAN,'Low','Browser and successful entry GET only'
    return UNKNOWN,'Low','Insufficient signals' if agent else 'Legacy record without agent or address'

def bounds(q):
    def epoch(field,default):
        if not q.get(field):
            return default
        t=datetime.fromisoformat(q[field])
        if t.tzinfo:
            raise ValueError()
        return int(t.replace(tzinfo=KSA).timestamp())
    start,end=epoch('from',0),epoch('to',253402290000)
    if start>end:
        raise ValueError()
    return start,end

def report(db,q,reveal=False):
    start,end=bounds(q)
    addr=ipaddress.ip_address(q['ip']).packed if q.get('ip') else None
    if addr and not reveal:
        raise ValueError()
    # Group before filtering so selecting a different time window preserves case IDs.
    args=[]
    sql="""SELECT e.id,ts,site,source,method,category,status,kind,severity,suspicious,view,
        ip,device,os,browser,agent,target,origin FROM events e LEFT JOIN details d ON e.id=d.event_id
        WHERE 1=1"""
    if q.get('site') and q['site']!='all':
        sql+=' AND site=?'
        args.append(q['site'])
    if addr:
        sql+=' AND ip=?'
        args.append(addr)
    visits,windows,cases={},defaultdict(deque),{}
    sessions=[]
    bursts=defaultdict(Counter)
    for row in db.execute(sql+' ORDER BY ts,e.id',args):
        r=dict(row)
        key=(r['site'],r['ip'] or r['source'])
        session=key+(r['device'],r['os'],r['browser'],r['agent'])
        if session not in visits or r['ts']-visits[session][-1]['ts']>1800:
            visits[session]=[]
            sessions.append(visits[session])
        visits[session].append(r)
        window=windows[key]
        while window and window[0]['ts']<r['ts']-60:
            expired=window.popleft()
            for flag in ('failed','miss'):
                bursts[key][flag]-=int(expired[flag])
        window.append(r)
        r['attack']=r['target'] if r['target'] in (GIT,ENV,API,WP,PROBE) else PROBE if r['kind'] in ('Sensitive File Probe','Admin Panel Probe') else r['kind'] if r['suspicious'] else ''
        if r['attack']:
            r['severity']='High' if 200<=r['status']<300 else 'Medium'
        r['failed']=r['status'] in (401,403,429) and r['target'] in ('Login',WP) and r['method']=='POST'
        r['miss']=r['status'] in (403,404) and r['category']!='Asset'
        for flag in ('failed','miss'):
            bursts[key][flag]+=int(r[flag])
        if r['failed'] and bursts[key]['failed']>=5:
            for x in window if bursts[key]['failed']==5 else [r]:
                if x['failed']:
                    x.update(attack=FORCE,severity='High')
        elif r['miss'] and bursts[key]['miss']>=5:
            for x in window if bursts[key]['miss']==5 else [r]:
                if x['miss'] and not x['attack']:
                    x.update(attack=RECON,severity='Medium')
    states=dict(db.execute('SELECT case_id,state FROM investigations'))
    def visible(r):
        return start<=r['ts']<=end and all(not q.get(k) or q[k]==str(r[k] or 'Unknown')
            for k in ('device','severity','attack','status'))
    def address(r):
        return str(ipaddress.ip_address(r['ip'])) if reveal and r['ip'] else 'Hidden' if r['ip'] else 'Unavailable'
    counts=Counter()
    results=[]
    incidents=[]
    ordered=[]
    for rows in sessions:
        label,confidence,reason=classify(rows)
        ordered.extend((r['ts'],r['id'],r,label) for r in rows if r['attack'])
        if q.get('visitor') and q['visitor']!=label:
            continue
        chosen=[r for r in rows if visible(r)]
        if not chosen:
            continue
        first=chosen[0]
        counts[label]+=len(chosen)
        results.append(dict(first=first['ts'],last=chosen[-1]['ts'],site=first['site'],ip=address(first),
            device=first['device'] or 'Unknown',os=first['os'] or 'Unknown',browser=first['browser'] or 'Unknown',
            requests=len(chosen),views=sum(x['view'] for x in chosen),visitor=label,confidence=confidence,
            reason=reason,origin=first['origin'] or 'v3',http=sorted(set(x['status'] for x in chosen))))
    # Build cases in time order across agents. Filters select evidence without changing case identity.
    for ts,ident,r,label in sorted(ordered):
        key=(r['site'],r['ip'] or r['source'],r['attack'])
        if key not in cases or ts-cases[key]['end']>300:
            cid='I'+str(ident)
            cases[key]=dict(id=cid,site=r['site'],ip=address(r),attack=r['attack'],hits=0,
                            state=states.get(cid,'Open'),severity='Medium',codes=Counter())
        c=cases[key]
        if ident<int(c['id'][1:]):
            c['id']='I'+str(ident)
            c['state']=states.get(c['id'],'Open')
        c['end']=ts
        if not visible(r) or (q.get('visitor') and q['visitor']!=label):
            continue
        if not c['hits']:
            c['first']=ts
            c['evidence']=Counter()
            incidents.append(c)
        c['last']=ts
        c['evidence'][r['method']+' '+(r['target'] if r['target'] not in (None,'Other') else r['category'])]+=1
        c['hits']+=1
        c['codes'][str(r['status'])]+=1
        if r['severity']=='High':
            c['severity']='High'
    offset=max(0,int(q.get('offset',0)))
    def page(items):
        return sorted(items,key=lambda x:x['last'],reverse=True)[offset:offset+100]
    return dict(requests=sum(counts.values()),views=sum(x['views'] for x in results),sessions=len(results),
        counts=counts,visits=page(results),cases=page(incidents),caseCount=len(incidents),
        archives=db.execute('SELECT count(*) FROM archive_reads').fetchone()[0])
