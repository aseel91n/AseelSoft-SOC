from contextlib import closing
from sqlite_runtime import load

sqlite3 = load()

# A keeper connection in demo.py holds this process-local database open.
URI = 'file:aseelsoft_demo?mode=memory&cache=shared'

def get_connection():
    db = sqlite3.connect(URI, uri=True, timeout=5)
    try:
        db.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        db.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
        if hasattr(sqlite3, 'SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION'):
            db.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, False)
        db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        db.row_factory = sqlite3.Row
    except Exception:
        db.close()
        raise
    return db

def init_database():
    with closing(get_connection()) as db:
        db.executescript("""
        PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS details(
            event_id INTEGER PRIMARY KEY REFERENCES events(id), signature TEXT, occurrence INTEGER,
            ip BLOB, device TEXT, os TEXT, browser TEXT, agent TEXT, target TEXT,
            origin TEXT, UNIQUE(signature,occurrence));
        CREATE TABLE IF NOT EXISTS stream_counts(stream TEXT,signature TEXT,n INTEGER,PRIMARY KEY(stream,signature));
        CREATE TABLE IF NOT EXISTS archive_reads(digest TEXT PRIMARY KEY,scanned INTEGER,added INTEGER,checked INTEGER);
        CREATE TABLE IF NOT EXISTS investigations(case_id TEXT PRIMARY KEY,state TEXT);
        CREATE TABLE IF NOT EXISTS v4_meta(name TEXT PRIMARY KEY,value TEXT);

        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT UNIQUE,
            role TEXT CHECK(role IN ('Admin','Viewer')) NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER,expires INTEGER);
        CREATE TABLE IF NOT EXISTS login_attempts(ip TEXT,timestamp INTEGER);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,timestamp TEXT,event TEXT,username TEXT,ip TEXT);
        CREATE TABLE IF NOT EXISTS feed(id INTEGER PRIMARY KEY CHECK(id=1),
          offset INTEGER NOT NULL,marker TEXT NOT NULL,checked INTEGER NOT NULL,
          scanned INTEGER,added INTEGER,skipped INTEGER,pending INTEGER,running INTEGER,rotations INTEGER);
        CREATE TABLE IF NOT EXISTS capture(digest TEXT PRIMARY KEY,captured INTEGER,
          scanned INTEGER,matched INTEGER,oldest INTEGER,newest INTEGER);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,ref TEXT UNIQUE,ts INTEGER,
          site TEXT,mask TEXT,source TEXT,method TEXT,category TEXT,status INTEGER,kind TEXT,
          severity TEXT,suspicious INTEGER,view INTEGER);
        CREATE INDEX IF NOT EXISTS legacy_match ON events(ts,site,status,method,category);
        CREATE INDEX IF NOT EXISTS recent ON events(ts,site);
        CREATE INDEX IF NOT EXISTS bursts ON events(site,source,status,ts);
        CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,site TEXT,source TEXT,kind TEXT,
          severity TEXT,first INTEGER,last INTEGER,hits INTEGER,state TEXT DEFAULT 'Open',note TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS checks(site TEXT,ts INTEGER,status INTEGER,ms INTEGER,
          PRIMARY KEY(site,ts));
        """)

def prune(db, now):
    # Historical records and audit history are retained. Only ephemeral auth state expires.
    db.execute("DELETE FROM sessions WHERE expires<=?",(now,))
    db.execute("DELETE FROM login_attempts WHERE timestamp<=?",(now-60,))
