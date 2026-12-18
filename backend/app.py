import sqlite3
from flask import Flask, jsonify, send_from_directory
from pathlib import Path
from database import get_connection, init_database
from contextlib import closing
from datetime import datetime, timezone
import time
import hashlib
from flask import request, session, redirect, render_template
from datetime import timedelta
import secrets

from flask import g, abort
from snapshot import info
from monitor import summary,SITES,RANGES
import logging
app=Flask(__name__,template_folder="../frontend",static_folder=None)
app.secret_key=secrets.token_bytes(32)
app.config.update(TRUSTED_HOSTS=['127.0.0.1','localhost'],SESSION_COOKIE_NAME='aseel_demo_v4',
                  SESSION_COOKIE_SECURE=False)
logging.getLogger("werkzeug").setLevel(logging.ERROR)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=16384
)

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/style.css")
def stylesheet():
    return send_from_directory(FRONTEND_DIR, "style.css")


@app.get("/chart.js")
def chart():
    return send_from_directory(FRONTEND_DIR,"chart.js")

@app.get("/intelligence.js")
def intel_script():
    return send_from_directory(FRONTEND_DIR,"intelligence.js")

@app.route("/script.js")
def javascript():
    return send_from_directory(FRONTEND_DIR, "script.js")




@app.get('/api/health')
def health():
    with closing(get_connection()) as db:
        db.execute('SELECT 1')
    return jsonify(version='4.0',database='memory',server_connected=False,mode='demo')

def filters():
    site=request.args.get('site','all')
    period=request.args.get('period','24h')
    if site not in (*SITES,'all') or period not in RANGES or request.args.get('mode'):
        abort(400)
    return site,period

@app.get('/api/summary')
def dashboard():
    site,period=filters()
    now=int(time.time())
    with closing(get_connection()) as db,db:
        result=summary(db,site,period,now)
        result['capture']=info(db)
        result['feed']=None
        return jsonify(result)

@app.get('/api/logs')
def logs():
    site,period=filters()
    before=request.args.get('before','9223372036854775807')
    if not before.isascii() or not before.isdecimal() or len(before)>19 or int(before)>2**63-1:
        abort(400)
    now=int(time.time())
    args=(now-RANGES[period],now,int(before),site,site,request.args.get('alerts')=='1')
    with closing(get_connection()) as db:
        data=db.execute('''SELECT id,ts,site,mask,method,category,status,kind,severity
            FROM events WHERE ts BETWEEN ? AND ? AND id<?
            AND (?='all' OR site=?) AND (?=0 OR suspicious=1 OR status>=400)
            ORDER BY id DESC LIMIT 51''',args).fetchall()
    return jsonify(rows=[dict(r) for r in data[:50]],more=len(data)>50)

@app.post('/api/incidents/<int:ident>')
def change(ident):
    if g.role!='Admin':
        abort(403)
    if not secrets.compare_digest(request.headers.get('X-CSRF-Token','').encode(),session['csrf_token'].encode()):
        abort(403)
    payload=request.get_json()
    if not isinstance(payload,dict):
        abort(400)
    state=payload.get('state')
    note=payload.get('note','')
    if state not in ('Open','Investigating','Resolved','False Positive','Closed') or not isinstance(note,str) or len(note)>300:
        abort(400)
    with closing(get_connection()) as db,db:
        if not db.execute("UPDATE incidents SET state=?,note=? WHERE id=? AND site IN ('portfolio','bloom','home') ",(state,note,ident)).rowcount:
            abort(404)
        db.execute("INSERT INTO audit(timestamp,event,username,ip) VALUES (?,?,?,?)",
           (datetime.now(timezone.utc).isoformat(),f'Incident {ident}: {state}',session['username'],'local'))
    return jsonify(ok=True)

@app.before_request
def require_login():
    if request.remote_addr != '127.0.0.1':
        abort(403)
    if request.host.split(chr(58))[0] not in app.config['TRUSTED_HOSTS']:
        abort(400)

    public_routes = {
        "/login",
        "/login.css",
        "/favicon.ico"
    }

    if request.path in public_routes:
        return None
    token = session.get("sid", "")
    with closing(get_connection()) as db:
        valid = db.execute("SELECT role,expires FROM sessions JOIN users ON users.id=sessions.user_id WHERE token=? AND user_id=? AND expires>?", (digest(token), session.get("user_id"), int(time.time()))).fetchone()
    if not valid:
        session.clear()

        if request.path.startswith("/api/"):
            return jsonify({
                "error": "Unauthorized"
            }), 401

        return redirect("/login")
    g.role=valid["role"]; g.remaining=valid["expires"]-int(time.time())


@app.route("/login.css")
def login_stylesheet():

    return send_from_directory(FRONTEND_DIR, "login.css")


@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":

        if not allow_attempt():
            audit("LOGIN_RATE_LIMITED")
            return rate_limit_exceeded(None)
        token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(
            token.encode(), session["csrf_token"].encode()
        ):
            audit("CSRF_REJECTED")
            return "Invalid security token", 403

        role = request.form.get('role')
        if role not in ('Admin', 'Viewer'):
            abort(400)
        username = 'Demo ' + role

        connection = get_connection()

        try:

            user = connection.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        finally:

            connection.close()

        if user:
            sid = secrets.token_urlsafe(32)
            with closing(get_connection()) as db, db:
                db.execute("DELETE FROM sessions WHERE expires<=? OR token=?", (int(time.time()), digest(session.get("sid", ""))))
                db.execute("INSERT INTO sessions VALUES (?,?,?)", (digest(sid), user["id"], int(time.time())+1800))
            audit("LOGIN_SUCCESS", username)

            session.clear()
            session.permanent = True
            session["sid"] = sid
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["csrf_token"] = secrets.token_hex(32)

            return redirect("/")

        audit("LOGIN_FAILED")
        error = "Demo role unavailable."

    return render_template(
        "login.html",
        error=error,
        csrf_token=session["csrf_token"]
    )
@app.route("/api/session")
def session_info():

    return jsonify({
        "username": session["username"], "role":g.role,"remaining":g.remaining,
        "csrf_token": session["csrf_token"]
    })


@app.route("/logout", methods=["POST"])
def logout():

    token = request.form.get("csrf_token", "")

    if not token or not secrets.compare_digest(
        token.encode(), session.get("csrf_token", "").encode()
    ):
        return "Invalid security token", 403

    audit("LOGOUT", session.get("username"))
    with closing(get_connection()) as db, db:
        db.execute("DELETE FROM sessions WHERE token=?", (digest(session.get("sid", "")),))
    session.clear()
    return redirect("/login")
@app.errorhandler(429)
def rate_limit_exceeded(error):

    return render_template(
        "login.html",
        error="Too many login attempts. Please try again later.",
        csrf_token=session.get("csrf_token", "")
    ), 429

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, private"
    )

    return response

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(event, username=None):
    with closing(get_connection()) as db, db:
        db.execute("INSERT INTO audit(timestamp,event,username,ip) VALUES (?,?,?,?)", (datetime.now(timezone.utc).isoformat(), event, (username or "")[:100], "local"))


def allow_attempt():
    now = int(time.time())
    ip = "local"
    with closing(get_connection()) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM login_attempts WHERE timestamp<=?", (now-60,))
        count = db.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=?", (ip,)).fetchone()[0]
        if count >= 5:
            return False
        db.execute("INSERT INTO login_attempts VALUES (?,?)", (ip,now))
        return True


@app.route("/api/audit")
def audit_logs():
    if g.role!="Admin": abort(403)
    with closing(get_connection()) as db:
        return jsonify([dict(row) for row in db.execute("SELECT timestamp,event,username FROM audit ORDER BY id DESC LIMIT 500")])


@app.post('/api/intelligence')
def intelligence_report():
    from intelligence import report
    q=request.get_json()
    if not isinstance(q,dict) or not all(isinstance(v,str) and len(v)<=100 for v in q.values()):
        abort(400)
    with closing(get_connection()) as db:
        try:
            return jsonify(report(db,q,g.role=='Admin' and q.get('reveal')=='1'))
        except (ValueError,OverflowError,OSError):
            abort(400)

@app.post('/api/investigate/<int:ident>')
def investigate(ident):
    if g.role!='Admin' or not secrets.compare_digest(request.headers.get('X-CSRF-Token','').encode(),session['csrf_token'].encode()):
        abort(403)
    payload=request.get_json()
    if not isinstance(payload,dict) or payload.get('state') not in ('Open','Investigating','Resolved','False Positive','Closed'):
        abort(400)
    if ident>2**63-1:
        abort(400)
    with closing(get_connection()) as db,db:
        if not db.execute('SELECT 1 FROM events WHERE id=?',(ident,)).fetchone():
            abort(404)
        db.execute('INSERT OR REPLACE INTO investigations VALUES(?,?)',('I'+str(ident),payload['state']))
        db.execute('INSERT INTO audit(timestamp,event,username,ip) VALUES(?,?,?,?)',
            (datetime.now(timezone.utc).isoformat(),f"Investigation I{ident} {payload['state']}",session['username'],'local'))
    return jsonify(ok=True)

if __name__ == "__main__":
    raise SystemExit("Run python demo.py")
