"""Run an isolated, synthetic AseelSoft SOC dashboard on loopback."""
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'backend'))
import database
from app import app
from intelligence import process
from monitor import record_check


def seed(db):
    now = int(time.time())
    database.init_database()
    with db:
        db.executemany('INSERT INTO users(username,role) VALUES (?,?)',
                       [('Demo Admin', 'Admin'), ('Demo Viewer', 'Viewer')])

        def event(host, age, path, status=200, agent='Windows Chrome/120', method='GET'):
            timestamp = datetime.fromtimestamp(now-age, timezone.utc)
            month = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()[timestamp.month-1]
            stamp = f'{timestamp.day:02}/{month}/{timestamp:%Y:%H:%M:%S} +0000'
            # RFC 5737 documentation addresses. These strings never become network targets.
            line = (f'192.0.2.{host} - - [{stamp}] "{method} {path} HTTP/1.1" '
                    f'{status} 120 "-" "{agent}"')
            if not process(db, line.encode(), 'demo'):
                raise ValueError('Synthetic event rejected')

        for i in range(24):
            age = 300 + 3400*i
            prefix = ('/bloom', '/portfolio', '')[i % 3]
            agent = 'iPhone Mobile Safari/17' if i % 2 else 'Windows Chrome/120'
            event(i+1, age, prefix+'/', agent=agent)
            event(i+1, age-2, prefix+'/assets/style.css', agent=agent)
            if i % 3 == 0:
                event(i+1, age-35, prefix+'/index.html', agent=agent)
        event(50, 180, '/robots.txt', agent='Googlebot')
        event(51, 75, '/bloom/', agent='-')
        for i, path in enumerate(('/.git/config', '/.env', '/api/credentials',
                                  '/wp-login.php', '/backup.zip')):
            for delay in (0, 4, 9):
                event(60+i, 900-delay, path, 403, 'Synthetic scanner')
        for i in range(6):
            event(70, 510-i, '/portfolio/missing'+str(i), 404, '-')
            event(71, 420-i, '/login', 401, '-', 'POST')
        event(72, 95, '/portfolio/', 500, '-')
        for site in ('bloom', 'portfolio'):
            for i in range(10):
                record_check(db, site, now-15-i*60, 200, 45+i)


if __name__ == '__main__':
    keeper = database.get_connection()
    try:
        seed(keeper)
        app.run(host='127.0.0.1', port=5055, debug=False, use_reloader=False, threaded=False)
    finally:
        keeper.close()
