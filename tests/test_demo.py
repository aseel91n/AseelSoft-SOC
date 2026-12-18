import re
import unittest
from unittest.mock import patch

import demo
import intelligence
import sqlite_runtime


class DemoTests(unittest.TestCase):
    def setUp(self):
        guard = patch('socket.socket.connect', side_effect=AssertionError('Unexpected connection'))
        guard.start()
        self.addCleanup(guard.stop)
        self.db = demo.database.get_connection()
        self.addCleanup(self.db.close)
        demo.seed(self.db)
        self.client = demo.app.test_client()

    def enter(self, role='Viewer'):
        page = self.client.get('/login')
        token = re.search(rb'name="csrf_token"\s+value="([^"]+)"', page.data)[1].decode()
        response = self.client.post('/login', data={'role': role, 'csrf_token': token})
        self.assertEqual(response.status_code, 302)
        return self.client.get('/api/session').json['csrf_token']

    def test_memory_only(self):
        self.assertEqual(self.db.execute('PRAGMA database_list').fetchone()[2], '')
        self.assertEqual(self.db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
        self.assertEqual(self.db.execute('PRAGMA foreign_key_check').fetchall(), [])
        self.assertEqual(self.db.execute('SELECT count(DISTINCT ref) FROM events').fetchone()[0], 86)

    def test_sqlite_runtime(self):
        sqlite = demo.database.sqlite3
        self.assertGreaterEqual(sqlite.sqlite_version_info, (3, 55, 0))
        self.assertEqual(self.db.execute('SELECT sqlite_version()').fetchone()[0], sqlite.sqlite_version)
        with self.assertRaises(RuntimeError):
            sqlite_runtime.check_version((3, 50, 4))
        with self.assertRaises(RuntimeError):
            sqlite_runtime.verify_dll(b'not a library')

    def test_connection_policy(self):
        sqlite = demo.database.sqlite3
        other = demo.database.get_connection()
        self.addCleanup(other.close)
        for db in (self.db, other):
            self.assertTrue(db.getconfig(sqlite.SQLITE_DBCONFIG_DEFENSIVE))
            self.assertFalse(db.getconfig(sqlite.SQLITE_DBCONFIG_TRUSTED_SCHEMA))
            if hasattr(sqlite, 'SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION'):
                self.assertFalse(db.getconfig(sqlite.SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION))
            self.assertEqual(db.getlimit(sqlite.SQLITE_LIMIT_ATTACHED), 0)
            with self.assertRaises(sqlite.DatabaseError):
                db.execute("ATTACH DATABASE ':memory:' AS second")
            self.assertEqual(db.execute('SELECT COUNT(*) FROM events').fetchone()[0], 86)

    def test_session_and_assets(self):
        self.assertEqual(self.client.get('/api/summary').status_code, 401)
        self.assertEqual(self.client.post('/login', data={'role':'Admin'}).status_code, 403)
        token = self.enter()
        for path in ('/', '/style.css', '/script.js', '/chart.js', '/intelligence.js', '/login.css'):
            with self.client.get(path) as response:
                self.assertEqual(response.status_code, 200)
                self.assertIn("frame-ancestors 'none'", response.headers['Content-Security-Policy'])
        self.assertEqual(self.client.get('/api/health').json['mode'], 'demo')
        self.client.post('/logout', data={'csrf_token':token})
        self.assertEqual(self.client.get('/api/session').status_code, 401)

    def test_loopback_and_host(self):
        self.assertEqual(self.client.get('/login', environ_base={'REMOTE_ADDR':'192.0.2.1'}).status_code,403)
        self.assertEqual(self.client.get('/login', headers={'Host':'example.invalid'}).status_code,400)

    def test_overview(self):
        self.enter()
        data = self.client.get('/api/summary').json
        self.assertEqual(sum(data['buckets']),86)
        self.assertEqual(sum(x['requests'] for x in data['sites']),86)
        self.assertEqual(len(data['health']),2)
        self.assertTrue(self.client.get('/api/logs').json['more'])
        alerts = self.client.get('/api/logs?alerts=1&site=portfolio').json['rows']
        self.assertTrue(alerts)
        self.assertTrue(all(x['site']=='portfolio' and x['status']>=400 for x in alerts))
        self.assertEqual(self.client.get('/api/logs?before=bad').status_code,400)
        self.assertEqual(self.client.get('/api/summary?site=bad').status_code,400)

    def test_classification_and_privacy(self):
        self.enter()
        response = self.client.post('/api/intelligence',json={'reveal':'1'})
        self.assertNotIn(b'192.0.2.',response.data)
        data = response.json
        self.assertEqual(data['counts'],{intelligence.HUMAN:56,intelligence.AUTO:27,
                                        intelligence.UNKNOWN:2,intelligence.BOT:1})
        self.assertEqual(data['caseCount'],7)
        self.assertEqual(len({x['attack'] for x in data['cases']}),7)
        self.assertEqual(self.client.get('/api/audit').status_code,403)
        self.assertEqual(self.client.post('/api/investigate/1',json={'state':'Closed'}).status_code,403)

    def test_filters_and_cases(self):
        token = self.enter('Admin')
        payload = dict(site='bloom', visitor=intelligence.HUMAN, status='200', device='Mobile')
        data = self.client.post('/api/intelligence',json=payload).json
        self.assertEqual((data['requests'],data['views'],data['sessions']),(12,8,4))
        self.assertEqual(self.client.post('/api/intelligence',json={'ip':'192.0.2.1'}).status_code,400)
        data = self.client.post('/api/intelligence',json={'reveal':'1'}).json
        case = data['cases'][0]
        self.assertTrue(case['ip'].startswith('192.0.2.'))
        path = '/api/investigate/'+case['id'][1:]
        update = {'state':'Investigating'}
        self.assertEqual(self.client.post(path,json=update).status_code,403)
        self.assertEqual(self.client.post(path,json=update,headers={'X-CSRF-Token':token}).status_code,200)
        self.assertEqual(self.client.post('/api/intelligence',json={}).json['cases'][0]['state'],'Investigating')
        self.assertEqual(self.client.get('/api/audit').status_code,200)
