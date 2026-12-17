"""HTTP security regression checks against a fresh isolated local server."""
import http.client
import logging
import re
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode
from app import App, Store, LOCK_SECONDS


class Client:
    def __init__(self, port):
        self.port, self.cookie, self.csrf = port, '', ''

    def request(self, method, path, data=None, headers=None):
        conn = http.client.HTTPConnection('127.0.0.1',self.port,timeout=8)
        h = {'Cookie':self.cookie} if self.cookie else {}
        if data is not None:
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        h.update(headers or {})
        conn.request(method,path,urlencode(data) if data is not None else None,h)
        response = conn.getresponse()
        body = response.read().decode()
        result = response.status, body, dict(response.getheaders())
        cookie = response.getheader('Set-Cookie')
        if cookie is not None:
            self.cookie = cookie.split(';')[0]
        token = re.search(r'name="csrf" value="([^"]+)"',body)
        if token:
            self.csrf = token.group(1)
        conn.close()
        return result

    def login(self,name,password):
        self.request('GET','/')
        result = self.request('POST','/login',{'username':name,'password':password,'csrf':self.csrf})
        if result[0] == 303:
            self.request('GET','/')
        return result

    def post(self,path,**data):
        return self.request('POST',path,{'csrf':self.csrf,**data})


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = Store(Path(cls.tmp.name),True)
        cls.server = App(('127.0.0.1',0),cls.store)
        cls.thread = threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
        logging.getLogger('northgate').disabled = True

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(); cls.tmp.cleanup()
        logging.getLogger('northgate').disabled = False

    def client(self,name=None):
        c = Client(self.server.server_port)
        if name:
            self.assertEqual(c.login(name,{'alice':'AliceDemo!2026','bob':'BobDemo!2026','admin':'AdminDemo!2026'}[name])[0],303)
        return c

    def create(self,c,description='Private service invoice',amount='125.00'):
        r = c.post('/create',amount=amount,description=description)
        self.assertEqual(r[0],303)
        return r[2]['Location']

    def test_01_unauthenticated(self):
        c = self.client(); self.assertEqual(c.request('GET','/invoice?id=1')[0],401)

    def test_02_role_and_ownership(self):
        c = self.client('alice'); admin = self.client('admin')
        self.assertNotIn('Bob landscaping invoice',c.request('GET','/')[1])
        self.assertEqual(c.request('GET','/invoice?id=1')[0],404)
        self.assertEqual(c.request('GET','/invoice?id=999999')[0],404)
        self.assertEqual(admin.request('GET','/invoice?id=1')[0],200)

    def test_03_create_and_review(self):
        c = self.client('alice'); path = self.create(c); iid = path.split('=')[1]
        self.assertEqual(c.request('GET',path)[0],200)
        self.assertEqual(c.post('/review',id=iid,status='Approved')[0],403)
        a = self.client('admin')
        self.assertEqual(a.post('/create',amount='10.00',description='not allowed')[0],403)
        self.assertEqual(a.post('/review',id=iid,status='Approved')[0],303)
        self.assertIn('Status: Approved',c.request('GET',path)[1])
        self.assertEqual(a.post('/review',id=iid,status='Rejected')[0],409)

    def test_04_validation(self):
        c = self.client('alice')
        for amount in ('-1.00','0.00','100001.00','NaN','1.001','1e2'):
            self.assertEqual(c.post('/create',amount=amount,description='Test')[0],400)
        self.assertEqual(c.post('/create',amount='1.00',description='x'*121)[0],400)
        self.assertEqual(c.post('/create',amount='1.00',description='   ')[0],400)
        self.assertEqual(c.post('/create',amount='1.00',description='test',owner='2')[0],400)
        self.assertEqual(c.request('GET','/invoice?id=1&id=2')[0],400)
        self.assertEqual(c.request('GET','/invoice?id=1%20OR%201=1')[0],400)
        a = self.client('admin'); self.assertEqual(a.post('/review',id='1',status='Paid')[0],400)

    def test_05_csrf(self):
        c = self.client('alice')
        self.assertEqual(c.post('/create',amount='5.00',description='test',csrf='bad')[0],403)
        self.assertEqual(c.request('POST','/logout',{'csrf':'bad'})[0],403)
        other = self.client('alice'); self.assertEqual(c.post('/create',amount='5.00',description='test',csrf=other.csrf)[0],403)

    def test_06_injection_and_output_encoding(self):
        c = self.client(); self.assertEqual(c.login("' OR 1=1 --",'x')[0],400)
        c = self.client('alice'); path = self.create(c,"<script>alert(1)</script> O'Reilly")
        body = c.request('GET',path)[1]
        self.assertNotIn('<script>',body); self.assertIn('&lt;script&gt;',body)

    def test_07_storage(self):
        c = self.client('alice'); self.create(c,'CONFIDENTIAL-TEST-7391','543.21')
        raw = self.store.path.read_bytes()
        self.assertNotIn(b'CONFIDENTIAL-TEST-7391',raw); self.assertNotIn(b'54321\nCONFIDENTIAL',raw)
        self.assertNotIn(b'AliceDemo!2026',raw)
        with self.store.connect() as db:
            users = db.execute('SELECT salt,digest FROM users').fetchall()
            self.assertEqual(len({r['salt'] for r in users}),3)
            self.assertTrue(all(len(r['digest'])==32 for r in users))

    def test_08_session_and_headers(self):
        c = self.client(); initial = c.request('GET','/'); before = c.cookie
        self.assertIn('HttpOnly',initial[2]['Set-Cookie']); self.assertIn('SameSite=Strict',initial[2]['Set-Cookie'])
        self.assertIn('frame-ancestors',initial[2]['Content-Security-Policy']); self.assertEqual(initial[2]['Cache-Control'],'no-store')
        c.login('alice','AliceDemo!2026'); self.assertNotEqual(before,c.cookie)
        old = c.cookie; self.assertEqual(c.post('/logout')[0],303)
        c.cookie = old; self.assertEqual(c.request('GET','/invoice?id=1')[0],401)
        c = self.client('alice'); sid = c.cookie.split('=',1)[1]; self.server.sessions[sid]['expires']=0
        self.assertEqual(c.request('GET','/invoice?id=1')[0],401)

    def test_09_safe_exception(self):
        c = self.client('alice'); path = self.create(c); iid = int(path.split('=')[1])
        with self.store.connect() as db:
            db.execute('UPDATE invoices SET secret=? WHERE id=?',(b'tampered',iid))
        try:
            status, body, _ = c.request('GET',path)
            self.assertEqual(status,500); self.assertIn('An internal error occurred',body)
            self.assertNotIn('Traceback',body); self.assertNotIn('InvalidToken',body); self.assertNotIn('sqlite',body)
        finally:
            with self.store.connect() as db:
                db.execute('DELETE FROM invoices WHERE id=?',(iid,))

    def test_10_login_throttling(self):
        c = self.client(); c.request('GET','/')
        for n in range(5):
            self.assertEqual(c.post('/login',username='bob',password='wrong')[0],429 if n==4 else 401)
        self.assertEqual(c.post('/login',username='bob',password='BobDemo!2026')[0],429)
        with self.store.connect() as db:
            db.execute('UPDATE attempts SET until=1 WHERE username=?',('bob',))
        self.assertEqual(c.login('bob','BobDemo!2026')[0],303)

    def test_11_host_and_body_limits(self):
        c = self.client('alice')
        self.assertEqual(c.request('GET','/',headers={'Host':'untrusted.example'})[0],400)
        self.assertEqual(c.post('/create',amount='1.00',description='x'*5000)[0],400)


if __name__ == '__main__':
    unittest.main(verbosity=2)
