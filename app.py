"""Northgate Billing: local, fictional invoice security demonstration."""
import argparse
import hashlib
import hmac
import html
import logging
import os
import re
import secrets
import sqlite3
import ssl
import time
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from cryptography.fernet import Fernet
from contextlib import contextmanager

ITERATIONS = 600_000
MAX_BODY = 4096
SESSION_TTL = 1800
LOCK_SECONDS = 60
MAX_FAILURES = 5
LOG = logging.getLogger('northgate')
# Fictional credentials used only by explicit demo initialization.
DEMO_ACCOUNTS = (('alice', 'customer', 'AliceDemo!2026'),
                 ('bob', 'customer', 'BobDemo!2026'),
                 ('admin', 'admin', 'AdminDemo!2026'))
CSS = '''body{font:16px system-ui,sans-serif;background:#f2f4f5;color:#22313c;margin:0}header{background:#203b48;color:white;padding:20px 6%;font-weight:650}main{max-width:850px;margin:32px auto;padding:0 20px}section{background:white;border:1px solid #dce3e6;border-radius:8px;padding:22px;margin:16px 0}label{display:block;margin:12px 0 5px}input,select{padding:9px;max-width:95%;border:1px solid #8f9ca3;border-radius:4px;font:inherit}button{background:#20596a;color:white;border:0;border-radius:4px;padding:10px 16px;margin-top:12px;cursor:pointer;font:inherit}a{color:#20596a}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:10px;border-bottom:1px solid #dce3e6}small{color:#54656e}.notice{background:#e9f2f4;padding:10px}'''


def digest(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, ITERATIONS)


def private_file(path, data):
    # Exclusive creation avoids overwriting an existing key.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)


class Store:
    def __init__(self, directory, initialize=False):
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = directory / 'billing.sqlite3'
        key = directory / 'billing.key'
        if initialize and not self.path.exists() and not key.exists():
            private_file(key, Fernet.generate_key())
            private_file(self.path, b'')
            self.cipher = Fernet(key.read_bytes())
            with self.connect() as db:
                db.executescript('''CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                  role TEXT NOT NULL CHECK(role IN ('customer','admin')), salt BLOB NOT NULL, digest BLOB NOT NULL);
                  CREATE TABLE invoices(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id),
                  secret BLOB NOT NULL, status TEXT NOT NULL CHECK(status IN ('Pending','Approved','Rejected')));
                  CREATE TABLE attempts(username TEXT PRIMARY KEY, count INTEGER NOT NULL, until REAL NOT NULL);''')
                for username, role, demo_value in DEMO_ACCOUNTS:
                    salt = secrets.token_bytes(16)
                    db.execute('INSERT INTO users(username,role,salt,digest) VALUES(?,?,?,?)',
                               (username, role, salt, digest(demo_value, salt)))
                db.execute('INSERT INTO invoices(owner,secret,status) VALUES(?,?,?)',
                           (2, self.encrypt(12500, 'Bob landscaping invoice'), 'Pending'))
        if not self.path.is_file() or not key.is_file():
            raise RuntimeError('Run with --init-demo first; do not recreate a missing key.')
        self.cipher = Fernet(key.read_bytes())

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path)
        try:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA foreign_keys = ON')
            with db:
                yield db
        finally:
            db.close()

    def encrypt(self, cents, description):
        return self.cipher.encrypt(f'{cents}\n{description}'.encode())

    def decrypt(self, row):
        cents, description = self.cipher.decrypt(row['secret']).decode().split('\n', 1)
        return f'${int(cents)//100}.{int(cents)%100:02d}', description

    def authenticate(self, username, password):
        now = time.time()
        with self.connect() as db:
            row = db.execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
            # One global bucket for nonexistent names bounds database growth.
            bucket = username if row else '<unknown>'
            attempt = db.execute('SELECT * FROM attempts WHERE username=?', (bucket,)).fetchone()
            if attempt and attempt['until'] > now:
                return None, 429
            # Reset the failure count after a completed lockout.
            count = attempt['count'] if attempt and attempt['until'] == 0 else 0
            actual = digest(password, row['salt'] if row else b'\x00' * 16)
            valid = hmac.compare_digest(actual, row['digest'] if row else b'\x00' * 32)
            if not row or not valid:
                count += 1
                until = now + LOCK_SECONDS if count >= MAX_FAILURES else 0
                db.execute('INSERT INTO attempts VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET count=excluded.count,until=excluded.until', (bucket, count, until))
                return None, 429 if until else 401
            db.execute('DELETE FROM attempts WHERE username=?', (bucket,))
            return {'id': row['id'], 'name': row['username'], 'role': row['role']}, 200

    def create(self, owner, cents, description):
        with self.connect() as db:
            return db.execute('INSERT INTO invoices(owner,secret,status) VALUES(?,?,?)',
                              (owner, self.encrypt(cents, description), 'Pending')).lastrowid

    def invoices(self, user):
        with self.connect() as db:
            if user['role'] == 'admin':
                return db.execute('SELECT invoices.*,username FROM invoices JOIN users ON owner=users.id ORDER BY invoices.id').fetchall()
            return db.execute('SELECT invoices.*,username FROM invoices JOIN users ON owner=users.id WHERE owner=? ORDER BY invoices.id', (user['id'],)).fetchall()

    def invoice(self, user, invoice_id):
        with self.connect() as db:
            if user['role'] == 'admin':
                return db.execute('SELECT * FROM invoices WHERE id=?', (invoice_id,)).fetchone()
            return db.execute('SELECT * FROM invoices WHERE id=? AND owner=?', (invoice_id, user['id'])).fetchone()

    def review(self, invoice_id, status):
        with self.connect() as db:
            return db.execute("UPDATE invoices SET status=? WHERE id=? AND status='Pending'", (status, invoice_id)).rowcount


class App(HTTPServer):
    def __init__(self, address, store, tls=False):
        super().__init__(address, Handler)
        self.store, self.tls, self.sessions = store, tls, {}

    def new_session(self, user=None):
        now = time.monotonic()
        self.sessions = {k:v for k,v in self.sessions.items() if v['expires'] > now}
        if len(self.sessions) >= 1000:
            self.sessions.pop(next(iter(self.sessions)))
        sid = secrets.token_urlsafe(32)
        session = {'user': user, 'csrf': secrets.token_urlsafe(32), 'expires': now + SESSION_TTL}
        self.sessions[sid] = session
        return sid, session


class Handler(BaseHTTPRequestHandler):
    server_version = 'Northgate'
    sys_version = ''

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *_):
        pass  # Do not log raw URLs, cookies or form data.

    def send_error(self, code, message=None, explain=None):
        self.page(code, 'Request could not be processed', '<p>Request could not be processed.</p>')

    def page(self, status, title, content, cookie=None):
        body = (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)}</title><style>{CSS}</style><header>Northgate Billing | Secure demo</header><main><h1>{html.escape(title)}</h1>{content}</main></html>').encode()
        self.send_response(status)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if cookie is not None:
            flags = '; Path=/; HttpOnly; SameSite=Strict' + ('; Secure' if self.server.tls else '')
            self.send_header('Set-Cookie', f'nb_session={cookie}{flags}' + ('; Max-Age=0' if not cookie else ''))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def redirect(self, location, cookie=None):
        self.send_response(303)
        self.send_header('Location',location)
        self.send_header('Content-Length','0')
        self.send_header('Cache-Control','no-store')
        if cookie is not None:
            flags = '; Path=/; HttpOnly; SameSite=Strict' + ('; Secure' if self.server.tls else '')
            self.send_header('Set-Cookie', f'nb_session={cookie}{flags}' + ('; Max-Age=0' if not cookie else ''))
        self.end_headers()

    def session(self):
        try:
            jar = SimpleCookie(self.headers.get('Cookie',''))
            sid = jar['nb_session'].value if 'nb_session' in jar else ''
        except CookieError:
            return '', None
        s = self.server.sessions.get(sid)
        if s and s['expires'] <= time.monotonic():
            self.server.sessions.pop(sid, None)
            s = None
        return sid, s

    def form(self, expected):
        if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
            raise ValueError('invalid body framing')
        if self.headers.get_content_type() != 'application/x-www-form-urlencoded':
            raise ValueError('invalid content type')
        length = int(self.headers['Content-Length'])
        if not 0 < length <= MAX_BODY:
            raise ValueError('invalid body size')
        raw = self.rfile.read(length).decode('ascii')
        data = parse_qs(raw, keep_blank_values=True, strict_parsing=True, max_num_fields=8, encoding='utf-8', errors='strict')
        if set(data) != set(expected) or any(len(v) != 1 for v in data.values()):
            raise ValueError('unexpected fields')
        return {k:v[0] for k,v in data.items()}

    def hidden(self, session):
        return f'<input type="hidden" name="csrf" value="{session["csrf"]}">'

    def csrf_ok(self, session, data):
        token = data['csrf']
        return session is not None and token.isascii() and hmac.compare_digest(token, session['csrf'])

    def login_page(self, session, cookie=None, status=200, message=''):
        self.page(status, 'Sign in', f'<section><p>{html.escape(message)}</p><form method="post" action="/login">{self.hidden(session)}<label>Username</label><input name="username" required maxlength="32" autocomplete="username"><label>Password</label><input name="password" type="password" required maxlength="128" autocomplete="current-password"><br><button>Sign in</button></form></section><small>Fictional accounts only. Local classroom demonstration.</small>', cookie)

    def dashboard(self, s):
        user = s['user']
        rows = ''
        for row in self.server.store.invoices(user):
            amount, description = self.server.store.decrypt(row)
            rows += f'<tr><td><a href="/invoice?id={row["id"]}">#{row["id"]}</a></td><td>{html.escape(row["username"])}</td><td>{html.escape(amount)}</td><td>{html.escape(description)}</td><td>{html.escape(row["status"])}</td></tr>'
        controls = ''
        if user['role'] == 'customer':
            controls = f'<section><h2>Submit an invoice</h2><form method="post" action="/create">{self.hidden(s)}<label>Amount (USD)</label><input name="amount" required placeholder="125.00" maxlength="9"><label>Description</label><input name="description" required maxlength="120"><br><button>Submit invoice</button></form></section>'
        else:
            controls = '<p class="notice">Administrator view: open any invoice to review it.</p>'
        self.page(200,'Invoice dashboard',f'<p>Signed in as <b>{html.escape(user["name"])}</b> ({user["role"]})</p>{controls}<section><h2>Invoices</h2><table><thead><tr><th>ID</th><th>Customer</th><th>Amount</th><th>Description</th><th>Status</th></tr></thead><tbody>{rows}</tbody></table></section><form method="post" action="/logout">{self.hidden(s)}<button>Sign out</button></form>')

    @staticmethod
    def invoice_id(value):
        if not re.fullmatch(r'[1-9][0-9]{0,8}',value):
            raise ValueError('invalid invoice ID')
        return int(value)

    def fail(self, status, message):
        self.page(status, 'Request not completed', f'<section><p>{html.escape(message)}</p><a href="/">Return to dashboard</a></section>')

    def do_GET(self):
        self.dispatch('GET')

    def do_POST(self):
        self.dispatch('POST')

    def dispatch(self, method):
        try:
            self.route(method)
        except (ValueError, UnicodeError):
            self.fail(400, 'Invalid request. Check the submitted values.')
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception:
            # Details stay out of the response and logs (no sensitive exception text).
            LOG.error('unexpected_request_failure')
            self.fail(500, 'An internal error occurred. Please try again later.')

    def route(self, method):
        # Reject alternative host names to reduce DNS rebinding risk on loopback.
        host = self.headers.get('Host','')
        port = self.server.server_port
        if len(self.headers.get_all('Host', [])) != 1 or host not in {f'127.0.0.1:{port}', f'localhost:{port}'}:
            return self.fail(400,'Invalid host.')
        url = urlsplit(self.path)
        if url.scheme or url.netloc or url.fragment or (url.query and url.path != '/invoice'):
            raise ValueError('invalid URL')
        sid, s = self.session()
        user = s['user'] if s else None
        if method == 'GET' and url.path in {'/','/login'}:
            if user:
                return self.dashboard(s)
            if not s:
                sid, s = self.server.new_session()
            return self.login_page(s, sid)
        if method == 'POST' and url.path == '/login':
            data = self.form({'username','password','csrf'})
            if not self.csrf_ok(s,data):
                return self.fail(403,'Invalid request token.')
            name, secret = data['username'], data['password']
            if not re.fullmatch(r'[a-z0-9_]{1,32}',name) or not 1 <= len(secret) <= 128:
                return self.fail(400,'Invalid sign-in input.')
            account, status = self.server.store.authenticate(name,secret)
            if not account:
                LOG.warning('login_failed status=%s',status)
                return self.login_page(s,status=status,message='Sign-in failed or temporarily unavailable.')
            self.server.sessions.pop(sid,None)
            new_sid, _ = self.server.new_session(account)
            LOG.info('login_success user_id=%s',account['id'])
            return self.redirect('/',new_sid)
        if not user:
            return self.fail(401,'Sign in first.')
        if method == 'GET' and url.path == '/invoice':
            q = parse_qs(url.query,strict_parsing=True,max_num_fields=1)
            if set(q) != {'id'} or len(q['id']) != 1:
                raise ValueError('invalid query')
            iid = self.invoice_id(q['id'][0])
            row = self.server.store.invoice(user,iid)
            if not row:
                LOG.warning('invoice_not_available user_id=%s',user['id'])
                return self.fail(404,'Invoice not found.')
            amount, description = self.server.store.decrypt(row)
            controls = ''
            if user['role'] == 'admin' and row['status'] == 'Pending':
                controls = f'<form method="post" action="/review">{self.hidden(s)}<input type="hidden" name="id" value="{iid}"><label>Decision</label><select name="status"><option>Approved</option><option>Rejected</option></select><br><button>Save decision</button></form>'
            return self.page(200,f'Invoice #{iid}',f'<section><p>{html.escape(amount)} | {html.escape(description)}</p><p>Status: {html.escape(row["status"])}</p>{controls}</section><a href="/">Return to dashboard</a>')
        if method == 'POST' and url.path in {'/create','/review','/logout'}:
            fields = {'/create':{'amount','description','csrf'},'/review':{'id','status','csrf'},'/logout':{'csrf'}}
            data = self.form(fields[url.path])
            if not self.csrf_ok(s,data):
                return self.fail(403,'Invalid request token.')
            if url.path == '/logout':
                self.server.sessions.pop(sid,None)
                return self.redirect('/','')
            required = 'customer' if url.path == '/create' else 'admin'
            if user['role'] != required:
                LOG.warning('role_denied user_id=%s',user['id'])
                return self.fail(403,'Access denied.')
            if url.path == '/create':
                amount, desc = data['amount'], data['description'].strip()
                if not re.fullmatch(r'[0-9]{1,6}\.[0-9]{2}',amount) or not 1 <= len(desc) <= 120 or not desc.isprintable():
                    raise ValueError('invalid invoice input')
                dollars, pennies = amount.split('.')
                cents = int(dollars)*100 + int(pennies)
                if not 1 <= cents <= 10_000_000:
                    raise ValueError('amount out of range')
                iid = self.server.store.create(user['id'],cents,desc)
                LOG.info('invoice_created user_id=%s invoice_id=%s',user['id'],iid)
            else:
                iid = self.invoice_id(data['id'])
                if data['status'] not in {'Approved','Rejected'}:
                    raise ValueError('invalid decision')
                if not self.server.store.review(iid,data['status']):
                    return self.fail(409,'Invoice is unavailable or already reviewed.')
                LOG.info('invoice_reviewed user_id=%s invoice_id=%s',user['id'],iid)
            return self.redirect(f'/invoice?id={iid}')
        return self.fail(404,'Page not found.')


def main():
    parser = argparse.ArgumentParser(description='Northgate local demo')
    parser.add_argument('--init-demo', action='store_true')
    parser.add_argument('--data-dir',default='local_data')
    parser.add_argument('--port',type=int,default=8000)
    parser.add_argument('--cert'); parser.add_argument('--key')
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error('Provide both --cert and --key or neither.')
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    try:
        store = Store(args.data_dir,args.init_demo)
        server = App(('127.0.0.1',args.port),store,bool(args.cert))
        if args.cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(args.cert,args.key)
            server.socket = context.wrap_socket(server.socket,server_side=True)
        print(f'Open {"https" if args.cert else "http"}://127.0.0.1:{args.port}',flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopped.')
    except (OSError, RuntimeError, ValueError):
        print('Startup failed. Check local data, port and configuration.',flush=True)
        raise SystemExit(1) from None
    finally:
        if 'server' in locals():
            server.server_close()


if __name__ == '__main__':
    main()
