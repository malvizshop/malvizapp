"""Malviz HPP - server. Hanya memakai library bawaan Python."""
import base64, hashlib, json, os, re, secrets, socket, sqlite3, sys, threading, time, traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
if sys.stdout is None: sys.stdout = sys.stderr = open(os.devnull, "w")

D = os.path.dirname(os.path.abspath(__file__))
WEB, DATA = os.path.join(D, 'web'), os.path.join(D, 'data')
os.makedirs(DATA, exist_ok=True)
try: os.chmod(DATA, 0o700)
except OSError: pass
if os.path.exists(D + '/hpp.db') and not os.path.exists(DATA + '/hpp.db'): os.rename(D + '/hpp.db', DATA + '/hpp.db')
DBFILE = os.environ.get('HPP_DB', os.path.join(DATA, 'hpp.db'))
PORT, HOST = int(os.environ.get('HPP_PORT', '8080')), os.environ.get('HPP_HOST', '0.0.0.0')

ITER, TTL, MAXBAD, WINDOW = 600000, 12 * 3600, 5, 900   # PBKDF2, sesi 12 jam, 5 salah / 15 menit
ID = re.compile(r'[A-Za-z0-9_-]{1,40}')
SAFE_SET = ('name', 'tag', 'addr', 'color', 'logo', 'th', 'menu')     # pengaturan yang boleh dilihat karyawan
KEEP = 'id nama kat ukuran saji hasil hs steps std simpan alergen ver berlaku'.split()
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
L, SES, BAD = threading.Lock(), {}, {}
DUMMY = os.urandom(16)

db = sqlite3.connect(DBFILE, check_same_thread=False)
db.executescript('create table if not exists user(name text primary key,salt blob,hash blob,role text);'
                 'create table if not exists img(id text primary key,data blob);'
                 'create table if not exists state(id integer primary key,ver integer,data text)')
try: db.execute('alter table user add column it integer not null default 200000'); db.commit()
except sqlite3.OperationalError: pass

def H(p, s, it=ITER): return hashlib.pbkdf2_hmac('sha256', p.encode(), s, it)
def q(sql, *a):
    with L, db: return db.execute(sql, a).fetchall()
def add(n, p, r):
    s = os.urandom(16); q('replace into user(name,salt,hash,role,it) values(?,?,?,?,?)', n, s, H(p, s), r, ITER)
def sniff(b):
    if b[:3] == b'\xff\xd8\xff': return 'image/jpeg'
    if b[:8] == b'\x89PNG\r\n\x1a\n': return 'image/png'
    if b[:4] == b'RIFF' and b[8:12] == b'WEBP': return 'image/webp'

def pub(d):
    """Data yang boleh dilihat karyawan: resep tampil tanpa harga, biaya, atau nama pemasok."""
    rs = [x for x in (d.get('resep') or []) if isinstance(x, dict)]
    nm = {x.get('id'): x.get('nama') for x in (d.get('bahan') or []) + rs if isinstance(x, dict)}
    out = []
    for r in rs:
        if r.get('tampil') is False: continue
        x = {k: r[k] for k in KEEP if k in r}
        f = r.get('foto')
        if isinstance(f, str) and ID.fullmatch(f): x['foto'], x['fv'] = f, (r.get('fv') if isinstance(r.get('fv'), (int, float)) else 0)
        x['items'] = [{'n': nm.get(i.get('ref'), '?'), 'q': i.get('q'), 'u': i.get('u')} for i in (r.get('items') or []) if isinstance(i, dict)]
        out.append(x)
    return {'set': {k: v for k, v in (d.get('set') or {}).items() if k in SAFE_SET}, 'resep': out}

def migrate_photos():
    """Foto lama yang tersimpan di dalam data resep (data:image) dipindah ke tabel img."""
    r = q('select ver,data from state where id=1')
    if not r: return
    d, ch = json.loads(r[0][1]), 0
    for x in d.get('resep', []):
        f = x.get('foto')
        if isinstance(f, str) and f.startswith('data:') and ',' in f and ID.fullmatch(str(x.get('id', ''))):
            try: raw = base64.b64decode(f.split(',', 1)[1])
            except Exception: continue
            if sniff(raw) and len(raw) <= 600000:
                q('replace into img values(?,?)', 'f' + x['id'], raw); x['foto'], x['fv'], ch = 'f' + x['id'], int(time.time() * 1000), ch + 1
    if ch: q('replace into state values(1,?,?)', r[0][0] + 1, json.dumps(d)); print('Foto lama dipindahkan:', ch)
migrate_photos()

def throttled(ip):
    now = time.time(); f = [t for t in BAD.get(ip, []) if now - t < WINDOW]
    if f: BAD[ip] = f
    else: BAD.pop(ip, None)
    if len(BAD) > 2000: [BAD.pop(k) for k in list(BAD) if not [t for t in BAD[k] if now - t < WINDOW]]
    return len(f) >= MAXBAD
def sweep():
    now = time.time(); [SES.pop(k) for k, v in list(SES.items()) if now - v[1] >= TTL]

def guard(fn):
    def w(s):
        try: fn(s)
        except (BrokenPipeError, ConnectionResetError, TimeoutError): pass
        except Exception:
            traceback.print_exc()
            try: s.out(500, {'e': 'Terjadi kesalahan di server.'})
            except Exception: pass
    return w

class S(BaseHTTPRequestHandler):
    timeout, server_version, sys_version = 20, 'app', ''
    def https(s): return s.headers.get('X-Forwarded-Proto') == 'https'
    def proxied(s): return any(s.headers.get(h) for h in ('X-Forwarded-For', 'CF-Connecting-IP', 'X-Real-IP'))
    def ip(s):
        a = s.client_address[0]
        if a == '127.0.0.1': a = (s.headers.get('CF-Connecting-IP') or (s.headers.get('X-Forwarded-For') or a).split(',')[-1]).strip()
        return a
    def out(s, code, obj, cookie=None, kind='application/json'):
        b = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        s.send_response(code); s.send_header('Content-Type', kind + '; charset=utf-8' if kind[:5] != 'image' else kind)
        s.send_header('Content-Length', str(len(b))); s.send_header('Cache-Control', 'no-store')
        for k, v in (('X-Frame-Options', 'DENY'), ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'), ('Content-Security-Policy', CSP),
                     ('Cross-Origin-Opener-Policy', 'same-origin'), ('Cross-Origin-Resource-Policy', 'same-origin'), ('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')): s.send_header(k, v)
        if s.https(): s.send_header('Strict-Transport-Security', 'max-age=31536000')
        if cookie is not None: s.send_header('Set-Cookie', 'sid=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d%s' % (cookie, 43200 if cookie else 0, '; Secure' if s.https() else ''))
        s.end_headers(); s.wfile.write(b)
    def sid(s):
        try: c = SimpleCookie(s.headers.get('Cookie') or ''); return c['sid'].value if 'sid' in c else ''
        except Exception: return ''
    def me(s):
        sid = s.sid(); v = SES.get(sid)
        if v and time.time() - v[1] < TTL:
            r = q('select role from user where name=?', v[0])
            if r: return v[0], r[0][0], sid
        return None, None, sid
    def body(s):
        n = int(s.headers.get('Content-Length') or 0)
        if n > (8_000_000 if s.me()[1] == 'owner' else 10_000) or n < 0 or 'application/json' not in (s.headers.get('Content-Type') or ''): raise ValueError
        return json.loads(s.rfile.read(n) or b'{}')
    def log_message(s, fmt, *a): sys.stderr.write('%s %s\n' % (s.client_address[0], fmt % a))

    @guard
    def do_GET(s):
        P = s.path.split('?')[0]; u, role, _ = s.me()
        if P == '/': return s.out(200, open(os.path.join(WEB, 'index.html' if u else 'login.html'), 'rb').read(), kind='text/html')
        if P == '/api/brand':
            st = q('select data from state where id=1'); d = json.loads(st[0][0]).get('set', {}) if st else {}
            return s.out(200, {'name': d.get('name', ''), 'logo': d.get('logo', '')})
        if not u: return s.out(401, {})
        if P.startswith('/img/'):
            i = P[5:]; r = q('select data from img where id=?', i) if ID.fullmatch(i) else None
            return s.out(200, r[0][0], kind=sniff(r[0][0]) or 'application/octet-stream') if r else s.out(404, {})
        if P == '/api/state':
            r = q('select ver,data from state where id=1'); ver, d = (r[0][0], json.loads(r[0][1])) if r else (0, None)
            if d and role != 'owner': d = pub(d)
            return s.out(200, {'user': u, 'role': role, 'ver': ver, 'data': d})
        if P == '/api/users' and role == 'owner': return s.out(200, q('select name,role from user'))
        s.out(404, {})

    @guard
    def do_POST(s):
        o = s.headers.get('Origin')
        if o and o.split('//')[-1] != s.headers.get('Host'): return s.out(403, {})
        try: b = s.body()
        except Exception: return s.out(400, {})
        if not isinstance(b, dict): return s.out(400, {})
        u, role, sid = s.me()
        if s.path == '/api/login':
            n, p, ip = str(b.get('u', '')).strip().lower(), str(b.get('p', '')), s.ip()
            if throttled(ip): return s.out(429, {'e': 'Terlalu banyak percobaan. Tunggu 15 menit.'})
            if not q('select 1 from user'):
                if s.client_address[0] != '127.0.0.1' or s.proxied() or not n or len(p) < 10: return s.out(403, {'e': 'Akun owner pertama dibuat di komputer server, password minimal 10 karakter.'})
                add(n, p, 'owner')
            r = q('select salt,hash,it from user where name=?', n)
            if r: ok = secrets.compare_digest(H(p, r[0][0], r[0][2]), r[0][1])
            else: H(p, DUMMY); ok = False          # waktu respons sama, username tidak bisa ditebak
            if not ok: BAD.setdefault(ip, []).append(time.time()); time.sleep(1); return s.out(401, {'e': 'Username atau password salah.'})
            if r[0][2] < ITER: s2 = os.urandom(16); q('update user set salt=?,hash=?,it=? where name=?', s2, H(p, s2), ITER, n)   # naikkan kekuatan hash lama
            sweep(); t = secrets.token_hex(24); SES[t] = (n, time.time()); BAD.pop(ip, None); return s.out(200, {}, t)
        if not u: return s.out(401, {})
        if s.path == '/api/logout': SES.pop(sid, None); return s.out(200, {}, '')
        if role != 'owner': return s.out(403, {})
        if s.path == '/api/state':
            d = b.get('data')
            if not (isinstance(d, dict) and isinstance(d.get('bahan'), list) and isinstance(d.get('resep'), list) and isinstance(d.get('set'), dict)): return s.out(400, {'e': 'Format data tidak valid.'})
            with L, db:
                r = db.execute('select ver from state where id=1').fetchone(); ver = r[0] if r else 0
                if b.get('ver') != ver: return s.out(409, {})
                db.execute('replace into state values(1,?,?)', (ver + 1, json.dumps(d)))
            return s.out(200, {'ver': ver + 1})
        if s.path == '/api/img':
            try: d = base64.b64decode(b['data'].split(',', 1)[1])
            except Exception: return s.out(400, {})
            if not ID.fullmatch(str(b.get('id'))) or len(d) > 600000: return s.out(400, {'e': 'Gambar terlalu besar.'})
            if not sniff(d): return s.out(400, {'e': 'Format gambar tidak didukung (pakai JPG, PNG, atau WebP).'})
            q('replace into img values(?,?)', b['id'], d); return s.out(200, {})
        if s.path == '/api/users':
            n = str(b.get('u', '')).strip().lower()
            if b.get('old'):
                o = str(b['old']).lower(); n = n or o; p = str(b.get('p', '')); r2 = 'owner' if b.get('role') == 'owner' else 'staff'
                if not q('select 1 from user where name=?', o): return s.out(404, {})
                if r2 != 'owner' and not [x for x in q("select name from user where role='owner'") if x[0] != o]: return s.out(400, {'e': 'Minimal harus ada satu owner.'})
                if n != o and q('select 1 from user where name=?', n): return s.out(400, {'e': 'Username sudah dipakai.'})
                if p and len(p) < 10: return s.out(400, {'e': 'Password minimal 10 karakter.'})
                if p:
                    add(n, p, r2)
                    if n != o: q('delete from user where name=?', o)
                else: q('update user set name=?,role=? where name=?', n, r2, o)
                [SES.pop(k) for k, v in list(SES.items()) if v[0] == o and (k != sid or n != o or p)]; return s.out(200, {})
            if b.get('del'):
                if n == u: return s.out(400, {'e': 'Tidak bisa menghapus akun sendiri.'})
                q('delete from user where name=?', n); [SES.pop(k) for k, v in list(SES.items()) if v[0] == n]
            else:
                if not n or len(str(b.get('p', ''))) < 10 or (n == u and b.get('role') != 'owner'): return s.out(400, {'e': 'Isi username, password min. 10 karakter.'})
                add(n, str(b['p']), 'owner' if b.get('role') == 'owner' else 'staff'); [SES.pop(k) for k, v in list(SES.items()) if v[0] == n and k != sid]
            return s.out(200, {})
        s.out(404, {})

if sys.argv[1:] == ['owner']:      # buat akun owner atau reset password: python3 server.py owner
    import getpass
    n = input('Username owner: ').strip().lower(); p = getpass.getpass('Password (min. 10 karakter): ')
    if not n or len(p) < 10: sys.exit('Gagal: isi username dan password minimal 10 karakter.')
    add(n, p, 'owner'); sys.exit('Akun owner tersimpan.')
try: c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); c.connect(('10.255.255.255', 1)); ip = c.getsockname()[0]
except OSError: ip = '127.0.0.1'
print('Buka di komputer ini : http://127.0.0.1:%d\nHP/komputer lain     : http://%s:%d' % (PORT, ip, PORT), flush=True)
try: os.chmod(DBFILE, 0o600)
except OSError: pass
ThreadingHTTPServer((HOST, PORT), S).serve_forever()
