import json,os,sqlite3,hashlib,secrets,time,socket,threading,sys
if sys.stdout is None: sys.stdout=sys.stderr=open(os.devnull,"w")
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
D=os.path.dirname(os.path.abspath(__file__));L=threading.Lock();SES={}
db=sqlite3.connect(os.path.join(D,'hpp.db'),check_same_thread=False)
db.executescript('create table if not exists user(name text primary key,salt blob,hash blob,role text);create table if not exists state(id integer primary key,ver integer,data text)')
H=lambda p,s:hashlib.pbkdf2_hmac('sha256',p.encode(),s,200000)
def q(sql,*a):
    with L,db: return db.execute(sql,a).fetchall()
def add(n,p,r):
    s=os.urandom(16);q('replace into user values(?,?,?,?)',n,s,H(p,s),r)
def pub(d):
    nm={x['id']:x['nama'] for x in d.get('bahan',[])+d.get('resep',[])}
    keep='id nama kat ukuran saji hasil hs steps std simpan alergen ver berlaku'.split()
    return {'set':{k:v for k,v in d.get('set',{}).items() if k!='pin'},'resep':[dict({k:r[k] for k in keep if k in r},items=[{'n':nm.get(i['ref'],'?'),'q':i['q'],'u':i['u']} for i in r['items']]) for r in d.get('resep',[]) if r.get('tampil') is not False]}
class S(BaseHTTPRequestHandler):
    def out(s,code,obj,cookie=None,kind='application/json'):
        b=obj if isinstance(obj,bytes) else json.dumps(obj).encode()
        s.send_response(code);s.send_header('Content-Type',kind+'; charset=utf-8');s.send_header('Content-Length',str(len(b)));s.send_header('Cache-Control','no-store')
        if cookie:s.send_header('Set-Cookie','sid=%s; HttpOnly; SameSite=Strict; Path=/'%cookie)
        s.end_headers();s.wfile.write(b)
    def me(s):
        sid=(s.headers.get('Cookie') or '').split('sid=')[-1].split(';')[0];u=SES.get(sid)
        r=u and q('select role from user where name=?',u)
        return (u,r[0][0],sid) if r else (None,None,sid)
    def body(s):
        n=int(s.headers.get('Content-Length') or 0)
        if n>8_000_000 or 'application/json' not in (s.headers.get('Content-Type') or ''):raise ValueError
        return json.loads(s.rfile.read(n) or b'{}')
    def do_GET(s):
        if s.path.split('?')[0]=='/':return s.out(200,open(os.path.join(D,'index.html'),'rb').read(),kind='text/html')
        u,role,_=s.me()
        if not u:return s.out(401,{})
        if s.path=='/api/state':
            r=q('select ver,data from state where id=1');ver,d=(r[0][0],json.loads(r[0][1])) if r else (0,None)
            if d and role!='owner':d=pub(d)
            return s.out(200,{'user':u,'role':role,'ver':ver,'data':d})
        if s.path=='/api/users' and role=='owner':return s.out(200,q('select name,role from user'))
        s.out(404,{})
    def do_POST(s):
        try:b=s.body()
        except Exception:return s.out(400,{})
        u,role,sid=s.me()
        if s.path=='/api/login':
            n,p=str(b.get('u','')).strip().lower(),str(b.get('p',''))
            if not q('select 1 from user'):
                if s.client_address[0]!='127.0.0.1' or not n or len(p)<6:return s.out(403,{'e':'Akun owner pertama dibuat di komputer server, password minimal 6 karakter.'})
                add(n,p,'owner')
            r=q('select salt,hash from user where name=?',n)
            if not r or not secrets.compare_digest(H(p,r[0][0]),r[0][1]):time.sleep(1);return s.out(401,{'e':'Username atau password salah.'})
            t=secrets.token_hex(24);SES[t]=n;return s.out(200,{},t)
        if not u:return s.out(401,{})
        if s.path=='/api/logout':SES.pop(sid,None);return s.out(200,{})
        if role!='owner':return s.out(403,{})
        if s.path=='/api/state':
            with L,db:
                r=db.execute('select ver from state where id=1').fetchone();ver=r[0] if r else 0
                if b.get('ver')!=ver:return s.out(409,{})
                db.execute('replace into state values(1,?,?)',(ver+1,json.dumps(b['data'])))
            return s.out(200,{'ver':ver+1})
        if s.path=='/api/users':
            n=str(b.get('u','')).strip().lower()
            if b.get('del'):
                if n==u:return s.out(400,{'e':'Tidak bisa menghapus akun sendiri.'})
                q('delete from user where name=?',n)
            else:
                if not n or len(str(b.get('p','')))<6 or (n==u and b.get('role')!='owner'):return s.out(400,{'e':'Isi username, password min. 6 karakter.'})
                add(n,str(b['p']),'owner' if b.get('role')=='owner' else 'staff')
            return s.out(200,{})
        s.out(404,{})
try:
    c=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);c.connect(('10.255.255.255',1));ip=c.getsockname()[0]
except OSError:ip='127.0.0.1'
print('Buka di komputer ini : http://127.0.0.1:8090\nHP/komputer lain     : http://%s:8090\nJangan tutup jendela ini.'%ip)
ThreadingHTTPServer(('0.0.0.0',8090),S).serve_forever()
