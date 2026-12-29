"""Small local replay server. No account, file-path, SQL or remote-URL inputs."""
import json
from http.server import BaseHTTPRequestHandler,HTTPServer
from urllib.parse import urlsplit,parse_qs
from .data import LIMIT,load
from .engine import investigate
from .reports import examples,index,template

def dispatch(method,path,body,settings,replays):
    url=urlsplit(path)
    if url.scheme or url.netloc or not path.startswith('/'): return 400,{'error':'Invalid URL'}
    if method=='GET' and url.path=='/': return 200,replays.page() if hasattr(replays,"page") else template()
    if not isinstance(replays, list):
        if method=='GET' and url.path=='/api/cases':
            return 200,replays.index()
        if method=='GET' and url.path=='/api/run':
            return replays.get(parse_qs(url.query).get('id',[''])[0])
        if method!='GET': return 405,{'error':'Live analysis is read-only'}
    if method=='GET' and url.path=='/api/cases':
        return 200,{'cases':index(replays),'defaults':settings}
    if url.path=='/api/run':
        if method=='GET':
            key=parse_qs(url.query).get('id', [''])[0]
            item=next((c for c in replays if key==c['id']),None)
            if not item: return 404,{'error':'No such replay'}
        elif method=='POST': item=load(body)
        else: return 405,{'error':'Method not allowed'}
        return 200,investigate(item,**settings)
    return 404,{'error':'No such route'}

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def handle_request(self):
        hosts={f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'}
        origin=self.headers.get('Origin')
        if self.headers.get('Host') not in hosts or (origin and origin not in {'http://'+x for x in hosts}):
            return 403,{'error':'Local origin required'}
        if self.headers.get('Sec-Fetch-Site','none') not in ('none','same-origin'):
            return 403,{'error':'Only same origin requests allowed'}
        body=b''
        if self.command=='POST':
            if self.headers.get_content_type()!='application/json': return 415,{'error':'JSON required'}
            if self.headers.get('Transfer-Encoding'): return 400,{'error':'Plain JSON with size required'}
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=LIMIT: return 413,{'error':'Use a JSON case up to 4 MiB'}
            body=self.rfile.read(n)
        return dispatch(self.command,self.path,body,self.server.settings,self.server.replays)
    def do_GET(self):
        try: status,data=self.handle_request()
        except (TypeError,ValueError,OverflowError,RecursionError):
            status,data=400,{'error':'Invalid input. Check the case schema, timestamps and size.'}
        except RuntimeError:
            status,data=503,{'error':'A requested verifier or local model is unavailable or failed.'}
        except Exception:
            status,data=500,{'error':'Investigation could not be completed.'}
        mime='text/html' if isinstance(data,str) else 'application/json'
        payload=(data if isinstance(data,str) else json.dumps(data,allow_nan=False)).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type',mime+'; charset=utf-8')
        self.send_header('Content-Length',str(len(payload)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(payload)
    do_POST=do_GET
    def setup(self):
        super().setup()
        self.connection.settimeout(10)
def serve(port,settings,feed=None):
    with HTTPServer(('127.0.0.1',port),Handler) as s:
        s.replays=examples() if feed is None else feed; s.settings=settings
        print(f'Tracewise is listening on http://127.0.0.1:{s.server_port}/   Press Ctrl+C to stop.',flush=True)
        try: s.serve_forever()
        except KeyboardInterrupt: pass
