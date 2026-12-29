"""Single-user review service. Never dispatch an approved change."""
from collections import deque
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import json, re, sys
from .agent12 import investigate
from .intake11 import parse,LIMIT
from .console11 import html

def encoded(value):
    return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()

def server(rows,lean='auto',port=8766,container=False,*,investigator=investigate):
    console=html(rows,live=True).encode('utf8')
    history=deque(maxlen=32)
    class Handler(BaseHTTPRequestHandler):
        server_version='Tracewise'
        sys_version=''
        def setup(self):
            super().setup()
            self.connection.settimeout(15)
        def log_message(self,*args):pass
        def reply(self,code,blob,kind='application/json'):
            self.send_response(code)
            self.send_header('Content-Type',kind+'; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('X-Frame-Options','DENY')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Cross-Origin-Resource-Policy','same-origin')
            self.send_header('Content-Length',str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)
        def allowed(self):
            host=self.headers.get('Host')
            p=self.server.server_port
            return (host in (f'127.0.0.1:{p}',f'localhost:{p}') and
                    self.headers.get('Origin') in (None,'http://'+host) and
                    self.headers.get('Sec-Fetch-Site') in (None,'none','same-origin'))
        def do_GET(self):
            if not self.allowed():return self.reply(403,b'{}')
            if self.path=='/':return self.reply(200,console,'text/html')
            if self.path=='/health':return self.reply(200,b'{"ready":true,"read_only":true}')
            if self.path=='/present':
                pitch=Path(__file__).resolve().parents[1]/'Present.html'
                if pitch.is_file():
                    page=re.sub(rb'demo1[345]/Review\.html',b'/',pitch.read_bytes())
                    return self.reply(200,page,'text/html')
            m=re.fullmatch(r'/updates\?after=(\d{1,12})',self.path)
            if m:
                cursor=int(m[1])
                return self.reply(200,encoded(dict(cursor=self.server.cursor,
                    reports=[r for i,r in history if i>cursor])))
            return self.reply(404,b'{}')
        def do_POST(self):
            if not self.allowed() or self.headers.get('X-Tracewise')!='local':
                return self.reply(403,b'{"error":"Local request required"}')
            if self.path not in ('/analyze','/ingest'):
                return self.reply(404,b'{"error":"No action endpoint"}')
            lengths=self.headers.get_all('Content-Length',[])
            if len(lengths)!=1 or self.headers.get('Transfer-Encoding') or not re.fullmatch('[0-9]{1,8}',lengths[0]) or not 1<=int(lengths[0])<=LIMIT:
                return self.reply(413,b'{"error":"Use one 4 MiB or smaller payload"}')
            if self.headers.get_content_type() not in ('application/json','application/zip'):
                return self.reply(415,b'{"error":"Expected JSON or ZIP"}')
            try:
                body=self.rfile.read(int(lengths[0]))
                if len(body)!=int(lengths[0]):raise ValueError()
                out=[investigator(c,lean=lean) for c in parse(body)]
                data=encoded(dict(reports=out))
                if len(data)>8*1024*1024:return self.reply(413,b'{"error":"Split the batch"}')
            except (RuntimeError,OSError):
                return self.reply(503,b'{"error":"Investigation or verification unavailable"}')
            except Exception:
                return self.reply(400,b'{"error":"Invalid or out-of-scope evidence. Check fields, sizes and timestamps."}')
            if self.path=='/ingest':
                for r in out:
                    self.server.cursor+=1
                    history.append((self.server.cursor,r))
            self.reply(200,data)
    app=HTTPServer(('0.0.0.0' if container else '127.0.0.1',port),Handler)
    app.cursor=0
    return app
