"""Offline and loopback incident review.

No endpoints for mutations. Browser decisions annotate a local export only.
Callers supply already filtered Tracewise reports, never raw service records.
"""
import base64
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _payload(reports):
    rows = list(reports)
    if any(not isinstance(r, dict) or not isinstance(r.get("approval"), dict)
           or r["approval"].get("executable") is not False or r["approval"].get("applied", False) is not False
           for r in rows):
        raise ValueError("Only non-executable approval packages can be displayed")
    return json.dumps(rows, ensure_ascii=True, allow_nan=False, separators=(",", ":"))


def _csp(live):
    digest = base64.b64encode(hashlib.sha256(_JS.encode("utf-8")).digest()).decode("ascii")
    connection = "'self'" if live else "'none'"
    return ("default-src 'none'; base-uri 'none'; form-action 'none'; "
            f"script-src 'sha256-{digest}'; style-src 'unsafe-inline'; connect-src {connection}")


def html(reports, live=False):
    """Build a standalone dashboard. Only the local server enables polling."""
    payload = (_payload(reports).replace("&", "\\u0026").replace("<", "\\u003c")
               .replace(">", "\\u003e"))
    return (_PAGE.replace("%%POLICY%%", _csp(live)).replace("%%LIVE%%", "yes" if live else "no")
            + '<script type="application/json" id="records">' + payload
            + "</script><script>" + _JS + "</script></body></html>")


def _allow(headers, port):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    host = headers.get("Host")
    if len(headers.get_all("Host", [])) != 1 or host not in hosts:
        return False
    if len(headers.get_all("Origin", [])) > 1 or len(headers.get_all("Sec-Fetch-Site", [])) > 1:
        return False
    return (headers.get("Origin", "http://" + host) == "http://" + host and
            headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin"))


class _Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass

    def _send(self, status, body, mime="text/plain"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", _csp(True) + "; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass

    def do_GET(self):
        if not _allow(self.headers, self.server.server_port):
            return self._send(403, "Same-origin access only")
        if self.path == "/":
            return self._send(200, html([], True), "text/html")
        if self.path != "/api/reports":
            return self._send(404, "Unknown route")
        if self.headers.get("X-Tracewise-Desk") != "1":
            return self._send(403, "Open the local dashboard")
        try:
            payload = _payload(self.server.snapshot())
        except Exception:
            return self._send(503, "Snapshot unavailable")
        return self._send(200, payload, "application/json")

    def _readonly(self):
        self._send(405, "Read-only dashboard")

    do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _readonly


def serve(get_reports, port=8787):
    """Block until Ctrl+C. get_reports should return a thread-safe snapshot."""
    if not callable(get_reports):
        raise TypeError("Expected a snapshot function")
    with ThreadingHTTPServer(("127.0.0.1", port), _Handler) as server:
        server.snapshot = get_reports
        print(f"Tracewise is listening on http://127.0.0.1:{server.server_port}/   Press Ctrl+C to stop.",
              flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="%%POLICY%%">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tracewise · Incident review</title>
<style>
:root{--navy:#102939;--ink:#142f40;--sub:#526878;--fog:#f3f6f7;--line:#d9e3e6;--teal:#086b60;--mint:#e1f4ee;--amber:#8d4e06;--sand:#fff1d5;--rust:#ab412e;--rose:#fcebe5}
*{box-sizing:border-box}body{margin:0;background:var(--fog);color:var(--ink);font:14px/1.5 system-ui,"Segoe UI",sans-serif;overflow-wrap:anywhere}
h1,h2,h3,p{margin:0}h1{font-size:clamp(20px,2vw,28px);line-height:1.2;letter-spacing:-.024em}h2{font-size:17px;letter-spacing:-.015em}h3{font-size:14px}p+p{margin-top:6px}
button,input,select,textarea{font:inherit;color:inherit;border:1px solid #bdd0d6;background:white;border-radius:7px;padding:7px 11px}
button,summary,select{cursor:pointer}button{font-weight:600}button:hover{background:#eff5f7;border-color:#739caa}
:focus-visible{outline:3px solid #1472bc;outline-offset:3px}input,select,textarea{width:100%}small,.meta{font-size:12px;color:var(--sub)}
.eyebrow{font-size:11px;letter-spacing:.1em;text-transform:uppercase;font-weight:750;color:var(--sub)}
.flex{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.between{justify-content:space-between}
header{background:var(--navy);color:white}.head{max-width:1740px;margin:auto;padding:15px 26px}.brand{font-size:20px;font-weight:720;letter-spacing:-.04em}
.brand svg{width:32px;height:32px}.brand span{font:12px ui-monospace,monospace;color:#a4c3d1;letter-spacing:0}
.head small{color:#bad1dc}.head .dot{color:#9de2ce;font-size:12px;font-weight:600}.dot:before{content:"";display:inline-block;border-radius:50%;background:currentColor;width:7px;height:7px;margin-right:7px}.head .paused{color:#ffcf9a}
main{display:grid;grid-template-columns:minmax(245px,21%) minmax(0,1fr);max-width:1740px;margin:auto;min-height:calc(100vh - 62px)}
aside{background:white;border-right:1px solid var(--line)}.sticky{height:calc(100dvh - 62px);min-height:470px;display:flex;flex-direction:column;position:sticky;top:0}
.filters{padding:18px 16px 12px;display:grid;gap:10px}.count{padding:2px 9px;border-radius:5px;font-size:12px;font-weight:700;background:#e7eef2}
#queue{overflow:auto;border-top:1px solid var(--line);padding:4px 8px 16px;scrollbar-width:thin}
.pick{width:100%;text-align:left;border:1px solid transparent;border-bottom-color:#e3eaec;border-radius:0;font-weight:400;padding:13px 11px;display:grid;gap:5px}
.pick[aria-current=true]{border-radius:8px;background:#eaf6f2;box-shadow:inset 3px 0 var(--teal);border-color:transparent}
.pick strong{font-size:14px;line-height:1.32}.pick .meta{overflow:hidden;white-space:nowrap;text-overflow:ellipsis;max-width:100%}
.tag{display:inline-block;background:#e8eef2;color:#374f61;padding:3px 8px;border-radius:6px;font-size:12px;font-weight:650;line-height:1.4}
.positive{color:var(--teal);background:var(--mint)}.caution{color:var(--amber);background:var(--sand)}.negative{color:var(--rust);background:var(--rose)}
#report{padding:20px clamp(14px,2.1vw,34px) 48px;display:grid;align-content:start;gap:15px;min-width:0}
.card,details.panel{background:white;border:1px solid var(--line);border-radius:12px;min-width:0;box-shadow:0 2px 4px #13334504}
.card{padding:17px 20px}.summary{border-top:3px solid var(--teal);display:grid;gap:12px}.summary h1{max-width:62ch}
.facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;border-top:1px solid var(--line);padding-top:12px}
.value{font-weight:620;margin-top:3px}.pair{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.box{display:grid;align-content:start;gap:9px}.note{padding:10px 12px;background:var(--fog);border-radius:7px}
.warn{border-left:3px solid #df9d4f;background:#fff7e8;padding:9px 12px;border-radius:3px}
.ref{display:inline-block;background:#edf5f8;color:#165670;font:600 12px ui-monospace,monospace;border:1px solid #c8dfe7;padding:3px 6px;border-radius:5px}
.refs{gap:5px;margin:4px 0}.refs:empty{display:none}.review{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:3px 0}
.good{color:white;background:var(--teal);border-color:var(--teal)}.good:hover{background:#004e48}
.review [aria-pressed=true]{border-color:var(--navy);background:var(--navy);color:white}
.ghost{border-color:transparent;color:var(--teal);font-size:12px;padding:4px 7px}.action{font-size:13px}
summary{font-weight:650;padding:14px 18px}.inner{padding:0 18px 15px}details .entry{padding:12px 0;border-top:1px solid var(--line);display:grid;gap:5px}
 details .entry:first-child{border-top:0}.entry p{max-width:94ch}.entry:target,.entry.selected{padding:10px;background:var(--mint);border-radius:6px}
details .entry:focus{outline:2px solid var(--teal);outline-offset:0}details .count{margin-left:9px}
details .meta{font-variant-numeric:tabular-nums}
.usage{display:flex;gap:14px;flex-wrap:wrap;padding:10px 0}
.graph{margin:13px -4px 9px;overflow:auto;max-height:360px;border:1px solid var(--line);background-color:#f9fbfb;background-image:radial-gradient(#d9e6e9 1px,transparent 1px);background-size:16px 16px;border-radius:9px}
.stage{isolation:isolate;position:relative;margin:auto}.stage svg{position:absolute;inset:0;z-index:-1}
.node{position:absolute;width:144px;height:62px;padding:6px 9px;text-align:left;box-shadow:0 2px 5px #13334509;display:grid;align-content:center;gap:2px}
.node strong{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}.node .eyebrow{font-size:10px}.node.root{background:#fff4ec;border-color:#dd9e79}.node.target{background:var(--mint);border-color:#79b7a9}
.node[aria-pressed=true]{outline:2px solid var(--navy);outline-offset:2px}.node:hover{box-shadow:0 1px 5px #13334530}
.key{font-size:12px;color:var(--sub)}.key span:before{content:"";display:inline-block;vertical-align:middle;width:17px;border-top:2px solid var(--teal);margin-right:5px}
.key .potential:before{border-top:2px dashed #b96a18}.key .dep:before{border-top-color:#8ba0af}
.navlink{padding:2px 7px;font-size:12px}.subline{padding-top:6px}.message{padding:40px 20px;text-align:center}.message p{margin:7px auto;max-width:55ch;color:var(--sub)}
[hidden]{display:none!important}.sr{position:absolute;width:1px;height:1px;clip-path:inset(50%);overflow:hidden;white-space:nowrap}
@media(max-width:1120px){.pair{grid-template-columns:1fr}.facts{grid-template-columns:repeat(2,1fr)}}
@media(max-width:780px){main{display:block}.sticky{position:static;height:auto;min-height:0}.filters{grid-template-columns:1fr 1fr;padding:11px}.filters .between,.filters .meta{grid-column:1/-1}#queue{max-height:180px}#report{padding:14px;gap:10px}.card{padding:14px}.head{padding:10px 15px}.head small{display:none}.facts{gap:10px}.graph{max-height:270px}}
@media(max-width:480px){.brand{font-size:17px}.filters{grid-template-columns:1fr}.head .dot{font-size:11px}#queue{max-height:135px}.node{font-size:12px}}
@media print{aside,header,button:not(.node):not(.ref),textarea{display:none}main{display:block}body{background:white}.card,.entry{break-inside:avoid}.graph{overflow:hidden}.pair{display:block}}
</style></head><body data-live="%%LIVE%%">
<header><div class="head flex between"><div class="brand flex"><svg viewBox="0 0 32 32" aria-hidden="true">
<path d="M5 9H15L25 22M5 23H13L25 8" fill="none" stroke="#93e2ca" stroke-width="2.8" stroke-linejoin="round"/>
<g fill="#fff"><circle cx="5" cy="9" r="3.5"/><circle cx="25" cy="22" r="3.5"/><circle cx="5" cy="23" r="3.5"/><circle cx="25" cy="8" r="3.5"/></g></svg>
Tracewise <span>0.8</span></div><div class="flex"><small>Incident review &nbsp; / &nbsp; Read only &nbsp; </small><span class="dot" id="status">Offline replay</span></div></div></header>
<main><aside aria-label="Review queue"><div class="sticky"><div class="filters">
<div class="flex between"><h2>Review queue</h2><span class="count" id="count">0</span></div>
<input id="query" type="search" aria-label="Search reports" placeholder="Find a component or case">
<select id="filter" aria-label="Filter reports"><option value="all">All signals</option><option value="incident">Incidents</option><option value="insufficient_evidence">Inconclusive</option><option value="false_alarm">False alarms</option><option value="pending">Awaiting review</option><option value="reviewed">Reviewed locally</option></select>
<div id="total" class="meta" aria-live="polite"></div></div>
<div id="queue"></div></div></aside>
<article id="report" tabindex="-1" aria-label="Selected investigation"></article></main>
"""


_JS = r"""'use strict';
const $=id=>document.getElementById(id), live=document.body.dataset.live==='yes';
const records=$('records'), report=$('report'), queue=$('queue'), query=$('query'), filter=$('filter');
const list=x=>Array.isArray(x)?x:[];
const describe=x=>String(x??'').replaceAll('_',' ');
const title=x=>describe(x).replace(/^\w/,m=>m.toUpperCase());
const utc=x=>String(x||'').replace('T',' ').replace(/(?:\.\d+)?(?:Z|\+00:00)$/,' UTC');
const verdict=r=>({incident:'Incident',false_alarm:'False alarm',insufficient_evidence:'Inconclusive'})[r.verdict]||'Review';
const tone=r=>r.verdict==='incident'?'negative':r.verdict==='false_alarm'?'positive':'caution';
function el(tag,cls='',s=null){
  const x=document.createElement(tag);
  if(cls)x.className=cls;
  if(s!=null)x.textContent=String(s);
  return x;
}
const block=(...nodes)=>{const d=el('div');d.append(...nodes);return d};
const group=(cls,...nodes)=>{const d=block(...nodes);d.className=cls;return d};
const text=s=>el('p','',s), small=s=>el('span','meta',s), label=s=>el('div','eyebrow',s);
const tag=(s,t='')=>el('span','tag '+t,s);
function button(s,cls,fn){
  const b=el('button',cls,s);b.type='button';b.addEventListener('click',fn);return b;
}
function section(s,entries=null,open=false){
  const pane=el('details','panel'), header=el('summary','',s), inner=el('div','inner');
  if(entries!=null)header.append(el('span','count',entries));
  pane.open=open;pane.append(header,inner);return [pane,inner];
}
function empty(head,sub){return group('card message',el('h2','',head),text(sub))}

let items=[],visible=[],current=null,active=null;
const reviews=new Map();
const reviewed=k=>reviews.get(k)?.decision;
function ingest(rows){
  if(!Array.isArray(rows))throw Error('Invalid snapshot');
  const previous=new Map(items.map(x=>[x.k,x]));
  const seen=new Map();
  items=rows.map(r=>{
    const base=JSON.stringify([r.id,r.target,r.group,r.at]);
    const n=seen.get(base)||0;seen.set(base,n+1);
    const k=base+'/'+n, old=previous.get(k);
    if(old && JSON.stringify(old.r)===JSON.stringify(r))return old;
    reviews.delete(k);
    const index=[r.id,r.target,r.group,r.family,r.at,r.component,r.domain,r.summary,r.cause,...list(r.triggers)].join(' ').toLowerCase();
    return {k,r,index};
  });
  const keys=new Set(items.map(x=>x.k));
  for(const k of reviews.keys())if(!keys.has(k))reviews.delete(k);
  refresh();
}
function refresh(){
  const q=query.value.trim().toLowerCase(), f=filter.value;
  visible=items.filter(({k,r,index})=>(!q||index.includes(q))&&
    (f==='all'||f===r.verdict||(f==='pending'&&!reviewed(k))||(f==='reviewed'&&reviewed(k))));
  if(!visible.some(x=>x.k===current))current=visible[0]?.k??null;
  const selected=visible.find(x=>x.k===current);
  $('count').textContent=items.length;
  $('total').textContent=visible.length+' shown · '+items.filter(x=>!reviewed(x.k)).length+' awaiting review';
  const scroll=queue.scrollTop, was=document.activeElement, fragment=document.createDocumentFragment();
  let picked=null,restore=null;
  for(const {k,r} of visible){
    const b=button('', 'pick',()=>{
      current=k;refresh();
      if(window.matchMedia('(max-width:780px)').matches)report.focus();
    });
    b.dataset.key=k;
    b.setAttribute('aria-current',String(k===current));
    b.append(group('flex between',tag(verdict(r),tone(r)),small(reviewed(k)?'Reviewed':title(r.severity))),
        el('strong','',r.target||r.id),small(title(r.family||r.domain)+' · '+utc(r.at)));
    if(k===current)picked=b;
    if(was?.dataset.key===k)restore=b;
    fragment.append(b);
  }
  queue.replaceChildren(fragment);queue.scrollTop=scroll;
  if(restore)restore.focus({preventScroll:true});
  if(picked&&selected!==active){
    const p=picked.getBoundingClientRect(),qrect=queue.getBoundingClientRect();
    if(p.top<qrect.top||p.bottom>qrect.bottom)queue.scrollTop+=p.top-qrect.top;
  }
  if(selected&&selected===active)return;
  active=selected;
  if(!selected){
    report.replaceChildren(items.length?empty('No matching signals','Try another component or choose All signals.'):
      empty('Waiting for signals',live?'This view checks the local feed every four seconds.':'No approval packages in this replay.'));
  }else{
    draw(selected);
    if(was?.classList.contains('pick'))window.scrollTo(0,0);
  }
}
function graph(r,refs){
  const graph=r.dependency||{}, nodes=new Map(list(graph.nodes).map(n=>[n.id,n]));
  const edges=list(graph.edges).filter(e=>nodes.has(e.from)&&nodes.has(e.to));
  if(!nodes.size)return group('card',el('h2','','Dependency path'),small('No dependency evidence provided.'));
  const card=group('card',group('flex between',el('h2','','Dependency path'),
    group('flex key',el('span','','Observed'),el('span','potential','Potential impact'),el('span','dep','Dependency'))));
  const view=el('div','graph'), stage=el('div','stage'), detail=el('div','note');
  view.tabIndex=0;view.setAttribute('aria-label','Dependency graph. Choose a node to inspect its links.');
  detail.setAttribute('aria-live','polite');
  const target=nodes.has(r.target)?r.target:[...nodes.keys()][0], levels=new Map([[target,0]]);
  for(const before of [true,false]){
    const todo=[target];
    for(let i=0;i<todo.length;i++){
      for(const e of edges){
        const [from,to]=before?[e.to,e.from]:[e.from,e.to];
        if(from!==todo[i]||levels.has(to))continue;
        levels.set(to,levels.get(from)+(before?-1:1));todo.push(to);
      }
    }
  }
  const cols=new Map();
  for(const [id,node] of nodes){
    const k=levels.get(id)??(node.role==='downstream'?1:-1);
    if(!cols.has(k))cols.set(k,[]);
    cols.get(k).push(id);
  }
  const rows=Math.max(...[...cols.values()].map(c=>c.length));
  const width=cols.size*204+16,height=rows*92+24;
  const loc=new Map(),controls=new Map(), lines=[];
  const ns='http://www.w3.org/2000/svg';
  function shape(tag,attrs){
    const n=document.createElementNS(ns,tag);
    for(const [k,v] of Object.entries(attrs))n.setAttribute(k,String(v));
    return n;
  }
  const svg=shape('svg',{width,height,'aria-hidden':'true'});
  stage.style.width=width+'px';stage.style.height=height+'px';stage.append(svg);
  const colors={observed:'#127868',potential:'#b96a18',dependency:'#839aa7'};
  for(const [name,color] of Object.entries(colors)){
    const marker=shape('marker',{id:'tip-'+name,viewBox:'0 0 10 10',refX:9,refY:5,markerWidth:5,markerHeight:5,orient:'auto'});
    marker.append(shape('path',{d:'M 0 0 L 10 5 L 0 10 Z',fill:color}));svg.append(marker);
  }
  [...cols.keys()].sort((a,b)=>a-b).forEach((k,j)=>{
    const col=cols.get(k);
    col.forEach((id,i)=>{
      const node=nodes.get(id), role=describe(node.role);
      const x=110+j*204,y=height/2+(i-(col.length-1)/2)*92;
      loc.set(id,{x,y});
      const b=button('','node '+(role==='root'?'root':role==='target'?'target':''),()=>inspect(id));
      b.title=id;b.style.left=(x-72)+'px';b.style.top=(y-31)+'px';
      b.append(label(role),el('strong','',id));stage.append(b);controls.set(id,b);
    });
  });
  for(const edge of edges){
    const a=loc.get(edge.from),b=loc.get(edge.to),dir=Math.sign(b.x-a.x);
    const role=Object.hasOwn(colors,edge.role)?edge.role:'dependency';
    let d;
    if(dir){
      const x=a.x+dir*73,z=b.x-dir*78,m=(x+z)/2;
      d='M '+x+' '+a.y+' C '+m+' '+a.y+' '+m+' '+b.y+' '+z+' '+b.y;
    }else{
      d='M '+(a.x+73)+' '+(a.y-10)+' C '+(a.x+110)+' '+(a.y-10)+' '+(b.x+110)+' '+(b.y+10)+' '+(b.x+78)+' '+(b.y+10);
    }
    const path=shape('path',{d,fill:'none',stroke:colors[role],'stroke-width':role==='observed'?2.7:2,
      'stroke-dasharray':role==='potential'?'6 4':'none','marker-end':'url(#tip-'+role+')'});
    svg.append(path);lines.push([edge,path]);
  }
  function inspect(id){
    for(const [key,b] of controls)b.setAttribute('aria-pressed',String(id===key));
    detail.replaceChildren(group('flex',el('strong','',id),tag(title(nodes.get(id).role))));
    let n=0;
    for(const [e,path] of lines){
      const match=e.from===id||e.to===id;
      path.setAttribute('opacity',match?'1':'.52');
      if(!match)continue;
      n++;
      const peer=e.from===id?e.to:e.from;
      const jump=button(peer,'navlink',()=>{
        const p=loc.get(peer);view.scrollLeft=p.x-view.clientWidth/2;view.scrollTop=p.y-view.clientHeight/2;
        inspect(peer);controls.get(peer).focus({preventScroll:true});
      });
      detail.append(group('flex subline',small(title(e.role)),e.from===id?'Feeds':'Receives from',jump,refs(e.refs)));
    }
    if(!n)detail.append(small('No links recorded for this node.'));
  }
  const start=nodes.has(r.component)?r.component:target;
  inspect(start);view.append(stage);card.append(view,detail);
  requestAnimationFrame(()=>{view.scrollLeft=loc.get(start).x-view.clientWidth/2;view.scrollTop=loc.get(start).y-view.clientHeight/2});
  return card;
}
function draw({k,r}){
  const approval=r.approval||{}, evidence=list(r.evidence).slice().sort((a,b)=>String(a.at).localeCompare(String(b.at)));
  const [timeline,rows]=section('Evidence timeline',evidence.length), links=new Map();
  const back=button('Return to claim','ghost',()=>{
    if(source?.isConnected){source.focus();source.scrollIntoView({block:'center'})}
  });
  let source=null,selected=null;
  function refs(ids){
    const wrap=el('div','flex refs');
    for(const id of new Set(list(ids))){
      const item=links.get(id);
      if(!item){wrap.append(tag('Missing '+id,'caution'));continue}
      const b=button(id,'ref',()=>{
        source=b;timeline.open=true;
        selected?.classList.remove('selected');
        selected=item;item.classList.add('selected');item.append(back);
        item.focus({preventScroll:true});item.scrollIntoView({block:'center'});
      });
      b.title='View '+item.dataset.origin;b.setAttribute('aria-label','Evidence '+id+', '+item.dataset.origin);wrap.append(b);
    }
    return wrap;
  }
  for(const e of evidence){
    const row=group('entry',group('flex',tag(e.id),el('strong','',e.source),small(utc(e.at))),text(e.detail));
    row.dataset.origin=e.source;row.tabIndex=-1;links.set(e.id,row);rows.append(row);
  }
  const fact=(name,value)=>block(label(name),el('div','value',value||'Unknown'));
  const summary=group('card summary',
    group('flex between',group('flex',tag(verdict(r),tone(r)),tag(title(r.severity)+' severity'),small(utc(r.at))),
      small('Case '+r.id+(r.group?' · Group '+r.group:''))),
    el('h1','',r.summary||r.target),
    group('facts',fact('Signal at',r.target),fact('Origin',r.cause_status==='unresolved'?'Unresolved':r.cause_status==='none'?'No active incident':r.component),
      fact('Failure domain',title(r.domain||r.family)),fact('Cause confidence',title(r.confidence))));
  const cause=group('card box',group('flex between',el('h2','','Diagnosis'),tag(title(r.cause_status))),
    text(r.cause),refs(r.citations));
  if(r.severity_reason)cause.append(group('note',label('Impact assessment'),text(r.severity_reason),refs([...list(r.impact_refs),...list(r.clear_refs)])));
  if(r.review_lead)cause.append(group('entry',el('strong','','Unverified lead / '+r.review_lead.component+' / '+title(r.review_lead.family)),text(r.review_lead.next_check),refs(r.review_lead.refs)));
  if(r.recovery)cause.append(group('flex',el('strong','','Recovery'),tag(title(r.recovery.status),r.recovery.status==='verified'?'positive':'caution')));
  if(r.adaptive)for(const [field,v] of Object.entries(r.adaptive)){
    cause.append(group('entry',el('strong','',title(field)+' / '+title(v.mode)),
        text('Observed '+v.value+' | Expected '+v.expected.toPrecision(4)+' | '+v.fired.join(', ')),
        el('small','meta','Policy '+v.policy+' | '+(v.period?'Period '+v.period+' hours':'Non-seasonal'))));
  }
  if(list(r.triggers).length)cause.append(group('flex',...list(r.triggers).map(t=>tag(title(t)))));
  for(const w of list(r.warnings))cause.append(el('p','warn',w));
  if(list(r.missing).length){
    const [pane,inner]=section('Evidence to request',r.missing.length,r.cause_status==='unresolved');
    for(const s of r.missing)inner.append(el('p','',s));cause.append(pane);
  }
  const change=group('card box',group('flex between',el('h2','','Proposed response'),tag('Not applied','positive')),
      text(approval.proposal||'Request further evidence.'));
  const [checks,checkbody]=section('Risk, validation and rollback');
  for(const [heading,content] of [['Impact',approval.impact],['Risks',approval.risks],['Validation',approval.validation],['Rollback',approval.rollback]]){
    const body=group('entry',el('h3','',heading));
    for(const s of Array.isArray(content)?content:[content])body.append(text(s||'Not supplied'));
    checkbody.append(body);
  }
  const local=reviews.get(k)||{decision:null,note:'',at:null};
  const buttons=group('review'), status=el('p','meta');status.setAttribute('role','status');
  const note=el('textarea');note.rows=2;note.maxLength=1200;note.setAttribute('aria-label','Reviewer note');
  note.placeholder='Optional review note · omit private details';note.value=local.note;
  note.addEventListener('input',()=>{local.note=note.value;reviews.set(k,local)});
  function mark(){
    for(const b of buttons.children)b.setAttribute('aria-pressed',String(local.decision===b.dataset.choice));
    status.textContent=(local.decision?title(local.decision)+' · ':'')+'Kept in this tab until reload. No changes can be applied.';
  }
  for(const [decision,name] of [['approve','Approve'],['reject','Reject'],['request_more','Request more investigation']]){
    const b=button(name,'action',()=>{
      local.decision=local.decision===decision?null:decision;
      local.at=local.decision?new Date().toISOString():null;
      reviews.set(k,local);mark();
      // Keep the active package open for export even if its status changes.
      if(['pending','reviewed'].includes(filter.value))filter.value='all';
      refresh();
    });
    b.dataset.choice=decision;buttons.append(b);
  }
  const download=button('Export review JSON','action good',()=>{
    const data={report:r,review:{...local,applied:false,executable:false}};
    const blob=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});
    const a=el('a');a.download='Tracewise_review.json';a.href=URL.createObjectURL(blob);
    document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),6000);
  });
  mark();change.append(checks,group('flex between',label('Human review'),download),buttons,note,status);
  const [chain,chainbody]=section('Causal chain',list(r.chain).length,true);
  list(r.chain).forEach((s,i)=>chainbody.append(group('entry',group('flex',tag(i+1),text(s.text)),refs(s.refs))));
  const [hyp,hyps]=section('Hypotheses tested',list(r.hypotheses).length);
  for(const h of list(r.hypotheses)){
    const color=h.status==='supported'?'positive':h.status==='open'?'caution':'';
    hyps.append(group('entry',group('flex',tag(title(h.status),color),el('h3','',h.name)),text(h.reason),refs(h.refs)));
  }
  const [trace,steps]=section('Investigation trace',list(r.trace).length);
  list(r.trace).forEach((s,i)=>steps.append(group('entry',group('flex',tag(i+1),el('h3','',s.action)),text(s.reason),refs(s.refs))));
  const formal=r.gate?.formal===true;
  const scope=group('card',group('flex between',el('h2','','Verification and usage'),
    tag(formal?'Lean gate checked':'No formal gate record',formal?'positive':'caution')),
    text('Verification checks the decision rules on supplied facts. It cannot establish the truth of the source observations or guarantee the diagnosis.'));
  for(const [key,info] of [['Usage',r.usage],['Gate',r.gate]]){
    if(!info)continue;
    const grid=group('usage',label(key));
    for(const [name,value] of Object.entries(info)){
      const v=typeof value==='object'&&value!==null?JSON.stringify(value):String(value);
      grid.append(el('span','meta',title(name)+' · '+v));
    }
    scope.append(grid);
  }
  report.replaceChildren(summary,group('pair',cause,change),graph(r,refs),chain,hyp,timeline,trace,scope);
}

query.addEventListener('input',refresh);filter.addEventListener('change',refresh);
ingest(JSON.parse(records.textContent));
async function poll(){
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),10000);
  try{
    const response=await fetch('/api/reports',{headers:{'X-Tracewise-Desk':'1'},signal:controller.signal,redirect:'error',cache:'no-store',credentials:'omit'});
    if(!response.ok)throw Error('Unavailable');
    ingest(await response.json());$('status').classList.remove('paused');
    $('status').textContent='Live · '+new Date().toISOString().slice(11,19)+' UTC';
  }catch(_){
    $('status').classList.add('paused');$('status').textContent='Feed unavailable · retrying';
  }finally{clearTimeout(timer);setTimeout(poll,4000)}
}
if(live){$('status').textContent='Connecting';poll()}
"""
