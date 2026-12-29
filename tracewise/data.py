"""Input boundary, normalization, anomaly scoring and dependency traversal."""
from collections import deque
from datetime import datetime, timezone
import json
import math
import re
from statistics import median

LIMIT = 4 * 1024 * 1024
MASK = '[masked]'
CREDENTIAL = re.compile(r'''(?ix)
  (?:["']?\b(?:x[-_]api[-_]key|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|private[-_ ]?key|token|passwd|password|pwd|secret|credential|authorization|cookie|user(?:name)?|customer|name|phone|address|email|[a-z0-9_]+_secret)\b["']?\s*[:=]\s*|(?:bearer|basic)\s+)
  (?:(?:bearer|basic)\s+)?(?:"[^"]*"|'[^']*'|[^\s,;]+)''')
SENSITIVE = re.compile(r'(?i)(?:https?://|[a-z]+://)\S+|[\w.+-]+@[\w.-]+|(?:\+?\d[(). \-]*){9,}|(?:\d{1,3}\.){3}\d{1,3}|(?:AKIA|ghp_|sk-|AIza|ya29\.|\beyJ)\S+|\b[a-z0-9_+/=-]{32,}\b')
LABELED = re.compile(r"""(?ix)
    (?:^|[^\w])(?:[\w.-]+[._-])?
    (?:passw(?:or)?d|pwd|authorization|bearer|session|cookie|auth|token|secret|
       api[_-]?key|credential|private[_-]?key|e[-_]?mail|phone|address|customer|
       contact|(?:first|last|full|user)?[_-]?name|user|mobile)
    (?:[._-][\w.-]+)?["']?\s*[:=]""")
def clean(v, n=150):
    if v is None: return ''
    if not isinstance(v, (str, int, float, bool)): raise ValueError('Expected plain text')
    s = str(v)
    if re.fullmatch('bigquery_job_[0-9a-f]{16}',s): return s
    if 'PRIVATE KEY' in s.upper() or LABELED.search(s): return MASK
    s = CREDENTIAL.sub(MASK, s)
    s = SENSITIVE.sub(MASK, s)
    return ' '.join(''.join(x if x.isprintable() else ' ' for x in s).split())[:n]

def load(raw):
    if len(raw)>LIMIT: raise ValueError('Input exceeds 4 MiB')
    def obj(entries):
        d = dict(entries)
        if len(d)!=len(entries): raise ValueError('Repeated JSON key')
        return d
    try: return json.loads(raw,object_pairs_hook=obj)
    except (json.JSONDecodeError, RecursionError, UnicodeError):
        raise ValueError('Expected one JSON object') from None

def instant(s):
    try:
        d=datetime.fromisoformat(s.replace('Z','+00:00'))
        if d.utcoffset() is None: raise ValueError()
        return d.astimezone(timezone.utc)
    except (ValueError,OverflowError,TypeError,AttributeError):
        raise ValueError('Timestamps must be ISO 8601 with a UTC offset') from None

def iso(t): return t.isoformat().replace('+00:00','Z')
def require(ok,msg):
    if not ok: raise ValueError(msg)
def array(x,size):
    require(isinstance(x,list) and len(x)<=size,'Missing or oversize array')
    return x
def number(x):
    require(type(x) in (int,float) and abs(x)<1e18 and math.isfinite(x),'Invalid metric')
    return x

def node(v):
    require(isinstance(v,str) and 1<=len(v)<=120 and v==v.strip() and v.isprintable(),'Invalid component')
    return v

def validate(c):
    require(isinstance(c,dict),'Expected an object')
    node(c.get('component'))
    if 'run_id' in c: node(c['run_id'])
    instant(c.get('at'))
    require(isinstance(c.get('id','local'),str) and isinstance(c.get('title',''),str),'Expected string alert fields')
    for edge in array(c.get('lineage',[]),512):
        require(isinstance(edge,dict),'Malformed edge')
        node(edge.get('from')); node(edge.get('to'))
    for e in array(c.get('events',[]),314)+array(c.get('operations',[]),256):
        require(isinstance(e,dict),'Malformed event')
        node(e.get('component')); instant(e.get('at'))
        require(isinstance(e.get('kind','info'),str),'Invalid event kind')
        for k in ('trace_id','blocked_by','operation','run_id'):
            if k in e: node(e[k])
        for k in ['expected','actual','detail','reason','status','run_id']:
            if k in e: clean(e[k])
    m=c.get('metric',{})
    require(isinstance(m,dict),'Invalid metric')
    for x in array(m.get('history',[]),10000): number(x)
    for key in ('value','min','max'):
        if m.get(key) is not None: number(m[key])
    require(m.get('min') is None or m.get('max') is None or m['min']<=m['max'],'Inverted contract bounds')
    b=c.get('batch')
    if b is not None:
        require(isinstance(b,dict) and type(b.get('complete')) is bool,'Explicit batch completeness required')
        node(b.get('component'))
        if 'run_id' in b: node(b['run_id'])
        for stage in array(b.get('stages',[]),16):
            require(isinstance(stage,dict) and type(stage.get('complete')) is bool,'Incomplete stage metadata')
            node(stage.get('component'))
            keys=array(stage.get('keys'),50000)
            require(all(isinstance(x,str) and x.strip() and len(x)<=256 for x in keys),'Invalid stage ID')
        for k in ('expected','actual','manifest'):
            if b.get(k) is None: continue
            ids=array(b[k],50000)
            require(all(isinstance(x,str) and x.strip() and len(x)<=256 for x in ids),'Invalid batch ID')
            if k!='actual': require(len(set(ids))==len(ids),'Expected unique scope and manifest keys')
    return c

def profile(m):
    """History must be prior, comparable observations. Never fit on the target."""
    h=m.get('history',[])
    val=m.get('value')
    center=lo=hi=flag=None
    if len(h)>=8:
        center=median(h)
        mad=median(abs(x-center) for x in h)
        # Fallback for nearly constant histories. A deviation is a lead only.
        delta=max(3.5*1.4826*mad,abs(center)*.01,1e-9)
        lo,hi=center-delta,center+delta
        if m.get('unit') in ('min','ms','seconds','rows','records','count','shipments') and min(h)>=0:
            lo=max(0,lo)
        if val is not None: flag=not lo<=val<=hi
    breach=None
    if val is not None and any(m.get(k) is not None for k in ('min','max')):
        breach=(m.get('min') is not None and val<m['min']) or (m.get('max') is not None and val>m['max'])
    return dict(name=clean(m.get('name','Observed signal')),unit=clean(m.get('unit',''),30),
                value=val,history=h[-128:],sample_size=len(h),baseline=center,lower=lo,upper=hi,
                flagged=flag,minimum=m.get('min'),maximum=m.get('max'),breach=breach)

def ancestors(graph,target):
    """Shortest directed witness path from each ancestor to the alert, cycle safe."""
    rev={}
    for e in graph: rev.setdefault(e['to'],set()).add(e['from'])
    paths={target:[target]}
    todo=deque([target])
    while todo:
        x=todo.popleft()
        for y in sorted(rev.get(x,[])):
            if y not in paths:
                paths[y]=[y]+paths[x]
                todo.append(y)
    return paths
