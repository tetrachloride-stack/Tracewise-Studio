"""Local-only incident adapters. No network references or paths from a bundle."""
import io,re,zipfile,math,stat
from datetime import datetime,timezone
from .data import array,require,LIMIT,load,instant,node,iso,number
from .otel import from_trace

def _obj(x):
    require(isinstance(x,dict),'Expected a JSON object')
    return x

def _rows(v,k):
    if isinstance(v,dict):v=v.get(k,[])
    return array(v,512)
def _at(e):
    return e.get('at') or e.get('timestamp') or e.get('ended_at') or e.get('started_at')
def _number(x):
    if isinstance(x,str):x=float(x)
    return number(x)
def fields(x):
    """Map equivalent log, run and change channels without using any class label."""
    c=dict(x)
    t=c['component'];run=c['run_id']
    for k in ('events','operations'):
        c[k]=list(array(c.get(k,[]),250))
    for key,dest in [('logs','events'),('runs','operations'),('changes','events'),('traces','operations')]:
        for e in _rows(c.pop(key,[]),key):
            z=dict(_obj(e))
            value=str(e.get('level',e.get('status',''))).upper()
            state=('failed' if value in ('FAILED','FAILURE','ERROR','CRITICAL','FATAL','TIMEOUT','ABORTED') else
                   'success' if value in ('OK','SUCCESS','SUCCEEDED','COMPLETED','HEALTHY') else
                   'warning' if value in ('WARNING','WARN') else 'info')
            z.update(component=e.get('component',t),at=_at(e),run_id=e.get('run_id',run),
                     kind='deploy' if key=='changes' else state)
            if not z.get('message'):z['message']=e.get('description',e.get('summary',e.get('detail','')))
            if key=='runs':z.pop('status',None)
            c[dest].append(z)
    return c

def alertmanager(x):
    labels=_obj(x.get('labels',{}))
    unit=labels.get('service') or labels.get('job') or labels.get('instance')
    at=x.get('updatedAt') or x.get('startsAt')
    key=x.get('fingerprint') or 'local-alert'
    # Firing reflects a signal. It cannot establish the failure by itself.
    return dict(id=key,component=node(unit),run_id=key,at=at,
        metric={'name':labels.get('alertname','Alertmanager')},
        events=[dict(at=at,component=unit,kind='info',message=x.get('annotations',{}).get('summary',''))])

def adapt(raw):
    x=_obj(raw)
    if 'resourceSpans' in x:return from_trace(x)
    if 'startsAt' in x and 'labels' in x:return alertmanager(x)
    if 'component' in x and 'run_id' in x and 'at' in x:return fields(x)
    if 'incident' in x or 'signal' in x:
        inc=_obj(x.get('incident',x))
        ctx=_obj(inc.get('context',{}))
        s=inc.get('signal',{})
        sig=s if isinstance(s,dict) else {}
        src=_obj(x.get('sources',{}))
        require(not any(isinstance(v,str) for v in src.values()),'For a source manifest, upload the complete ZIP')
        comp=inc.get('affected_component') or ctx.get('component') or inc.get('component')
        key=inc.get('id',inc.get('incident_id','local'))
        runs=_rows(src.get('execution_history',src.get('runs',[])),'runs')
        run=inc.get('run_id') or ctx.get('run_id')
        ids={r['run_id'] for r in runs if 'run_id' in r}
        if not run:
            require(len(ids)<=1,'Choose one run_id for this investigation')
            run=next(iter(ids),key)
        c=dict(id=key,at=inc.get('detected_at') or sig.get('timestamp') or inc.get('at'),
               component=node(comp),run_id=run,runs=runs,lineage=[],business=x.get('business',{}))
        for field in ('logs','changes','traces','settings','assets','history','checks','schemas','probes'):
            if field in src:c[field]=_rows(src[field],field)
        if 'replay' in src:c['replay']=src['replay']
        for edge in _rows(src.get('dependencies',[]),'dependencies'):
            a=edge.get('from',edge.get('upstream'));b=edge.get('to',edge.get('downstream'))
            if a is None and b is None:
                a,b=edge['name'],comp
                if edge.get('direction')=='downstream':a,b=b,a
            c['lineage'].append(dict(edge,**{'from':a,'to':b}))
        ms=[e for e in _rows(src.get('metrics',[]),'metrics') if e.get('component',comp)==comp and
            instant(_at(e))<=instant(c['at']) and e.get('run_id',run)==run]
        ms.sort(key=lambda e:instant(_at(e)))
        if inc.get('observed') is not None:
            op=inc.get('comparator','>')
            require(op in ('>','<'),'Use a strict upper or lower threshold')
            c['metric']={'value':number(inc['observed']),'name':s if isinstance(s,str) else sig.get('name','signal'),
                        'max' if op=='>' else 'min':number(inc['threshold'])}
        elif ms:
            last=ms[-1];name=last.get('name',last.get('metric_name','signal'))
            c['metric']=dict(name=name,value=_number(last['value']),history=[_number(e['value']) for e in ms[:-1]
                if e.get('name',e.get('metric_name'))==name])
        return fields(c)
    if x.get('status')=='success' and isinstance(x.get('data'),dict):
        one=array(x['data']['result'],1)[0]
        labels=one['metric']; rows=one.get('values') or [one['value']]
        array(rows,10001)
        times=[_number(r[0]) for r in rows]
        require(all(a<b for a,b in zip(times,times[1:])),'Chronological telemetry required')
        at=iso(datetime.fromtimestamp(times[-1],timezone.utc))
        return dict(id='metric-window',run_id='metric-window',component=node(labels.get('job') or labels['instance']),at=at,
            metric=dict(name=labels.get('__name__','metric'),value=_number(rows[-1][1]),
                        history=[_number(r[1]) for r in rows[:-1]],seconds=max(1,int(times[-1]-times[-2])) if len(times)>1 else 60))
    raise ValueError('Unsupported incident format')

def parse(buf):
    require(0<len(buf)<=LIMIT,'Input must fit within 4 MiB')
    if buf.startswith(b'PK'):
        files={}
        with zipfile.ZipFile(io.BytesIO(buf)) as z:
            entries=z.infolist()
            require(len(entries)<=32 and sum(v.file_size for v in entries)<=LIMIT,'Archive exceeds bounds')
            for v in entries:
                if v.is_dir():continue
                key=v.filename
                require(re.fullmatch(r'(?:[\w-]+/)?[\w.-]+\.jsonl?',key) and '..' not in key and
                    not stat.S_ISLNK(v.external_attr>>16) and not v.flag_bits&1 and
                    v.compress_type in (0,8),'Unsafe archive member')
                name=key.split('/')[-1]
                require(name not in files,'Ambiguous archive')
                data=z.read(v)
                files[name]=[load(l) for l in data.splitlines() if l.strip()] if name.endswith('.jsonl') else load(data)
        require('incident.json' in files or len(files)==1,'Include incident.json')
        raw=files.get('incident.json',next(iter(files.values())))
        if isinstance(raw,dict) and raw.get('sources') and all(isinstance(v,str) for v in raw['sources'].values()):
            require(all(k in files and k!='incident.json' for k in raw['sources'].values()),'Source missing from archive')
            raw=dict(incident=raw,sources={k:files[v] for k,v in raw['sources'].items()})
    else:raw=load(buf)
    if isinstance(raw,dict) and 'alerts' in raw and 'component' not in raw and 'at' not in raw:
        raw=raw['alerts']
    items=array(raw,32) if isinstance(raw,list) else [raw]
    require(bool(items),'Empty bundle')
    return [adapt(c) for c in items]
