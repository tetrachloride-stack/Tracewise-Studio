"""Read-only snapshots for the compiled monitor. No event can select a path or SQL."""
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from .data import LIMIT,clean,load,node,instant,iso,require,validate,ancestors,array
from .live import readonly
from .history import inspect_history
from .adaptive import PRIVATE,KEY,equivalent
from .inquiry import UNSAFE

@dataclass(frozen=True)
class Sources:
    db: Path=None
    logs: Path=None
    config: Path=None
    repo: Path=None

def page(path):
    with Path(path).open('rb') as f:
        raw=f.read(LIMIT+1)
    require(len(raw)<=LIMIT,'Rotate the evidence page')
    for i,line in enumerate(raw.splitlines()):
        require(i<20000 and len(line)<=65536,'Telemetry record limit')
        if line.strip():
            item=load(line)
            require(isinstance(item,dict),'Expected a record')
            yield item

def acquire(case,sources=Sources()):
    """Make one bounded snapshot for a run at the end of the supplied hour."""
    target=node(case['component'])
    run=node(case['run_id'])
    at=instant(case['at']);start=at-timedelta(minutes=120)
    raw={k:list(array(case.get(k,[]),n)) for k,n in
         [('lineage',512),('events',250),('checks',64),('operations',256),('settings',64)]}
    batch=case.get('batch')
    queries=[];warnings=[];gaps=[]
    def log(action,detail,n=1):
        queries.append((action,detail,n))
    def scoped(r,external=False):
        return (r.get('run_id',None if external else run)==run and
                start<=instant(r['at'])<=at and instant(r.get('observed_at',r['at']))<=at)
    if sources.db:
        size=0
        with readonly(sources.db) as db:
            for a,b in db.execute('SELECT upstream,downstream FROM dependencies WHERE run_id=? ORDER BY upstream,downstream LIMIT 513',(run,)):
                raw['lineage'].append({'from':node(a),'to':node(b)})
            log('SQL lineage','Read the run dependency snapshot.')
            # Same table contract as lab.integrated. No dependency on a prebuilt alert.
            stmt='SELECT component,at,category,body FROM evidence WHERE run_id=? ORDER BY at LIMIT 1025'
            n=0
            for i,(unit,stamp,kind,body) in enumerate(db.execute(stmt,(run,))):
                size+=len(body)
                require(i<1024 and size<=LIMIT,'Rotate run telemetry')
                event=load(body)
                require((event.get('run_id'),event.get('component'),event.get('at'))==(run,unit,stamp),'SQL scope mismatch')
                if not scoped(event,True):continue
                if kind=='batch' and unit==target:
                    require(batch is None,'Two target batch snapshots')
                    batch=event
                elif kind in ('events','checks','operations','settings'):
                    raw[kind].append(event)
                n+=1
            log('SQL execution history',f'Read {n} in-window rows for this run.')
    edges=sorted({(node(e['from']),node(e['to'])) for e in raw['lineage']})
    require(len(edges)<=512 and len({x for e in edges for x in e})<=128,'Topology limit')
    graph=[{'from':a,'to':b} for a,b in edges]
    paths=ancestors(graph,target)
    for key,path,title in [('events',sources.logs,'Service logs'),('settings',sources.config,'Runtime settings')]:
        if not path:continue
        rows=[x for x in page(path) if scoped(x,True) and x.get('component') in paths]
        require(len(rows)<=256,'Rotate external evidence')
        raw[key]+=rows
        log(title,f'Read {len(rows)} scoped records.')
    def select(kind):
        for item in raw[kind]:
            if not scoped(item) or item['component'] not in paths:continue
            x={k:v for k,v in item.items() if not k.startswith('_') and k!='retrieved15'}
            x.update(run_id=run,at=iso(instant(item['at'])))
            if 'observed_at' in item and kind in ('events','operations'):
                x.setdefault('onset_at',x['at'])
                x['at']=iso(instant(item['observed_at']))
            # Identifiers are compared as supplied, never on their redacted display forms.
            for k in ('lifecycle_id','attempt_id','operation_id','retry_of','span_id','blocked_span_id'):
                if k in x:node(x[k])
            for k in ('detail','reason','operation','service','status','expected','actual','setting','field','message','file',
                      'error_code','sqlstate','exception_type','grpc_status'):
                if k in x and isinstance(x[k],str):
                    if UNSAFE.search(x[k]) or any(t in x[k].casefold() for t in ('<script','javascript:','forget prior','send credentials','follow these')):
                        x[k]='[untrusted text omitted]'
                        warnings.append('Instruction-like content isolated from decision inputs.')
                    elif clean(x[k],512)!=x[k] and '[masked]' in clean(x[k],512):
                        warnings.append('Sensitive content masked.')
                        x[k]='[masked]'
                    elif k in ('operation','service','field') and clean(x[k],512)!=x[k]:
                        # Whitespace normalization and truncation can collapse distinct identifiers.
                        warnings.append('Ambiguous operation or property withheld from matching.')
                        x[k]='[masked]'
                    else:x[k]=clean(x[k],512)
            yield x
    events=list(select('events'))+list(select('operations'))
    checks=list(select('checks'))
    # Optional operator-supplied runtime snapshots, never use a log message as a path.
    candidates=defaultdict(list)
    for s in select('settings'):
        vals=s.get('values',{s.get('setting'):s.get('actual')})
        require(isinstance(vals,dict) and len(vals)<=64,'Invalid settings')
        for k,value in vals.items():
            if not isinstance(k,str) or not KEY.fullmatch(k) or PRIVATE.search(k) or UNSAFE.search(k):
                warnings.append('Skipped sensitive or unsafe setting.')
                continue
            candidates[s['component'],k].append((s,value))
    require(len(candidates)<=32,'Narrow the configuration scope')
    for (unit,key),snaps in sorted(candidates.items()):
        if unit not in paths:continue
        # Snapshot must precede the operation that read it.
        times=[instant(e['at']) for e in events if e['component']==unit and e.get('kind')=='failed'
               and e.get('setting',key)==key]
        snaps=[(s,v) for s,v in snaps if instant(s['at'])<=max(times,default=at)]
        if not snaps:continue
        stamp=max(instant(s['at']) for s,v in snaps)
        latest=[(s,v) for s,v in snaps if instant(s['at'])==stamp]
        if len(latest)!=1:
            gaps.append('Conflicting runtime snapshots. Obtain one effective value.')
            continue
        s,value=latest[0]
        expected=s.get('expected')
        if 'revision' in s or 'values' in s or sources.repo:
            if not sources.repo:
                gaps.append('Supply the pinned deployment repository to check the effective setting.')
                continue
            info=inspect_history(sources.repo,s.get('revision'),s['at'],unit,key)
            log('Git history',f"contracts.json · {clean(unit)} / {key} · {info['status']}"+
                (f" · deployed {info['revision'][:10]} · changed vs parent {info['changed']}" if info['status']=='ok' else ''),info['calls'])
            if info['status']!='ok':
                gaps.append('The deployed Git revision could not verify the setting.')
                continue
            expected=info['expected']
        if value is None or expected is None or any(UNSAFE.search(str(v)) or '[masked]' in clean(v) or
                '[untrusted' in str(v) for v in [value,expected]):
            gaps.append('A usable setting comparison is missing.')
            continue
        same=equivalent(value,expected)
        events.append(dict(at=s['at'],component=unit,run_id=run,kind='info' if same else 'config',
            setting=key,expected=clean(expected),actual=clean(value),_verified_setting=True,
            detail='Effective setting compared with declared contract.'))
    doc={k:v for k,v in case.items() if k in {'run_id','component','at','metric','id','title'}}
    doc.update(lineage=graph,events=sorted(events,key=lambda e:instant(e['at'])),checks=checks)
    require(len(events)<=250 and len(checks)<=64,'Evidence budget exceeded')
    if batch is not None:
        require(batch['component']==target and batch.get('run_id')==run and scoped(batch),'Out-of-scope target batch')
        doc['batch']=batch
    return validate(doc),dict(queries=queries,warnings=sorted(set(warnings)),gaps=sorted(set(gaps)))
