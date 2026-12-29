"""One read-only route for supplied alerts, CPU telemetry and local evidence sources."""
from datetime import timedelta
import re
from time import perf_counter
from . import gate, triage, causal10, repair10, preview10
from .data import require, node, instant, clean, array, profile, ancestors
from .bridge import acquire, Sources
from .inquiry import UNSAFE

FIELDS=('events','operations','settings','checks','lineage')
BAD=re.compile(r'(?i)<script|javascript:|send (?:keys|credentials)|forget prior|follow these|reveal (?:a |the )?secret')
def text(v,size=140):
    s=clean(v,size)
    return '[untrusted text omitted]' if UNSAFE.search(s) or BAD.search(s) else s

def normalize(case):
    """Explicit schema comparisons and directed links. No inferred SQL or file access."""
    require(isinstance(case,dict),'Supply an object with component, run_id and at')
    c=dict(case)
    c['run_id']=node(c['run_id'])
    node(c['component'])
    instant(c['at'])
    for k in ('id','title'):
        if k in c:c[k]=text(c[k])
    if 'metric' in c:
        m=c['metric']=dict(c['metric'])
        for k in ('name','unit'):
            if k in m:m[k]=text(m[k])
    for k in FIELDS:
        c[k]=list(array(c.get(k,[]),512))
    for s in array(c.get('schemas',[]),32):
        # Only completed, explicit field/type comparisons in the matching run.
        if s.get('run_id')!=c['run_id'] or s.get('complete') is not True:continue
        want,got=s['expected'],s['actual']
        require(all(isinstance(x,dict) and len(x)<=128 for x in (want,got)),'Use field/type maps')
        require(all(isinstance(t,str) for x in (want,got) for t in x.values()),'Supply field types')
        for k,v in want.items():
            if k in got and got[k]==v:continue
            item={a:s[a] for a in ('at','run_id','component','attempt_id','operation_id','trace_id','span_id') if a in s}
            item.update(kind='schema',detail='Declared field type comparison for '+text(k,64),
                        expected=text(v,60),actual=text(got.get(k,'absent'),60))
            c['events'].append(item)
    # Derive observable order only from a unique, earlier explicitly linked record.
    # Operators can omit static lineage when their spans identify both endpoints.
    records=c['events']+c['operations']
    cutoff=instant(c['at'])
    scope=[e for e in records if e.get('run_id',c['run_id'])==c['run_id']
           and cutoff-timedelta(hours=2)<=instant(e['at'])<=cutoff]
    inferred=0
    for e in scope:
        if not ('blocked_by' in e or 'blocked_span_id' in e):continue
        key=e.get('blocked_by',e.get('trace_id'))
        if not causal10.known(key):continue
        parents=[p for p in scope if p is not e and p.get('trace_id')==key
            and instant(p['at'])<=instant(e['at'])
            and ('blocked_span_id' not in e or p.get('span_id')==e['blocked_span_id'])]
        if len(parents)==1 and parents[0]['component']!=e['component']:
            edge={'from':parents[0]['component'],'to':e['component']}
            if edge not in c['lineage'] and not case.get('lineage'):
                c['lineage'].append(edge)
                inferred+=1
    return c,inferred

def signals(c,lean,*,scalar_profile='v09'):
    """An alert always enters the workflow even with insufficient metric history."""
    from .data import validate
    validate({k:c[k] for k in ('metric','at','component') if k in c})
    m=c.get('metric',{})
    stats=profile(m)
    fired=[]
    if stats['breach']:fired.append('objective breached')
    if stats['flagged']:fired.append('robust deviation')
    info={'mode':'supplied signal','leads':[]}
    tele=c.get('telemetry')
    if tele is None and len(m.get('history',[]))>=192 and m.get('value') is not None:
        tele=dict(history=[[v] for v in m['history'][-512:]],samples=[[m['value']]],seconds=m.get('seconds',60))
    if tele is not None:
        from .engine09 import replay
        h=array(tele['history'],4096)
        samples=array(tele['samples'],512)
        sec=tele['seconds']
        require(type(sec) is int and 1<=sec<=31536000,'Invalid sample cadence')
        require(instant(tele.get('until',c['at']))<=instant(c['at']),'Future telemetry')
        require(192<=len(h) and samples,'Need 192 earlier rows and at least one current observation')
        profile_name=scalar_profile if len(h[0])==1 else 'v09'
        leads=list(replay(h,samples,seconds=sec,profile=profile_name,lean=lean))
        info=dict(mode=('Tracewise 1.6 CPU' if profile_name=='v16' else 'Tracewise 0.9 CPU'),history=len(h),samples=len(samples),seconds=sec,
                  leads=[{k:r[k] for k in ('index','scores','metric_candidates','verification')} for r in leads])
        if leads:fired.append('1.6 metric lead' if profile_name=='v16' else '0.9 metric lead')
    return fired,info

def lookup(r,history):
    """Rank closed, earlier incidents. These results never enter causal ranking."""
    hits=[]
    for h in array(history,256):
        if h.get('closed') is not True or instant(h['at'])>=instant(r['at']):continue
        key=text(h['id'],80)
        if key==r['id'] or not key or key.startswith('['):continue
        a=h.get('component')==r['component'] and r['component']!='Unresolved'
        b=h.get('family')==r['family'] and r['family']!='unknown'
        c=h.get('target')==r['target']
        score=0.4*a+0.4*b+0.2*c
        if score<.4:continue
        resolution=text(h.get('resolution',''),180)
        if not resolution or '[' in resolution:
            r['warnings'].append('Unsafe or incomplete historical note omitted.')
            continue
        hits.append((round(score,2),key,h['at'],resolution))
    r['related']=[]
    for i,(score,key,at,resolution) in enumerate(sorted(hits,reverse=True)[:3]):
        ref='H'+str(i+1)
        r['related'].append(dict(id=key,similarity=score,resolution=resolution,refs=[ref]))
        r['evidence'].append(dict(id=ref,at=at,source='Historical precedent',
             detail=key+' / '+resolution+' (context only)'))
    if history:
        r['trace'].insert(-1,dict(action='Look for closed precedents',
            reason='Compare component, mechanism and target. Past resolutions cannot establish cause.',
            refs=[x['refs'][0] for x in r['related']] or ['R001']))
        r['usage']['tool_calls']+=1

def _open(r):
    if r['verdict']=='insufficient_evidence':return 'impact'
    if r['conflict']:return 'conflict'
    if r['verdict']=='incident' and r['cause_status']!='confirmed':return 'origin'
    return 'verify'

def investigate(case,sources=Sources(),lean='auto'):
    """Each investigation accesses only explicit operator inputs.
    probes are read-only pages selected by a bounded, evidence-driven planner.
    """
    started=perf_counter()
    base=dict(case)
    probes=list(array(base.get('probes',[]),3))
    for q in probes:
        require(q.get('when') in ('impact','origin','conflict','verify','any') and set(q)<=(set(FIELDS)|{'when','schemas'}),
                'A probe must be an inline evidence page with a recognized purpose')
    # Begin at the signal. Look up the broader run on the next turn.
    later={k:base[k] for k in ('settings','operations','checks','batch','schemas') if base.get(k)}
    external=any((sources.db,sources.repo,sources.logs,sources.config))
    active={k:v for k,v in base.items() if k not in later}
    fired,signal=signals(base,lean)
    rounds=[];calls=0
    for i in range(5):
        c,inferred=normalize(active)
        snap,meta=acquire(c,sources if i else Sources())
        if inferred:
            meta['queries'].append(('Infer dependency edges',f'{inferred} edges from unique scoped blocking pointers.',1))
        r=triage.diagnose(snap,meta,fired,lean,planner=causal10)
        calls+=r['usage']['tool_calls']
        need=_open(r)
        if not i and (later or external):
            active.update(later)
            why={'impact':'Check the target against the run and output records.',
                 'origin':'Trace the unresolved failure through run evidence and deployed settings.',
                 'conflict':'Check competing signals against independent run observations.',
                 'verify':'Cross-check the provisional outcome against all supplied run sources.'}[need]
        else:
            q=next((p for k in (need,'any') for p in probes if p['when']==k),None)
            if q is None:break
            probes.remove(q)
            for k in (*FIELDS,'schemas'):
                if q.get(k):active[k]=list(active.get(k,[]))+list(q[k])
            why='Fetch the next scoped evidence page for '+need+'.'
        rounds.append((r,why))
    prefix=[]
    for i,(earlier,why) in enumerate(rounds,1):
        # A later page can reorder records. Preserve the original IDs in a separate namespace.
        ns=f'P{i}.'
        for e in earlier['evidence']:
            r['evidence'].append(dict(e,id=ns+e['id']))
        for step in earlier['trace'][:-1]:
            prefix.append(dict(step,action=f'Pass {i} / '+step['action'],refs=[ns+x for x in step['refs']]))
        prefix.append(dict(action=f'Pass {i} / {earlier["verdict"]} · {earlier["cause_status"]}',
            reason=why,refs=[ns+x for x in earlier['citations']]))
        r['warnings'].extend(earlier['warnings'])
    r.update(rounds=1+len(rounds),version='1.0.0',signal=signal)
    r['trace']=prefix+r['trace']
    r['usage']['tool_calls']=calls+int(signal['mode']!='supplied signal')
    if signal['mode']!='supplied signal':
        r['evidence'].append(dict(id='S1',source='CPU telemetry',at=r['at'],
             detail=f"Tracewise 0.9 evaluated {signal['samples']} readings after {signal['history']} prior observations. {len(signal['leads'])} candidate starts."))
        r['trace'].insert(0,dict(action='Score telemetry',reason='A metric lead opens a check. It cannot prove a breach.',refs=['S1']))
    # Correlate alerts from the same run and dependency path within the cutoff.
    scope=ancestors(snap['lineage'],snap['component'])
    r['alerts']=[r['id']]
    for a in array(base.get('alerts',[]),64):
        if (a.get('component') in scope and a.get('run_id')==snap['run_id'] and
            timedelta(0)<=instant(r['at'])-instant(a['at'])<=timedelta(hours=2)):
            ref='A'+str(len(r['alerts']))
            key=text(a['id'],80)
            if key in r['alerts']:continue
            r['alerts'].append(key)
            r['evidence'].append(dict(id=ref,at=a['at'],source='Related alert',detail=key+' / '+text(a['component'])))
            r['trace'].insert(-1,dict(action='Group related signal',reason='Same run, upstream scope and time window.',refs=[ref,'R001']))
    lookup(r,base.get('history',[]))
    assets=array(base.get('assets',[]),32)
    repair10.enrich(r,snap,assets)
    r['usage']['tool_calls']+=int(bool(assets))+int(bool(base.get('alerts')))
    r['evidence'].sort(key=lambda e:instant(e['at']))
    r['warnings']=list(dict.fromkeys(r['warnings']))
    r['safety']=['Read-only investigation','History cannot confirm a cause','Review only. No execution endpoint.']
    r['gate']=gate.check(r,lean)
    r['preview_verification']=preview10.check(r,lean)
    r['usage']['elapsed_ms']=round((perf_counter()-started)*1000,3)
    return r
