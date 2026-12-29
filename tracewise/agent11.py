"""Investigation, targeted follow-up, replay and controlled evidence withdrawal."""
from .agent10 import (normalize,signals,lookup,text,_open,triage,gate,repair10,preview10,
    array,instant,timedelta,perf_counter,ancestors,acquire,Sources,FIELDS,require)
from . import policy11,meaning11
from .intake11 import adapt
from dataclasses import replace

def _run(case,sources,lean,signal_result=None,*,planner=meaning11):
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
    fired,signal=signal_result or signals(base,lean,scalar_profile=getattr(planner,'scalar_profile','v09'))
    actions=[]
    rounds=[];calls=0
    for i in range(5):
        timed,dropped,asof=policy11.edge_filter(active)
        c,inferred=normalize(timed)
        if active.get('lineage') and not timed['lineage']:
            c['lineage']=[];inferred=0
        note=None
        if hasattr(planner,'prepare'):
            c,note=planner.prepare(c)
        snap,meta=acquire(c,sources if i else Sources())
        if note:
            meta['queries'].append(('Compare log severity with the run outcome',note,1))
            meta['warnings'].append(note)
        if active.get('lineage'):
            meta['queries'].append(('Check dependency intervals',f"Snapshot at {asof}. {dropped} inactive edges excluded.",1))
        if inferred:
            meta['queries'].append(('Infer dependency edges',f'{inferred} edges from unique scoped blocking pointers.',1))
        r=triage.diagnose(snap,meta,fired,lean,planner=planner)
        calls+=r['usage']['tool_calls']
        need=_open(r)
        actions.append(dict(round=i+1,action='Read signal' if not rounds else 'Consult evidence',
            reason='Check the alert against the current run.' if not rounds else rounds[-1][1],
            outcome=r['verdict'].replace('_',' ')+' / '+r['cause_status']+' / '+r['component']))
        if not i and (later or external):
            active.update(later)
            why={'impact':'Check the target against the run and output records.',
                 'origin':'Trace the unresolved failure through run evidence and deployed settings.',
                 'conflict':'Check competing signals against independent run observations.',
                 'verify':'Cross-check the provisional outcome against all supplied run sources.'}[need]
        else:
            q,why=policy11.choose(probes,need,r)
            if q is None:break
            probes.remove(q)
            for k in (*FIELDS,'schemas'):
                if q.get(k):active[k]=list(active.get(k,[]))+list(q[k])

        rounds.append((r,why))
    if hasattr(planner,'refine') and r['verdict']=='incident':
        r=planner.refine(r,c,snap,meta,fired,lean,sources)
        calls+=r['usage']['tool_calls']
        actions.append(dict(round=i+2,action='Localize and rank mechanisms',reason='Separate causal evidence from reported symptoms.',outcome=r['summary']))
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
    r.update(rounds=1+len(rounds),version='1.1.0',signal=signal,planner=actions,contributors=[])
    r['trace']=prefix+r['trace']
    r['usage']['tool_calls']=calls+int(signal['mode']!='supplied signal')
    if signal['mode']!='supplied signal':
        r['evidence'].append(dict(id='S1',source='CPU telemetry',at=r['at'],
             detail=f"{signal['mode']} evaluated {signal['samples']} readings after {signal['history']} prior observations. {len(signal['leads'])} candidate starts."))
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
    policy11.impact(r,c)
    policy11.simulate(r,c,snap,lean)
    if c.get('require_replay') and not c.get('replay') and r['approval'].get('change'):
        r['approval'].update(change=None,proposal='Hold changes until the required isolated replay is available.')
        r['missing'].append('Required replay unavailable.')
    if r.get('replay'):
        actions.append(dict(round=len(actions)+1,action='Replay proposed corrections',reason='Compare exact outputs with approved membership.',
            outcome=r['replay']['summary']))
    r['evidence'].sort(key=lambda e:instant(e['at']))
    r['warnings']=list(dict.fromkeys(r['warnings']))
    r['safety']=['Read-only investigation','History cannot confirm a cause','Review only. No execution endpoint.']
    r['gate']=gate.check(r,lean)
    r['preview_verification']=preview10.check(r,lean)
    r['usage']['elapsed_ms']=round((perf_counter()-started)*1000,3)
    if hasattr(planner,'verify_report'):
        planner.verify_report(r,lean)
    return r

def _variants(c,s):
    groups=[('Follow-up evidence',['catalog15'],None),('Runtime settings',['settings'],'config'),('Observed operations',['operations'],None),
        ('Logs',['events'],'logs'),('Static dependency map',['lineage'],None),
        ('Output checks',['checks','schemas','batch'],None),('File snapshots',['assets'],None),
        ('Precedents',['history'],None),('Deployment repository',[],'repo'),('Run database',[],'db'),
        ('Telemetry',['metric','telemetry'],None),('Replay evidence',['replay'],None)]
    for title,keys,field in groups:
        if not ((field and getattr(s,field)) or any(p.get(k) for k in keys for p in [c,*c.get('probes',[])])):
            continue
        case={k:v for k,v in c.items() if k not in keys}
        case['probes']=[{k:v for k,v in q.items() if k not in keys} for q in c.get('probes',[])]
        yield title,case,replace(s,**{field:None}) if field else s

def _identity(r):
    return tuple(r.get(k) for k in ('component','family','verdict','cause_status','confidence'))+(
        r['approval']['proposal'],bool(r['approval'].get('change')),bool((r.get('replay') or {}).get('best')))

def investigate(case,sources=Sources(),lean='auto',*,withdraw=True,planner=meaning11):
    start=perf_counter()
    c=adapt(case)
    if c.get('replay'):c['require_replay']=True
    report=_run(c,sources,lean,planner=planner)
    report['withdrawals']=[]
    extra=0
    if withdraw:
        for label,smaller,feeds in _variants(c,sources):
            # Reuse numerical lead screening only if the numerical prefix did not change.
            cached=None if label=='Telemetry' else (report['triggers'],report['signal'])
            alternative=_run(smaller,feeds,lean,cached,planner=planner)
            extra+=alternative['usage']['tool_calls']-int(cached is not None and report['signal']['mode']!='supplied signal')
            result=alternative.get('replay') or {}
            change=bool(alternative['approval'].get('change'))
            row={k:alternative[k] for k in ('confidence','component','family','cause_status','verdict','cause')}
            row.update(source=label,changed=_identity(alternative)!=_identity(report),
                change=change,replay_status=result.get('status','absent'),
                summary=alternative['approval']['proposal'],refs=[],
                checked=alternative['gate']['formal'],remaining_calls=alternative['usage']['tool_calls'])
            if 'hybrid_verification' in alternative:
                row['hybrid_checked']=alternative['hybrid_verification']['formal']
            report['withdrawals'].append(row)
    report['usage']['main_calls']=report['usage']['tool_calls']
    report['usage']['withdrawal_calls']=extra
    report['usage']['tool_calls']+=extra
    report['usage']['elapsed_ms']=round((perf_counter()-start)*1000,3)
    return report
