"""Temporal and business facts, planner routing and sandbox interpretation."""
from datetime import timedelta
from .data import number,require,instant,ancestors,clean,array,iso
from .agent10 import text
from .playbooks import BOOKS

def edge_filter(c):
    """Use the graph that was valid at the affected batch, before scope filtering."""
    when=instant(c.get('batch_at',c['at']))
    require(when<=instant(c['at']),'Batch is later than the observation cutoff')
    valid=[]
    for e in array(c.get('lineage',[]),512):
        lo=instant(e['valid_from']) if e.get('valid_from') else None
        hi=instant(e['valid_until']) if e.get('valid_until') else None
        if lo and hi:require(lo<hi,'Reversed dependency interval')
        if lo and when<lo or hi and when>=hi:continue
        valid.append({'from':e['from'],'to':e['to']})
    return dict(c,lineage=valid),len(c.get('lineage',[]))-len(valid),iso(when)

def choose(pages,need,r):
    """Prefer direct evidence that can discriminate between open hypotheses."""
    named={h.get('family') for h in r['hypotheses'] if h.get('family')}
    pointer=any('blocking' in msg or 'request identifier' in msg for msg in r['missing'])
    weights={'impact':{'checks':7,'operations':6,'events':4},
             'origin':{'operations':6,'schemas':4,'events':4,'settings':4,'lineage':3},
             'verify':{'checks':7,'settings':6,'schemas':6,'operations':4},
             'conflict':{'operations':7,'checks':6,'events':5}}[need]
    candidates=[]
    for i,p in enumerate(pages):
        if p['when'] not in (need,'any'):continue
        keys=[k for k in ('events','operations','lineage','settings','schemas','checks') if p.get(k)]
        if not keys:continue
        score=max(weights.get(k,1) for k in keys)+int(p['when']==need)
        if pointer and 'operations' in keys:score+=5
        if (('config' in named and 'settings' in keys) or ('quality' in named and 'checks' in keys)
             or ('schema' in named and 'schemas' in keys)):score+=4
        candidates.append((score,-i,p,keys))
    if not candidates:return None,''
    _,_,page,keys=max(candidates,key=lambda v:v[:2])
    reason={'impact':'Check whether the target failed','origin':'Locate the initiating operation',
            'conflict':'Resolve conflicting evidence','verify':'Check the current finding independently'}[need]
    return page,reason+' using '+', '.join(keys)+'.'

def annotate(r,key,title,detail,at,action):
    r['evidence'].append(dict(id=key,source=title,at=at,detail=detail))
    r['trace'].insert(-1,dict(action=action,reason=detail,refs=[key]))
    r['citations'].append(key)

def impact(r,c):
    info=c.get('business',{})
    require(isinstance(info,dict),'Expected declared business context')
    amount=info.get('affected_count')
    if amount is not None:require(type(amount)==int and 0<=amount<=10**9,'Invalid impact count')
    m=c.get('metric',{})
    age=info.get('delay_minutes',m.get('value') if m.get('unit')=='min' and m.get('max') is not None else None)
    limit=info.get('deadline_minutes',m.get('max') if m.get('unit')=='min' else None)
    for v in (age,limit):
        if v is not None:require(0<=number(v)<1e7,'Invalid SLA minutes')
    state='unknown' if None in (age,limit) else 'breached' if age>limit else 'within target'
    exposed=sorted({n['id'] for n in r['dependency']['nodes'] if n['role']=='downstream'})
    priority=r['severity']
    if r['verdict']=='incident' and state=='breached':
        priority='critical' if info.get('critical_service') is True and (exposed or amount) else 'high'
    message='SLA '+state
    if state!='unknown':message+=f' ({age} min against {limit} min)'
    message+='.'
    if amount is not None:message+=f' Operator reports {amount:,} affected records.'
    else:message+=' Affected volume is unknown.'
    message+=f' Potential downstream consumers: {len(exposed)}. Financial loss is unmeasured.'
    r['impact']=dict(summary=message,affected_count=amount,downstream=exposed,sla_status=state,
        deadline_minutes=limit,delay_minutes=age,priority=priority)
    r['severity']=priority
    r['severity_reason']=message
    r['approval']['impact']=message+(' Check '+', '.join(exposed)+'.' if exposed else '')
    annotate(r,'I11','Declared impact and valid dependencies',message,c['at'],'Assess business exposure')

def simulate(r,c,snap,lean):
    from .replay11 import replay
    r['replay']=None
    a=r['approval']
    if not c.get('replay'):return
    env=c['replay']
    require(isinstance(env,dict),'Expected scoped replay')
    at=instant(c['at'])
    valid=(env.get('run_id')==c['run_id'] and env.get('component') in ancestors(snap['lineage'],c['component'])
           and env.get('at') and timedelta(0)<=at-instant(env['at'])<=timedelta(hours=2))
    result=replay(env['spec'],lean=lean) if valid else dict(status='inconclusive',summary='A replay outside this run, dependency graph or time window was withheld.',best=None)
    r['replay']=result
    r['usage']['tool_calls']+=1
    stamp=env['at'] if valid else c['at']
    verified=result['status']=='verified'
    best=result.get('best')
    if verified:
        result['scope']=text(env['component'])
        r['contributors']=[d for d in result['contributions'] if d['loss']>0]
    caption=result['summary']
    annotate(r,'CF11','Isolated shipment replay',caption,stamp,'Recompute counterfactual outcomes')
    r['chain'].append(dict(text=caption,refs=['CF11']))
    # Truth about a model does not establish a causal edge to an arbitrary alert.
    # Only a witnessed setting tied to this exact stage can extend a proposed diff.
    eligible=(verified and best and best['passed'] and r['verdict']=='incident' and
              r['component']==env.get('component') and not r['conflict'] and not r['missing']
              and r['cause_status']=='confirmed' and r['family']=='config')
    if eligible:
        spec=env['spec']
        matched=[e for e in snap['events'] if e.get('_verified_setting') and e['component']==r['component']
                 and e.get('setting')=='batch_limit' and str(e.get('actual'))==str(spec['new']['cap'])
                 and str(e.get('expected'))==str(spec['old']['cap'])]
        eligible=bool('cap' in best['restore'] and len(matched)==1 and a.get('change') and
                      sum(bool(e.get('_verified_setting')) and e['component']==r['component'] and
                          e.get('kind')=='config' for e in snap['events'])==1)
    if not eligible:
        if a.get('change') or r['family']=='config':
            a['change']=None
            a['proposal']='Hold the change. Reconcile the applicable runtime setting with complete, in-scope replay evidence.'
            a['rollback']=['No modification proposed. Preserve the current version.']
            r['warnings'].append('No change preview is authorized by this replay.')
        return
    fix=' and '.join(best['restore'])
    a['change']['refs'].append('CF11')
    a['change']['rationale']+=' This diff covers the cap only. The sandbox checks the entire proposed plan.'
    a['proposal']+=(' Also restore the previous approved region allowlist.' if 'filter' in best['restore'] else '')
    a['proposal']+=f" Restoring {fix} on current input yields {best['count']} eligible records in simulation."
    a['validation'].insert(0,'Verify exact approved membership, ordering constraints and exclusions on a fresh dry run. Recheck downstream freshness.')
    a['risks'].append('Restoring an earlier filter can release held records if the approved scope has changed.')
    a['rollback'].insert(0,'Retain the existing cap and allowlist together for rollback. Stop publication if membership changes unexpectedly.')
