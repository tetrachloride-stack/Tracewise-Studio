"""Evidence-first, closed-action investigation for a single normalized snapshot."""
from datetime import timedelta
from collections import Counter
from time import perf_counter
from .data import validate, profile, ancestors, clean, instant, iso
from .model import Planner
from .inquiry import activity,compare_logs,correlate,render_graph,retrieve
from .decision import check as policy_check
from .policy import ACTIONS, package
from .verify import check
from .contracts import apply_contracts

DIRECT={'schema','quality','permission_denied','config','rate_limited','sql_error','unavailable','timeout'}
KINDS=DIRECT|{'failed','success','warning','late','info','deploy'}
HTTP={'401':'permission_denied','403':'permission_denied','408':'timeout','429':'rate_limited',
      '502':'unavailable','503':'unavailable','504':'timeout'}
def kind_of(e):
    key=e.get('kind','info').lower()
    if key in DIRECT: return key
    status=str(e.get('status','')).strip()
    if status in HTTP: return HTTP[status]
    if key in ('failure','error','fatal') or (status.isdecimal() and len(status)==3 and status[0] in '45'):
        return 'failed'
    return key if key in KINDS else 'other'

def unique(values): return list(dict.fromkeys(values))
def fmt(x): return 'unknown' if x is None else f'{x:,.4f}'.rstrip('0').rstrip('.')
def label(kind): return kind.replace('_',' ').capitalize()

def investigate(case,lean='auto',model='off',strict=False,transport=None,window_minutes=120,attribution_hold=False):
    """No fixture or truth tables are accessed here. Only snapshot read tools are offered."""
    start=perf_counter()
    case=validate(apply_contracts(case))
    if not 1<=window_minutes<=10080: raise ValueError('Invalid observation window')
    planner=Planner(model,strict,transport)
    at=instant(case['at']); cutoff=at-timedelta(minutes=window_minutes)
    target=case['component']; graph=case.get('lineage',[])
    paths=ancestors(graph,target)
    nodes=sorted(set(paths)|{e[k] for e in graph for k in ('from','to')}|
                 {e['component'] for e in case.get('events',[])})
    names={name:clean(name) for name in nodes}
    for i,k in enumerate(nodes):
        if '[masked]' in names[k] or not names[k]: names[k]=f'Component {i+1}'
    def name(node): return names.get(node,'Unlinked component')
    if len(set(names.values()))!=len(names):
        names={n:f'Node {i+1}: '+names[n] for i,n in enumerate(nodes)}
    metric=profile(case.get('metric',{}))
    evidence=[]; trace=[]; checks=[]; leads=[]; notes=[]; missing=[]; facts={}
    def add(source,detail,when=None):
        rid=f'E{len(evidence)+1:02d}'
        evidence.append(dict(id=rid,source=source,at=iso(when or at),detail=detail))
        return rid
    def step(action,reason,refs):
        trace.append(dict(action=action,reason=reason,refs=unique(refs)))
    def hyp(title,status,reason,refs):
        checks.append(dict(name=title,status=status,reason=reason,refs=unique(refs)))
    def candidate(code,node,refs,when,explanation):
        leads.append(dict(code=code,node=node,refs=unique(refs),when=when,explanation=explanation))
    alert=add('Signal',f"{name(target)} / {metric['name']} = {fmt(metric['value'])} {metric['unit']}".strip())
    facts['signal']={'has_metric':metric['value'] is not None,'batch_available':case.get('batch') is not None}
    step('Open signal','Set the alert time as the cut-off. Later observations cannot explain this signal.',[alert])
    routes=add('Dependencies',f"{len(paths)-1} upstream components can reach {name(target)}. Observation window starts {iso(cutoff)}.")
    step('Trace dependencies','Follow incoming dependency edges. Exclude siblings and unrelated services.',[routes])
    base_ref=scope_ref=None
    stage_finding=None
    anomalies=[]; events=[]; ignored=0
    batch=case.get('batch')
    verification=dict(backend='not applicable',status='unknown',missing=0,unexpected=0,duplicates=0,
                      computed=False,formal=False,lean_version=None)
    allowed=['profile','events']+(['reconcile'] if batch is not None else [])
    calls=1
    # A planner may choose which source to query first, but cannot suppress counterevidence.
    while allowed:
        default='reconcile' if 'reconcile' in allowed else allowed[0]
        decision=planner.pick('next_read',allowed,facts) if len(allowed)>1 else None
        chosen=decision['choice'] if decision else default
        allowed.remove(chosen); calls+=1
        origin='Gemma selected this read. ' if decision else ''
        if chosen=='profile':
            n=metric['sample_size']; low=metric['lower']; high=metric['upper']
            msg=(f"{n} earlier comparable runs. Median {fmt(metric['baseline'])}, reference band {fmt(low)} to {fmt(high)}."
                 if low is not None else f'{n} earlier runs. At least eight are needed for a reference band.')
            if metric['breach'] is not None:
                msg+=f" Contract bounds [{fmt(metric['minimum'])}, {fmt(metric['maximum'])}]."
            base_ref=add('Baseline',msg)
            facts['profile']=dict(outside_band=metric['flagged'],contract_breach=metric['breach'],samples=n)
            step('Compare previous runs',origin+'Use the median and median absolute deviation of comparable history. A deviation alone cannot establish an incident.',[alert,base_ref])
            hyp('Metric outside its reference band',{True:'supported',False:'refuted',None:'open'}[metric['flagged']],msg,[alert,base_ref])
        elif chosen=='reconcile':
            node=batch['component']
            # A mismatch on an upstream input does not, by itself, establish
            # a breach at its consumer. One-hop tables require a count alert.
            count_alert=metric["unit"].lower() in ("rows","records","shipments","ids","count")
            bound_to_target=(node==target or (node in paths and len(paths[node])==2
                             and count_alert and metric["value"] is not None))
            ok=bound_to_target and batch['complete']
            if node in paths and not bound_to_target:
                missing.append("Obtain the output batch or a directly linked count measurement at the alerted target.")
            expected=batch.get('expected'); actual=batch.get('actual')
            manifest=batch.get('manifest')
            subset=manifest is None or expected is None or set(expected)<=set(manifest)
            aligned=not case.get('run_id') or batch.get('run_id')==case['run_id']
            ok=ok and subset and aligned
            verification=check(expected if ok else None,actual if ok else None,mode=lean)
            v=verification
            status=v['status']
            if node not in paths: missing.append('Show how the batch relates to the alerted component.')
            if not aligned: missing.append('Provide the batch for the alerted run.')
            if not subset: missing.append('Resolve the inconsistency between the expected scope and manifest.')
            if not batch['complete']: missing.append('Wait for the batch close marker or grace deadline before comparing keys.')
            if expected is None: missing.append('Retrieve the reporting contract and expected IDs effective for this run.')
            if actual is None: missing.append('Retrieve the complete set of published keys.')
            counts=lambda x: 'unavailable' if x is None else str(len(x))
            bdetail=(f"{name(node)}. Manifest {counts(manifest)}, in scope {counts(expected)}, observed rows {counts(actual)}. "
                     + ('Closed.' if batch['complete'] else 'Still open.'))
            bref=add('Batch snapshot',bdetail)
            statement=(f"Found {v['missing']} missing, {v['unexpected']} unexpected and {v['duplicates']} duplicate entries."
                       if v['computed'] else 'Cannot compare keys until scope, linkage and completeness are established.')
            scope_ref=add('Key comparison',statement)
            facts['keys']={k:v[k] for k in ('status','computed','missing','unexpected','duplicates')}
            step('Reconcile individual keys',origin+'Compare the complete expected scope with the observed multiset. Equal totals can hide duplicates.',[bref,scope_ref])
            hyp('Scope or multiplicity violation',{'match':'refuted','mismatch':'supported','unknown':'open'}[status],statement,[bref,scope_ref])
            if status=='mismatch':
                candidate('reconciliation',node,[bref,scope_ref],at,statement)
                # Drill down only when a final ID discrepancy is known. Ordered
                # stages must preserve the declared scope and form a direct path.
                stages=batch.get('stages',[])
                if stages:
                    chain_nodes=[s['component'] for s in stages]+[node]
                    edges={(x['from'],x['to']) for x in graph}
                    valid=(all(s['complete'] for s in stages) and
                           len(set(chain_nodes))==len(chain_nodes) and
                           all(edge in edges for edge in zip(chain_nodes,chain_nodes[1:])))
                    if valid:
                        calls+=1
                        target_counts=Counter(expected)
                        issue=Counter(actual)
                        discrepant={k for k in target_counts.keys() | issue.keys() if target_counts[k]!=issue[k]}
                        srefs=[]; first=None
                        for s in stages+[{'component':node,'keys':actual}]:
                            got=Counter(s['keys'])
                            count=sum(got[k]!=target_counts[k] for k in discrepant)
                            sid=add('Stage keys',f"{name(s['component'])} has {count} of {len(discrepant)} final keys with a scope or frequency discrepancy.")
                            srefs.append(sid)
                            if count and first is None: first=name(s['component'])
                        stage_finding=(f"The earliest supplied stage with a discrepancy on an affected key is {first}.",srefs)
                        step('Locate the first key divergence','Compare affected IDs along the supplied key-preserving path. This step uses Python and cannot explain why the divergence occurred.',srefs)
                    else: missing.append('Supply a complete ordered stage path linked to the batch.')
        else:
            statuses=[]; refs=[]
            for e in sorted(case.get('events',[]),key=lambda z:instant(z['at'])):
                when=instant(e['at']); node=e['component']; kind=kind_of(e)
                if (not cutoff<=when<=at or node not in paths or
                    case.get('run_id') and e.get('run_id')!=case['run_id']):
                    ignored+=1; continue
                desc=f"{name(node)} / {label(kind)}"
                if 'status' in e: desc+=f" / {clean(e['status'])}"
                if 'expected' in e and 'actual' in e:
                    desc+=f". Required {clean(e['expected'])}. Observed {clean(e['actual'])}."
                # Bounded local interpretation on failed operations only.
                if e.get('detail'): desc+=' | '+clean(e['detail'],220)
                rid=add('Event',desc,when); refs.append(rid)
                events.append((node,kind,when,rid,e))
                statuses.append(dict(id=rid,kind=kind,hops=len(paths[node])-1))
                if kind in ('warning','late','other'): anomalies.append(rid)
                if kind=='deploy':
                    hyp('A deployment caused the signal','open','A release marker alone does not establish an incompatible change.',[rid])
            facts['events']=statuses[-24:]
            selection=add('Event scope',f'{len(events)} in-scope records. Excluded {ignored} records outside the time, run or dependency scope.')
            step('Read event history',origin+'Use structured observations in event-time order. Ticket and log text cannot request actions.',[routes,selection]+refs)
    # Each blocking ID causes a new read of the supplied operation index.
    lookups=retrieve(case,paths,events,at,cutoff,add,step,name,kind_of)
    calls+=len(lookups)
    active,ties,success=activity(events,hyp,missing)
    symptoms=[(n,t,r) for n,k,t,r,e in active if k=='failed']
    terminal=[r for n,t,r in symptoms if n==target]
    linked,links,pointed=correlate(events,active,target,graph,add,step,missing)
    target_good=[r for n,k,t,r,e in success if n==target]
    passed=[r for n,k,t,r,e in events if n==target and e.get('_passed') is True]
    mismatch=verification['status']=='mismatch'
    count_unit=metric['unit'].lower() in ('rows','records','shipments','ids','count')
    # A supplied batch is the declared scope of the alert. Support the
    # one-hop reporting table as well as a check on the published table itself.
    exact_output=(verification['status']=='match' and
                  (batch['component']==target or len(paths[batch['component']])==2 and count_unit)
                  and (metric['value'] is None or count_unit and metric['value']==len(batch['actual'])))
    if exact_output:
        step('Check outcome scope','A closed batch meets the active ID and multiplicity contract.',[scope_ref,bref])
    trace_facts=[]
    for node,kind,when,rid,e in active:
        source='structured'
        if kind=='failed':
            if pointed and rid!=linked: continue
            kind,source=compare_logs((node,kind,when,rid,e),model,planner,step)
            if not kind:
                if node==target and not pointed and not e.get("setting"):
                    nearby=[x for x in events if x[0]==target and x[1]=="warning" and
                            x[4].get("run_id")==e.get("run_id") and x[4].get("detail")
                            and 0<=(when-x[2]).total_seconds()<=60 and
                            (not x[4].get("operation") or x[4].get("operation")==e.get("operation"))]
                    if len(nearby)==1:
                        guess,_=compare_logs(nearby[0],model,planner,step)
                        if guess:
                            hyp(label(guess)+" near the failed attempt","open",
                                "A nearby warning is a lead. The service did not link it to the failed operation.",[rid,nearby[0][3]])
                            missing.append("Get the operation identifier connecting the warning to this failure.")
                continue
        if kind not in DIRECT: continue
        if source=='structured' and kind in ('schema','quality','config') and (
                e.get('expected') is None or e.get('actual') is None or e['expected']==e['actual']):
            hyp(label(kind)+' mismatch','open','Need distinct required and observed values.',[rid])
            missing.append('Obtain both the required and observed values for the reported change.'); continue
        after=[r for n,t,r in symptoms if n in paths[node] and t>=when]
        if node!=target and terminal and not after and rid!=linked:
            hyp(label(kind)+' initiated the failure','refuted','This event occurred after the target failure.',[rid]+terminal); continue
        if node!=target and exact_output and not terminal and not metric['breach']:
            hyp(label(kind)+' affected published membership','refuted','The monitored closed output reconciles.',[rid,scope_ref]); continue
        if node!=target and not after and not metric['flagged'] and not metric['breach'] and not mismatch:
            hyp(label(kind)+' affected the target','open','Missing evidence of a downstream effect.',[rid,routes])
            if not target_good: missing.append('Obtain a correlated target failure or objective violation.')
            continue
        line=f"{ACTIONS[kind][0]} at {name(node)}."
        if 'expected' in e and 'actual' in e:
            line+=f" Required {clean(e['expected'])}, observed {clean(e['actual'])}."
        if source=='model': line=f'The log reader suggests {label(kind).lower()} at {name(node)}. Confirm against the source operation.'
        candidate(kind,node,unique([rid]+after[:1]+(links if rid==linked else [])),when,line)
        leads[-1].update(source=source,linked=rid==linked,direct=node==target and source=='structured')
        trace_facts.append({'event':rid,'mechanism':kind,'source':source,'blocked_target':rid==linked})
    facts['operation_links']=trace_facts[:24]
    measured=[r for r in leads if r.get('direct')]
    impact_refs=unique(terminal+[r['refs'][0] for r in measured]+
                      ([base_ref,alert] if metric['breach'] else [])+([bref,scope_ref] if mismatch else []))
    groups={}
    for item in sorted(leads,key=lambda x:x['when']):
        key=(item['code'],item['node'])
        if key not in groups: groups[key]=item
        else:
            old=groups[key]
            if item.get('linked'): groups[key]=item
            groups[key]['refs']=unique(item['refs']+old['refs'])
    options=list(groups.values())
    roots=[v for v in options if v['code']!='reconciliation']
    if pointed:
        roots=[v for v in roots if v.get('linked')]
    elif mismatch:
        # An independent timeout does not explain missing keys.
        roots=[v for v in roots if v.get('direct')]
    if ties and not impact_refs: roots=[]
    if not roots and not pointed and mismatch:
        roots=[r for r in options if r['code']=='reconciliation']
    if not roots and not pointed and metric['breach'] is True:
        roots=[dict(code='objective',node=target,refs=[alert,base_ref],when=at,
                    explanation='The declared service limit was exceeded. The initiating cause is unconfirmed.')]
    if attribution_hold:
        roots=[]
        missing.append('Complete the outstanding evidence checks before assigning an initiating cause.')
    for entry in options+[r for r in roots if r not in options]:
        entry['link']=add('Dependency path',' -> '.join(map(name,paths[entry['node']])))
        hyp(label(entry['code'])+' at '+name(entry['node']),
            'supported' if len(roots)==1 and entry in roots else 'open',
            entry['explanation'] if entry in roots else 'This candidate lacks a matching link to the observed failure.',
            entry['refs']+[entry['link']])
    if len(options)>1 or pointed:
        step('Test competing causes','Compare scope, order and blocking operations. A dependency alone cannot establish causation.',
             unique(links+[x['refs'][0] for x in options]+[routes]))
    details={'candidates':{'H'+str(i):{'kind':r['code'],'refs':unique(r['refs'][:4]+[r['link']]),
              'required':[r['refs'][0],r['link']]} for i,r in enumerate(roots[:10])},**facts}
    review=None
    if roots:
        review=planner.pick('review',[*details['candidates'],'abstain'],details,[e['id'] for e in evidence])

    # A confirmed occurrence survives contradictory explanations. Unknown,
    # healthy and breached are mutually exclusive in the verified policy.
    selected=roots[0] if len(roots)==1 else None
    inferred=bool(selected and selected.get('source')=='structured' and not ties and
                  (metric['flagged'] or any(x[0] in paths[selected['node']] for x in symptoms)))
    if not impact_refs and inferred:
        impact_refs=unique(selected['refs']+[base_ref,selected['link']])
    healthy_keys=exact_output or (verification['status']=='match' and batch['component']==target and metric['flagged'] is False)
    # Terminal success can clear an execution alert without a historical
    # baseline. A measured anomaly or an incomplete quality check stays open.
    execution_only=(metric["value"] is None and metric["minimum"] is None and metric["maximum"] is None)
    scoped_success=bool(case.get("run_id") and target_good and
                        (execution_only or metric["breach"] is False))
    healthy=(metric['flagged'] is False and bool(target_good or passed)) or (
              bool(passed or scoped_success) and metric['flagged'] is not True)
    if passed and metric["breach"] is False and metric["flagged"] is True:
        healthy=True
        step("Distinguish history from the contract",
             "The metric is unusual, but the declared limits and a complete target check both passed. Continue monitoring the change.",
             [alert,base_ref]+passed)
    positives=[t for n,k,t,r,e in events if n==target and (r in target_good or r in passed)]
    residual=list(anomalies)
    if positives and case.get("run_id"):
        superseded=[r for n,k,t,r,e in events if n==target and k=="warning"
                    and t<max(positives) and (not e.get("_incomplete") or any(
                        p in passed and pt>t and pos.get("_property")==e.get("_property")
                        for pn,pk,pt,p,pos in events))]
        if superseded:
            residual=[r for r in anomalies if r not in superseded]
            step("Check warning chronology","A later positive check covers the same target and run. Earlier notices remain in the timeline.",
                 superseded+target_good+passed)
    cleared=bool((healthy_keys or healthy) and not (symptoms or residual or missing or ties or impact_refs or roots))
    witnessed=bool(selected and (selected.get('linked') or selected.get('direct')) and selected.get('source')=='structured')
    causes=sum(r['code'] not in ('objective','reconciliation','quality') for r in roots) if len(roots)<=1 else len(roots)
    policy_result=policy_check(bool(impact_refs),cleared,causes,witnessed,mode=lean)
    verdict=policy_result['verdict']; cause_status=policy_result['cause_status']
    focus=target; correlated=False; code='unknown'; confidence='low'
    severity='high' if terminal or mismatch else 'medium' if verdict=='incident' else 'unknown'
    refs=[alert]+impact_refs+links+lookups+ties; chain=[]
    cause='A failure is confirmed. The initiating operation remains unresolved.' if impact_refs else 'The available records do not identify a single failure mechanism.'
    if selected and verdict=='incident':
        r=selected; focus=r['node']; code=r['code']; correlated=r.get('linked',False)
        confidence='high' if cause_status=='confirmed' or code=='reconciliation' else 'medium'
        if code=='objective' or r.get('source')=='model': confidence='low'
        cause=r['explanation']
        refs+=r['refs']+[r['link']]
        chain.append({'text':cause,'refs':r['refs']})
        if focus!=target:
            if correlated:
                observed={ref:name(n) for n,k,t,ref,e in events}
                for i in reversed(range(0,len(links),3)):
                    effect,blocker,record=links[i:i+3]
                    chain.append(dict(text=f"{observed[blocker]} blocked {observed[effect]}.",
                                      refs=[blocker,effect,record]))
            else:
                chain.append(dict(text='Timing and the dependency path support this hypothesis. The triggering operation is unverified.',
                                  refs=[r['link']]))
            if not correlated: missing.append('Confirm this candidate using the failing request or a matching operation trace.')
        if code=='reconciliation':
            if stage_finding:
                chain.insert(0,dict(text=stage_finding[0],refs=stage_finding[1]))
                refs+=stage_finding[1]
                missing.append('Inspect the first divergent stage and its versioned transformation before assigning a cause.')
            else: missing.append('Identify the first stage where the affected keys diverge.')
        if cause_status=='likely' and correlated:
            missing.append('Check the original failed operation for a structured status or measured deadline before confirming the mechanism.')
        if code in ('objective','quality'): missing.append('Identify the change that caused the measured breach.')
        if review and review['choice']=='abstain':
            notes.append('Gemma withheld support. Request independent review.'); confidence='low'
    elif len(roots)>1:
        cause=('The incident is confirmed. ' if impact_refs else '')+'Multiple causes remain plausible. Timing alone cannot distinguish them.'
        missing.append('Obtain request correlations linking the first failing operation to the downstream symptom.')
        for r in roots: refs+=r['refs']+[r['link']]
    elif impact_refs:
        if not missing: missing.append('Retrieve the first failed operation for this attempt, including the failed input and error category.')
    elif verdict=='false_alarm':
        severity='low'
        if healthy_keys:
            code='expected'; confidence='high'
            refs+=[bref,scope_ref,base_ref]; cause='All expected IDs are present exactly once. The output agrees with the supplied scope.'
        else:
            code='normal'; confidence='medium'
            refs+=[base_ref]+target_good+passed
            cause='The latest target check passed. No active violation of the monitored property was found.'
    if verdict=='insufficient_evidence':
        refs+=[base_ref]+[r for n,t,r in symptoms]+anomalies
        if scope_ref: refs+=[bref,scope_ref]
        if not missing: missing.append('Retrieve the matching job status, input snapshot and upstream trace for this alert window.')
    incident_status={'incident':'confirmed','false_alarm':'cleared','insufficient_evidence':'unknown'}[verdict]
    if not chain: chain.append(dict(text=cause,refs=unique(refs)))
    if metric['flagged'] or metric['breach']: refs.append(base_ref)
    chain.append(dict(text=f"The signal was observed at {name(target)}.",refs=[alert]))
    step('Assess competing explanations','Separate observed impact from confidence in the initiating cause.',refs)
    if review: step('Review model recommendation','Gemma recommendation '+review['choice']+'. Independent evidence rules control the verdict.',review['refs'])
    if missing: step('Request further evidence',missing[0],unique(refs))
    step('Stop at human review','No changes are permitted. An engineer must evaluate this package.',[])
    usage=planner.usage
    usage.update(tool_calls=calls,elapsed_ms=round(1000*(perf_counter()-start),2),external_services=[],
                 read_tools=['lineage']+[x['action'] for x in trace if x['action'] in
                 ('Read event history','Compare previous runs','Reconcile individual keys','Read blocking operation','Locate the first key divergence')])
    title,domain,*_=ACTIONS[code]
    if code=='unknown' and impact_refs: title='Incident confirmed, cause unresolved'
    if verdict=='incident' and code!='reconciliation' and mismatch:
        refs+=[bref,scope_ref]
        notes.append('A separate key mismatch is present. Its connection to the failure has not been established.')
    event_nodes={event[3]:event[0] for event in events}
    hops={(event_nodes[links[i+1]],event_nodes[links[i]]) for i in range(0,len(links)-2,3)} if correlated else set()
    decision_graph=render_graph(paths,graph,target,focus,unique(refs),options,events,names,alert,routes,trace,hops)
    report=dict(graph=decision_graph,incident_status=incident_status,cause_status=cause_status,
        policy_verification=policy_result,impact_refs=impact_refs,id=clean(case.get('id','local'),80),title=clean(case.get('title','Data alert')),at=iso(at),target=name(target),
        verdict=verdict,severity=severity,confidence=confidence,summary=title,domain=domain,cause=cause,cause_code=code,
        component=name(focus),citations=unique(refs),chain=chain,missing=unique(missing+notes),hypotheses=checks,
        evidence=sorted(evidence,key=lambda e:e['at']),trace=trace,
        lineage=[{'from':name(e['from']),'to':name(e['to'])} for e in graph if e['to'] in paths],
        metric=metric,verification=verification,usage=usage,model_audit=planner.audit,
        approval=package(code,name(focus),name(target)))
    if impact_refs and code=='unknown':
        report['approval']['impact']='A failure is confirmed at '+name(target)+'. Its origin and downstream reach remain unresolved.'
    validate_refs(report)
    return report

def validate_refs(report):
    ids={e['id'] for e in report['evidence']}
    lists=[report['citations']]+[x['refs'] for key in ('chain','trace','hypotheses','model_audit') for x in report[key]]
    lists.append(report.get('impact_refs',[]))
    lists.extend(x['refs'] for k in ('nodes','edges','queries') for x in report['graph'][k])
    if (not report['citations'] or len(ids)!=len(report['evidence']) or any(not set(refs)<=ids for refs in lists)
        or any(not x['refs'] for x in report['chain'])): raise ValueError('Evidence integrity failure')
