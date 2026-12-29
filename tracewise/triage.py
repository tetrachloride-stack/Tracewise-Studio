"""Evidence-led diagnosis for compiled and externally supplied signals."""
from collections import defaultdict,deque
from time import perf_counter
from .data import ancestors,clean,instant,require,profile
from .playbooks import BOOKS,classify,typed_family
from .recovery08 import reconcile,known
from .bridge import acquire,Sources
from .contracts import apply_contracts
from .inquiry import UNSAFE
from . import gate,verify,decision

def uniq(items):return list(dict.fromkeys(items))

def graph(case,origin,names,links,topology):
    target=case['component']
    edges=[(e['from'],e['to']) for e in case['lineage']]
    up=ancestors(case['lineage'],target)
    outward=defaultdict(set)
    for a,b in edges:outward[a].add(b)
    q=deque([origin or target]);down=set(q)
    while q:
        for b in outward[q.popleft()]:
            if b not in down:down.add(b);q.append(b)
    nodes=set(up)|down
    path=up.get(origin,[])
    def role(k):
        if k==origin:return 'root'
        if k==target:return 'target'
        if k in path:return 'path'
        return 'upstream' if k in up else 'downstream'
    result=dict(nodes=[dict(id=names[n],role=role(n)) for n in sorted(nodes)],edges=[])
    for a,b in edges:
        if a not in nodes or b not in nodes:continue
        r=links.get((a,b))
        result['edges'].append({'from':names[a],'to':names[b],
          'role':'observed' if r else 'potential' if a in down else 'dependency',
          'refs':[topology]+(r or [])})
    return result,sorted(names[k] for k in down-{origin,target})

def diagnose(snapshot,meta,fired,lean='required',certificate=None,*,planner=None):
    t0=perf_counter()
    case=apply_contracts(snapshot)
    at=case['at'];target=case['component']
    path=ancestors(case['lineage'],target)
    all_nodes=sorted(set(path)|{x[k] for x in case['lineage'] for k in ('from','to')})
    names={x:clean(x) for x in all_nodes}
    if any(UNSAFE.search(x) or '[masked]' in names[x] for x in names) or len(set(names.values()))!=len(names):
        names={x:f'Stage {i+1}' for i,x in enumerate(all_nodes)}
    evidence=[];trace=[];hyp=[];missing=list(meta['gaps']);warnings=list(meta['warnings'])
    def fact(source,text,time=at):
        ref=f'R{len(evidence)+1:03}'
        evidence.append(dict(id=ref,source=source,detail=text,at=time))
        return ref
    def step(action,reason,refs):
        trace.append(dict(action=action,reason=reason,refs=uniq(refs)))
    metric=profile(case.get('metric',{}))
    description=(', '.join(fired) or 'External signal')
    lead=fact('Observe',f"{names[target]} · {description}. {metric['name']} = {metric['value']} {metric['unit']}.")
    step('Open a scoped investigation','Check the matching attempt and its preceding two hours.',[lead])
    for action,detail,n in meta['queries']:
        step(action,'Read the pinned source for this run.',[fact(action,detail)])
    routes=fact('Lineage',' | '.join(names[e['from']]+' → '+names[e['to']] for e in case['lineage']) or 'No dependencies declared.')
    step('Trace propagation','Only ancestors can explain this target. Other downstream nodes represent potential impact.',[routes])
    byref={};bytrace=defaultdict(list);when={}
    for e in case['events']:
        parts=[names[e['component']],clean(e.get('kind','info'))]
        for k in ('status','service','operation','trace_id','span_id','blocked_by','blocked_span_id',
                  'operation_id','lifecycle_id','attempt_id','retry_of','setting','expected','actual',
                  'sqlstate','error_code','grpc_status','exception_type','detail','reason','message'):
            if k in e:
                s=clean(e[k],180)
                if UNSAFE.search(s):s='[untrusted text omitted]';warnings.append('Instruction-like data withheld.')
                parts.append(k.replace('_',' ')+' '+s)
        if e.get('onset_at') and hasattr(planner,'tracks_time'):
            parts.append('onset '+clean(e['onset_at']))
        if e.get('retrieved15') and hasattr(planner,'tracks_time'):
            parts.append('channel '+clean(e['retrieved15']))
        ref=fact('Execution record',' · '.join(parts),e['at'])
        byref[ref]=e;when[ref]=instant(e['at'])
        if known(e.get('trace_id')):bytrace[e['trace_id']].append(ref)
    step('Read execution history',f'{len(byref)} matching observations. Check outcomes before proposing a cause.',list(byref) or [lead])
    bad,good,pending,recovery=reconcile(byref,when,target,lean)
    for m in recovery['matches']:
        step('Check recovery','A later success matches the earlier observation by '+m['basis']+'.',
             [m['failure']]+m['via']+[m['success']])
    uncertain=set(recovery['unresolved'])
    if uncertain:
        missing.append('Verify a matching check, operation identity or explicit retry before closing the failure.')
        step('Keep recovery open',missing[-1],recovery['unresolved']+[
            r for r in good if byref[r]['component']==target])
    # An unmatched later pass never cancels a failure. When the only failure
    # with uncertain recovery is from a previous hour, request a fresh check
    # instead of repeatedly announcing a current-hour breach.
    stale={r for r in uncertain if (instant(at)-when[r]).total_seconds()>=3600}
    target_bad=[r for r in bad if byref[r]['component']==target and r not in stale]
    target_good=[r for r in good if byref[r]['component']==target]
    impact=list(target_bad);positive=list(target_good)
    if metric['breach']:
        impact.append(fact('Objective',f"Value {metric['value']} violates declared bounds [{metric['minimum']}, {metric['maximum']}]."))
    if 'batch' in case:
        batch=case['batch']
        if batch['complete'] and batch.get('expected') is not None and batch.get('actual') is not None:
            if batch.get('manifest') is not None:require(set(batch['expected'])<=set(batch['manifest']),'Batch scope exceeds manifest')
            check=verify.check(batch['expected'],batch['actual'],mode=lean)
            ref=fact('Key reconciliation',f"Missing {check['missing']}, extra {check['unexpected']}, repeated {check['duplicates']}.",batch['at'])
            if check['computed']:(positive if check['status']=='match' else impact).append(ref)
            step('Test batch membership','Compare closed batches by key and multiplicity.',[ref])
        else:missing.append('Obtain the closed batch with its intended reporting scope.')
    # Follow explicit blocking pointers only. Never infer a pointer from free text.
    edges={(e['from'],e['to']) for e in case['lineage']}
    links={};conflict=False;broken=False;leaf=None
    latest=max((when[k] for k in target_bad),default=None)
    if latest and any(when[k]==latest for k in target_good):
        conflict=True
        missing.append('Resolve simultaneous pass and fail records for this target.')
    def blocked(record):
        return 'blocked_by' in record or 'blocked_span_id' in record
    current_failures=[k for k in target_bad if when[k]==latest]
    terminals=[k for k in current_failures if blocked(byref[k])]
    internal=[]
    roots=set()
    for terminal in terminals:
        current=terminal;seen=set()
        while blocked(byref[current]):
            event=byref[current]
            key=event.get('blocked_by',event.get('trace_id'))
            span=event.get('blocked_span_id')
            options=[r for r in bytrace.get(key,()) if r!=current and
                     ((byref[r]['component'],event['component']) in edges or
                      (byref[r]['component']==event['component'] and
                       ((known(key) and known(event.get('trace_id')) and key!=event['trace_id']) or
                        (known(span) and known(event.get('span_id')) and span!=event['span_id'])))) and
                     (span is None or (known(span) and byref[r].get('span_id')==span))]
            step('Resolve blocking operation',f'Found {len(options)} direct predecessors. Check failure and ordering.',[current]+options)
            if len(options)!=1 or options[0] in seen or len(seen)>=12:
                broken=True;break
            prev=options[0]
            edge=(byref[prev]['component'],byref[current]['component'])
            if prev not in bad or prev in stale or when[prev]>when[current]:
                broken=True;break
            if edge[0]==edge[1]:
                if when[prev]>=when[current]:
                    broken=True;break
                internal.append((edge[0],prev,current))
            else:
                links[edge]=uniq(links.get(edge,[])+[prev,current])
            seen.add(current);current=prev
        if broken:break
        roots.add(current)
    if len(roots)>1 or (terminals and any(typed_family(byref[r]) for r in current_failures if r not in terminals)):
        conflict=True
    elif len(roots)==1 and not broken:
        leaf=next(iter(roots))
    if broken:missing.append('Request a unique earlier blocking record on the declared dependency edge.')
    named=defaultdict(list)
    for r in bad:
        if r in stale:continue
        e=byref[r];unit=e['component']
        fam=planner.family(e) if planner else classify(e)
        if not fam or blocked(e):continue
        named[unit,fam].append(r)
    # No generic execution trace can transform timing alone into proof.
    ranked={}
    for pair,refs in named.items():
        unit,fam=pair
        if broken or conflict:continue
        if leaf:
            # A causal pointer authorizes only its own endpoint. Do not
            # borrow a typed witness from another event with the same family.
            if leaf in refs:
                ranked[pair]=(4,[leaf])
            elif unit==byref[leaf]['component']:
                origin=byref[leaf]
                if fam=='config' and known(origin.get('setting')):
                    matched=[r for r in refs if byref[r].get('setting')==origin['setting'] and when[r]<=when[leaf]]
                    if len(matched)==1:ranked[pair]=(4,matched+[leaf])
                if not classify(origin) and pair not in ranked:
                    matched=[r for r in refs if when[r]<=when[leaf]
                             and any(known(origin.get(k)) and byref[r].get(k)==origin[k]
                                     for k in ('attempt_id','operation_id'))
                             and not any(origin.get(k) and byref[r].get(k) and origin[k]!=byref[r][k]
                                         for k in ('attempt_id','operation_id','operation','lifecycle_id','trace_id'))]
                    if matched:ranked[pair]=(3,matched+[leaf])
        elif impact:
            valid=[r for r in refs if latest is None or when[r]<=latest]
            if unit==target:
                if valid:ranked[pair]=(3,valid)
            else:
                # A shared trace plus topology supports a hypothesis, never proof.
                correlated=[r for r in valid if any(
                    known(byref[t].get('trace_id')) and byref[r].get('trace_id')==byref[t]['trace_id']
                    for t in current_failures)]
                if correlated:ranked[pair]=(2,correlated)
                elif valid:ranked[pair]=(1,valid)
    if planner and impact:
        if hasattr(planner,'bind'):planner.bind(names,bad,stale)
        ranked,conflict=planner.compare(ranked,named,byref,when,current_failures,latest,
            target,path,leaf,broken,conflict,step,missing,routes)
    top=max((i for i,refs in ranked.values()),default=0)
    choices=[k for k,(i,refs) in ranked.items() if i==top]
    conflict=conflict or len(choices)>1
    picked=choices[0] if len(choices)==1 and not conflict else None
    # A success only clears a current, scoped observation. Silence never clears.
    recent=[k for k in positive if k not in when or (instant(at)-when[k]).total_seconds()<3600]
    clears=recent if not impact and not pending and not missing and not conflict and not uncertain else []
    unit,family=picked or (None,'unknown')
    selected=ranked[picked][1] if picked else []
    direct=bool(picked and top>=3 and any(
        typed_family(byref[r])==family
        for r in selected))
    verified=decision.check(bool(impact),bool(clears),len(choices) if not conflict else 2,direct,mode=lean)
    verdict=verified['verdict']
    outcomes=impact or clears or recovery['unresolved'] or [lead]
    hyp.append(dict(name='The target was affected',status='observed' if impact else 'refuted' if clears else 'open',
        reason='Check an active failure, a closed output discrepancy or an explicit objective.',refs=outcomes))
    for (n,fam),refs in named.items():
        status='supported' if (n,fam)==picked else 'refuted' if clears or leaf and not broken and not conflict else 'open'
        hyp.append(dict(name=BOOKS[fam].title+' · '+names[n],family=fam,component=names[n],status=status,
            reason=BOOKS[fam].seek,refs=uniq((selected if status=='supported' else refs)+[routes])))
        step('Evaluate '+BOOKS[fam].title,BOOKS[fam].seek,refs+[routes])
    dependency,reach=graph(case,unit,names,links,routes)
    chain=[]
    def claim(s,ids):chain.append(dict(text=s,refs=uniq(ids)))
    if picked:
        book=BOOKS[family]
        event=byref[selected[0]]
        location=names[unit]
        status=clean(event.get('status',''))
        detail=clean(event.get('detail',event.get('message',event.get('reason',''))),145)
        if event.get('setting') and event.get('expected') is not None:
            detail=f"{clean(event['setting'])} expected {clean(event['expected'])}, observed {clean(event.get('actual'))}."
        label=book.title
        cause=f"{label} at {location}"+(f' ({status})' if status else '')+'.'
        if detail and '[untrusted' not in detail:cause+=' '+detail
        claim(cause,selected+[routes])
        if unit!=target and (not links or (planner and top<3)):
            association='a shared request identity and timing' if top==2 else 'timing'
            claim(f'This upstream path is plausible from {association}. A blocking link is missing.',[routes]+selected+outcomes)
            missing.append('Correlate the upstream request with the target attempt.')
        if not direct:missing.append(book.seek)
        proposal=location+' · '+book.proposal
        if event.get('setting') and event.get('expected') is not None:
            proposal+=f" Review {clean(event['setting'])} against {clean(event['expected'])}."
        risk,validation,rollback=book.risk,book.validate,book.rollback
    else:
        label='Cleared signal' if clears else 'Origin unresolved'
        cause=('The current target check passed. The statistical signal alone is insufficient to establish a breach.' if clears else
               'Target impact is confirmed. The record does not establish one initiating mechanism.' if impact else
               'The observed change lacks a conclusive target check.')
        if not clears:
            missing.append('Resolve competing observations.' if conflict else 'Retrieve the first failed operation and its request identifiers or a complete target check.')
        proposal='Retain the existing policy and watch the next run.' if clears else 'Hold changes and request the missing evidence.'
        risk='An unverified change may hide the initiating failure.'
        validation='Compare the next complete run with the active contract.'
        rollback='No modification proposed. Preserve the original snapshot.'
        claim(cause,outcomes)
    for local,earlier,later in reversed(internal):
        claim(f"An earlier operation blocked another at {names[local]}.",[earlier,later])
    for (parent,child),refs in reversed(links.items()):
        claim(f'{names[parent]} blocked {names[child]} in this run.',refs+[routes])
    claim('Observed signal at '+names[target]+'.',[lead]+outcomes)
    cited=uniq([lead,routes]+outcomes+[k for item in chain for k in item['refs']])
    if missing:step('Request further evidence',missing[0],cited)
    step('Stop for human review','The investigation has no permission to execute changes.',cited)
    approval=dict(status='Proposed only · awaiting human review',executable=False,applied=False,choices=list(gate.CHOICES),
        proposal=proposal,risks=[risk],validation=[validation],rollback=[rollback],
        impact='Potential downstream exposure through '+', '.join(reach) if reach else 'No additional downstream consumers identified in the supplied graph.')
    severity=('high' if metric['breach'] or len(reach)>=2 or target_bad else 'medium') if impact else 'low' if clears else 'unknown'
    why=('Target failure observed. ' if target_bad else '')+('Declared objective breached. ' if metric['breach'] else '')
    why+=f'{len(reach)} additional consumers could be exposed. Business loss is unmeasured.'
    report=dict(id=clean(case.get('id','local')),at=at,target=names[target],component=names[unit] if unit else 'Unresolved',
        family=family,domain=label,summary=label+' · '+names[unit] if unit else label,verdict=verdict,
        severity=severity,severity_reason=why,confidence='high' if direct else 'medium' if picked or clears else 'low',
        cause=cause,cause_status=verified['cause_status'],policy_verification=verified,
        dependency=dependency,chain=chain,evidence=sorted(evidence,key=lambda x:instant(x['at'])),
        triggers=list(fired),warnings=uniq(warnings),trace=trace,hypotheses=hyp,citations=cited,
        impact_refs=impact,clear_refs=clears,witness_refs=selected if direct else [],conflict=conflict,
        missing=uniq(missing),approval=approval,group=clean(case.get('id','local')),
        recovery=recovery,monitor=certificate,usage=dict(model='off',tokens=0,external_services=[],
            tool_calls=2+sum(n for k,s,n in meta['queries'])+len(links)+int('batch' in case)))
    # A review lead is explicitly separate from the verified diagnosis. With a
    # broken pointer, never turn a coincident failure into a confirmed origin.
    report['review_lead']=None
    if impact and not picked and not conflict and len(named)==1:
        (candidate,kind),evidence_ids=next(iter(named.items()))
        usable=[r for r in evidence_ids if latest is None or when[r]<=latest]
        if usable:
            report['review_lead']=dict(component=names[candidate],family=kind,refs=usable+[routes],
                status='unverified',next_check=BOOKS[kind].seek)
    report['gate']=gate.check(report,lean)
    report['usage']['elapsed_ms']=round(1000*(perf_counter()-t0),4)
    return report

def investigate(case,sources=Sources(),lean='required'):
    return diagnose(*acquire(case,sources),[],lean)
