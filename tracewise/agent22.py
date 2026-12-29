"""Read-only investigation with a source path required for a named cause."""
from time import perf_counter
from . import agent19, gate, guard21
from .bridge import Sources
from .data import clean, instant, iso, require
from .inquiry import UNSAFE
from .playbooks import BOOKS
from .qwen14 import PRIVATE, fragment
from .retrieval19 import Catalog
from . import semantic22, verify22


def _witness(case, witness):
    row=guard21.evidence_projection(witness)
    row['at']=iso(instant(row['at']))
    row.update(component=clean(row['component']),source=clean(row['source']),detail=clean(row['detail'],480))
    for label in ('step','task','record_id'):
        if row.get(label) is not None:
            row[label]=clean(row[label],120)
    require(row['component'] and row['source'] and row['detail'] and
            instant(row['at'])<=instant(case['at']),'Incomplete or future source witness')
    return row


def _normalized(case, candidate):
    witnesses=[_witness(case,row) for row in candidate['witnesses']]
    require(witnesses and candidate['family'] in BOOKS and
            candidate['mode'] in ('ci_failed_step','pipeline_blocking_path','pipeline_direct'), 'Invalid source claim')
    return dict(candidate,alert_run=clean(case['run_id']),alert_id=clean(case.get('id','local')),alert_at=iso(instant(case['at'])),component=clean(candidate['component']),summary=clean(candidate['summary'],320),
                witnesses=witnesses)


def source_claims(case, catalog):
    from . import scope_ci22 as ci21, scope_pipeline22 as pipeline21
    candidates=[]
    reasons=[]
    diagnostics=[]
    readings=[]
    selected=catalog.by_run.get(case['run_id'],())
    ci_input=('job_id' in case or 'ci_step_windows' in case or any(row.purpose=='ci_log' for row in selected))
    has_blocking_trace=any(row.purpose=='trace' and any(key in row.event for key in
                           ('blocked_by','blocked_by_operation_id','blocked_span_id')) for row in selected)
    if ci_input and (case.get('pipeline_scope') or has_blocking_trace):
        assessors=(ci21.assess,pipeline21.assess)
    else:
        assessors=(ci21.assess,) if ci_input else (pipeline21.assess,)
    for assess in assessors:
        outcome=assess(case,catalog,readings)
        candidates.extend(_normalized(case,row) for row in outcome['candidates'])
        diagnostics.extend(_witness(case,row) for row in outcome.get('observed_diagnostics',[])[:3])
        reasons.extend(clean(row,240) for row in outcome['reasons'])
    if len(candidates)>1:
        reasons.insert(0,'Multiple supported failure paths remain. Find the first terminal attempt that blocked the target.')
    if not diagnostics:
        diagnostics = [_witness(case,r.path['witnesses'][0]) for r in readings[:3]]
    return candidates,list(dict.fromkeys(reasons)),diagnostics[:3],readings


def investigate(case,sources=Sources(),lean='auto',*,catalog=(),retrieval=True,reviewer=None,ask_next=True):
    started=perf_counter()
    case=dict(case)
    embedded=case.pop('source_records',None)
    if embedded is not None and retrieval:
        require(isinstance(embedded,list) and len(embedded)<=256 and
                not (catalog.by_run if isinstance(catalog,Catalog) else catalog),
                'Use one source snapshot, either embedded or external')
        catalog=Catalog(embedded)
    scoped=catalog if isinstance(catalog,Catalog) else Catalog(catalog)
    # CI console lines support attribution only through the step parser.
    # The impact tracker still consumes the recorded terminal job outcome.
    from .scope_ci22 import consistent
    # The legacy impact tracker does not know the nested attempt contract.
    # Limit its view before it can clear a different invocation or borrow impact.
    def in_scope(event,component):
        nested=case.get('pipeline_scope',{})
        if not isinstance(nested,dict):
            return False
        for key in ('attempt_id','trace_id','operation_id','span_id'):
            if component!=case['component'] and key in ('span_id','operation_id'):
                continue
            selected=nested.get(key,case.get(key))
            if selected is not None and key in nested and event.get(key)!=selected:
                return False
            if selected is not None and key in event and event[key]!=selected:
                return False
        for key in ('job_id','request_id'):
            if key in case and key in event and str(event[key])!=str(case[key]):
                return False
        return True
    for channel in ('events','logs','operations','traces','runs'):
        if channel in case:
            require(isinstance(case[channel],list) and all(isinstance(x,dict) for x in case[channel]),
                    'Expected a list of execution records')
            case[channel]=[x for x in case[channel] if in_scope(x,x.get('component',case['component']))]
    impact_catalog=Catalog(())
    impact_catalog.by_run={case['run_id']:tuple(row for row in scoped.by_run.get(case['run_id'],())
                                              if row.purpose!='ci_log' and (row.purpose=='control' or
                                                  consistent(row,case) and in_scope(row.event,row.component) and
                                                  (not case.get('pipeline_scope') or row.component==case['component'])))}
    base=agent19.investigate(case,sources,lean,catalog=impact_catalog,retrieval=retrieval,
                             reviewer=None,withdraw=False,ask_next=False)
    candidates,reasons,diagnostics,readings=source_claims(case,scoped) if retrieval else ([],[],[],[])
    allowed=not base['clear_refs'] and not base['conflict']
    blocked=any(d.get('role') in ('failed_target','failed_blocker') for d in diagnostics)
    verified_incident=bool(allowed and (base['impact_refs'] or candidates or readings or blocked))
    options=semantic22.propose(candidates,readings) if verified_incident else []
    votes,tokens=semantic22.evaluate(options,reviewer) if ask_next and reviewer is not None else ([],0)
    selected=verify22.choose(options, verified_incident)
    winner=next((option for option in options if option['id']==selected),None)
    candidate=_normalized(case,winner['path']) if winner else None
    if base['conflict']:
        reasons.insert(0,'Legacy attribution signals disagree. Confirm the cause from the scoped diagnostic.')
    if options and not candidate:
        reasons.insert(0,'The scoped errors support an open investigation. Review the competing explanations.')
    # The stable tracker supplies impact, clearances and context. Its ranker is
    # not used for attribution, previews or setting changes in this profile.
    for key in ('diagnosis14','diagnosis15','attribution_verification','hybrid_verification','policy_verification',
                'replay','review_lead','proposal_verification','least_privilege','change_verification'):
        base.pop(key,None)
    base.update(run_id=clean(case['run_id']),release='2.2.0',version='2.2.0',diagnosis_profile='competing-hypotheses',planner=[],withdrawals=[])
    witnesses=[]
    observations=[]
    causal=base['causal20']=dict(mechanism=None,mode=None,boundary=None,scope=None,witnesses=witnesses,
                                observations=observations,reasons=reasons,
                                paths_found=len(options),coverage='operator-selected captures')
    impact=list(base['impact_refs'])
    clear=list(base['clear_refs'])
    # BLOCKED is a native operation state. The older impact reader treats
    # it as informational. Preserve a proven failure path even when its
    # last producer error is outside the supported mechanism vocabulary.
    located_role=diagnostics[0].get('role') if diagnostics else None
    if (not impact and not clear and not base['conflict'] and not candidate and
            located_role in ('failed_target','failed_blocker')):
        impact=['I21']
        base['evidence'].append(dict(id='I21',source='Operation outcome',at=base['at'],
                                     detail=guard21.location_text(diagnostics[0])))
    cited_refs=list(dict.fromkeys(impact+clear)) or [base['citations'][0]]
    if candidate:
        for number,source in enumerate(candidate['witnesses'],1):
            ref=f'X20-{number}'
            witnesses.append(dict(source,ref=ref))
            base['evidence'].append(dict(id=ref,at=source['at'],source='Initiating evidence' if number==1 else 'Path evidence',detail=guard21.render(source)))
        path=[row['ref'] for row in witnesses]
        root=path[0]
        causal.update(mechanism=candidate['mechanism'],mode=candidate['mode'],
                      boundary=candidate.get('boundary'),scope=candidate.get('scope'))
        if not impact:
            impact=[next((row['ref'] for row in reversed(witnesses) if row.get('role')!='comparison'),root)]
        cited_refs=list(dict.fromkeys(path+impact+cited_refs))
        family,component=candidate['family'],candidate['component']
        domain=BOOKS[family].title
        cause=candidate['summary']
        status='likely'
        missing=[]
        hypothesis=dict(name=domain+' · '+component,family=family,component=component,
                        status='supported',reason='The selected mechanism is supported by scoped evidence and cleared the decision margin.',refs=path)
    else:
        component,family='Unresolved','unknown'
        root=None
        domain='Cleared signal' if clear else 'Origin unresolved'
        cause=('The selected attempt finished successfully.' if clear else
               'The selected operation was blocked by a recorded failure. Its mechanism remains unresolved.' if impact and located_role=='failed_blocker' else
               'The selected operation failed. Its mechanism remains unresolved.' if impact and located_role=='failed_target' else
               'The target reported an incident. The source records leave the initiating operation unresolved.' if impact else
               'A terminal outcome or a verified failure path is still missing.')
        status='unresolved'
        missing=[] if clear else (reasons[:5] or ['Collect the failed operation and its matching attempt or CI step outcome.'])
        hypothesis=dict(name='Initiating operation',status='refuted' if clear else 'open',reason=cause,refs=cited_refs)
    verdict='incident' if impact else 'false_alarm' if clear else 'insufficient_evidence'
    base.update(family=family,component=component,domain=domain,summary=f'{domain} · {component}' if candidate else domain,
                cause=cause,cause_status=status,confidence='medium' if candidate or clear else 'low',verdict=verdict,
                citations=cited_refs,impact_refs=impact,clear_refs=clear,witness_refs=[root] if root else [],
                hypotheses=[hypothesis],chain=[dict(text=cause,refs=cited_refs)],missing=missing)
    approved=base['approval']
    approved.update(change=None,proposal=('Review the cited initiating operation and verify a successful replay.' if candidate else
        'Record the successful attempt and monitor the next comparison.' if clear else 'Hold changes and collect the missing operation evidence.'),
        risks=['A guessed remediation may hide the initiating fault.'],
        validation=['Compare a successful attempt under the same workflow or data contract.'],
        rollback=['Preserve the original source records and deployment.'])
    base['trace']=[dict(action='Observe target signal',reason='Read the alert and its scoped terminal outcome.',refs=impact or clear or cited_refs)]
    if witnesses:
        base['trace'].append(dict(action='Bind initiating observation',reason=cause,refs=[row['ref'] for row in witnesses]))
    elif not clear:
        for number,source in enumerate(diagnostics,1):
            ref=f'D20-{number}'
            observations.append(dict(source,ref=ref))
            base['evidence'].append(dict(id=ref,at=source['at'],source='Scoped diagnostic',detail=guard21.render(source)))
        if observations:
            ids=[row['ref'] for row in observations]
            located=observations[0].get('role') in ('failed_blocker','failed_target')
            if located:
                base['trace'].append(dict(action='Locate failed operation',reason='Read the failed operation from the selected execution. The exact mechanism remains open.',refs=ids[:1]))
            base['chain'].append(dict(text='Concrete messages from the scoped operations are available for review.',refs=ids))
            base['trace'].append(dict(action='Read scoped diagnostics',reason='Review the source records from this run.',refs=ids))
        base['trace'].append(dict(action='Request scoped evidence',reason=missing[0],refs=cited_refs))
    # Retain evidence for every alternative and display its status in the desk.
    # Only the selected hypothesis contributes primary cause citations.
    records=[]
    for option in options:
        path=option['path']
        source=_witness(case,path['witnesses'][0])
        chosen=option['id']==selected
        ref=root if chosen else ('H22-'+option['id'])
        if not chosen:
            base['evidence'].append(dict(id=ref,at=source['at'],source='Hypothesis evidence',
                                         detail=guard21.render(source)))
        record=dict(id=option['id'],mechanism=option['name'],family=path['family'],
                    score=option['score'],admissible=option['admissible'],refs=[ref],
                    native=option['native'],model_votes=votes.count(option['id']))
        records.append(record)
        if not chosen:
            base['hypotheses'].append(dict(name=option['name'].replace('_',' '),status='open',
                family=path['family'],component=path['component'],refs=[ref],
                reason=f"Evidence score {option['score']}. Model selections {record['model_votes']}/2." if votes else
                f"Evidence score {option['score']}."))
    if reviewer is not None and options and ask_next and not votes:
        base['semantic22_model']=dict(status='unavailable',gpu_layers=0,total_tokens=tokens,calls=0,decisions=[])
        base['trace'].append(dict(action='Use the available source analysis',
            reason='The model comparison did not complete. Apply the evidence policy to the native interpretations.',
            refs=list(dict.fromkeys(ref for option in records for ref in option['refs']))))
    if votes:
        spec=reviewer.spec
        base['semantic22_model']=dict(model=spec['repo'],revision=spec['rev'],sha256=spec['files'][0][2],
                                     gpu_layers=0,calls=len(votes),total_tokens=tokens,decisions=votes)
        base['usage'].update(qwen_calls=len(votes),tokens=tokens,model=spec['repo'])
        base['trace'].append(dict(action='Compare evidence-backed hypotheses',
            reason='Qwen compared the cited diagnostics in two orders. The evidence policy evaluated the resulting scores.',
            refs=list(dict.fromkeys(ref for option in records for ref in option['refs']))))
    base['retrieval19']['next_read']=None
    base['semantic22']=dict(selected=selected,hypotheses=records)
    base['trace'].append(dict(action='Stop for human review',reason='The investigation has no permission to execute changes.',refs=cited_refs))
    base['evidence'].sort(key=lambda row:instant(row['at']))
    receipt=base['retrieval19']['source_receipt']
    if receipt:
        for row in receipt['records']:
            row['cited_in_diagnosis']=bool(set(row['report_refs']) & set(cited_refs))
    base['usage']['source_path_records']=len(witnesses)
    base['usage']['observed_step_diagnostics']=len(observations)
    base['gate']=gate.check(base,lean)
    evidence=guard21.check(base,[candidate] if candidate else [],lean,
                          diagnostics=diagnostics if not candidate and not clear else ())
    require(not options or base['verdict']=='incident','Missing outcome for ranked hypotheses')
    approval=base['approval']
    decision=verify22.verify(records,selected,incident=base['verdict']=='incident',lean=lean,
                read_only=not approval['applied'] and not approval['executable'] and approval['change'] is None)
    evidence.update(ranking=decision,formal=evidence['formal'] and decision['formal'])
    base['evidence_verification']=evidence
    base['usage']['elapsed_ms']=round((perf_counter()-started)*1000,3)
    return base
