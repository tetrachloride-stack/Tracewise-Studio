"""Read-only investigation with a source path required for a named cause."""
from . import agent19, gate, guard20
from .bridge import Sources
from .data import clean, instant, iso, require
from .inquiry import UNSAFE
from .playbooks import BOOKS
from .qwen14 import PRIVATE, fragment
from .retrieval19 import Catalog


def _witness(case, witness):
    row=guard20.evidence_projection(witness)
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
            candidate['mode'] in ('ci_failed_step','pipeline_blocking_path'), 'Invalid source claim')
    return dict(candidate,component=clean(candidate['component']),summary=clean(candidate['summary'],320),
                witnesses=witnesses)


def source_claims(case, catalog):
    from . import ci20, pipeline20
    candidates=[]
    reasons=[]
    diagnostics=[]
    selected=catalog.by_run.get(case['run_id'],())
    ci_input=('job_id' in case or 'ci_step_windows' in case or any(row.purpose=='ci_log' for row in selected))
    has_blocking_trace=any(row.purpose=='trace' and any(key in row.event for key in
                           ('blocked_by','blocked_by_operation_id','blocked_span_id')) for row in selected)
    if ci_input and (case.get('pipeline_scope') or has_blocking_trace):
        assessors=(ci20.assess,pipeline20.assess)
    else:
        assessors=(ci20.assess,) if ci_input else (pipeline20.assess,)
    for assess in assessors:
        outcome=assess(case,catalog)
        candidates.extend(_normalized(case,row) for row in outcome['candidates'])
        diagnostics.extend(_witness(case,row) for row in outcome.get('observed_diagnostics',[])[:3])
        reasons.extend(clean(row,240) for row in outcome['reasons'])
    if len(candidates)>1:
        reasons.insert(0,'Multiple supported failure paths remain. Find the first terminal attempt that blocked the target.')
    return candidates,list(dict.fromkeys(reasons)),diagnostics


def _model_note(report, candidate, reviewer, enabled):
    if not reviewer or not enabled or report['verdict']=='false_alarm':
        return None, None
    spec=reviewer.spec
    fixed=dict(model=spec['repo'],revision=spec['rev'],sha256=spec['files'][0][2],
               gpu_layers=0,decision_effect=False,refs=[],calls=0,total_tokens=0,
               suggestion='No advisory review was available.',status='skipped')
    if not candidate:
        relevant={row['ref'] for row in report['causal20']['observations']}
        observed=[row for row in report['evidence'] if row['id'] in relevant]
        available=(observed+agent19.useful_rows(report))[:12]
        if not available:
            return fixed,None
        try:
            choice=reviewer.next_read(available)
        except (ValueError,RuntimeError):
            return fixed,None
        if choice is None:
            return fixed,None
        purpose=choice['purpose']
        tokens=choice['total_tokens']
        fixed.update(calls=1,total_tokens=tokens)
        if purpose is None:
            fixed.update(status='advisory-stop',suggestion='The model asked for no additional read.')
            return fixed,None
        refs=choice['refs']
        require(purpose in agent19.PURPOSES and refs and set(refs)<={row['id'] for row in available},
                'Invalid Qwen follow-up citation')
        request=dict(purpose=purpose,title=agent19.PURPOSE_TITLE[purpose],what=agent19.PURPOSE_REQUEST[purpose],
                     refs=refs,method='local Qwen',tokens=tokens)
        fixed.update(refs=refs,suggestion=request['what'],status='follow-up')
        return fixed,request
    rows=report['causal20']['witnesses']
    excerpts=[]
    refs=[]
    for row in rows[:4]:
        snippet=fragment(row['detail'])[:132]
        if snippet and not PRIVATE.search(snippet) and not UNSAFE.search(snippet):
            excerpts.append(snippet)
            refs.append(row['ref'])
    if excerpts:
        try:
            result=reviewer.choose(excerpts)
        except (ValueError,RuntimeError):
            return fixed,None
        index=result['index']
        require(type(index) is int and 0<=index<len(refs),'Model review citation is outside its inputs')
        agrees=(refs[index]==rows[0]['ref'] and result['family']==candidate['family'] and result['role']=='cause')
        fixed.update(refs=[refs[index]],calls=1,total_tokens=result['total_tokens'],status='advisory',
                     family=result['family'],role=result['role'],agrees=agrees,
                     suggestion=('The model selected the initiating observation as a cause.' if agrees else
                                 'Review the cited source path. The model selected a different interpretation.'))
    return fixed,None


def investigate(case,sources=Sources(),lean='auto',*,catalog=(),retrieval=True,reviewer=None,ask_next=True):
    scoped=catalog if isinstance(catalog,Catalog) else Catalog(catalog)
    # CI console lines support attribution only through the step parser.
    # The impact tracker still consumes the recorded terminal job outcome.
    impact_catalog=Catalog(())
    impact_catalog.by_run={case['run_id']:tuple(row for row in scoped.by_run.get(case['run_id'],())
                                              if row.purpose!='ci_log')}
    base=agent19.investigate(case,sources,lean,catalog=impact_catalog,retrieval=retrieval,
                             reviewer=None,withdraw=False,ask_next=False)
    candidates,reasons,diagnostics=source_claims(case,scoped) if retrieval else ([],[],[])
    candidate=candidates[0] if len(candidates)==1 and not base['clear_refs'] and not base['conflict'] else None
    # The stable tracker supplies impact, clearances and context. Its ranker is
    # not used for attribution, previews or setting changes in this profile.
    for key in ('diagnosis14','diagnosis15','attribution_verification','hybrid_verification','policy_verification',
                'replay','review_lead','proposal_verification','least_privilege','change_verification'):
        base.pop(key,None)
    base.update(release='2.0.0',version='2.0.0',diagnosis_profile='verified-source-path',planner=[],withdrawals=[])
    witnesses=[]
    observations=[]
    causal=base['causal20']=dict(mechanism=None,mode=None,boundary=None,scope=None,witnesses=witnesses,
                                observations=observations,reasons=reasons,
                                paths_found=len(candidates),coverage='operator-selected captures')
    impact=list(base['impact_refs'])
    clear=list(base['clear_refs'])
    cited_refs=list(dict.fromkeys(impact+clear)) or [base['citations'][0]]
    if candidate:
        for number,source in enumerate(candidate['witnesses'],1):
            ref=f'X20-{number}'
            witnesses.append(dict(source,ref=ref))
            base['evidence'].append(dict(id=ref,at=source['at'],source='Initiating evidence' if number==1 else 'Path evidence',detail=guard20.render(source)))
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
                        status='supported',reason='The initiating observation is scoped to the recorded failure path.',refs=path)
    else:
        component,family='Unresolved','unknown'
        root=None
        domain='Cleared signal' if clear else 'Origin unresolved'
        cause=('The selected attempt finished successfully.' if clear else
               'The measured objective was breached. The source records leave the initiating operation unresolved.' if impact else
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
            base['evidence'].append(dict(id=ref,at=source['at'],source='Observed step diagnostic',detail=guard20.render(source)))
        if observations:
            ids=[row['ref'] for row in observations]
            base['chain'].append(dict(text='Concrete messages from the failed step are available for review.',refs=ids))
            base['trace'].append(dict(action='Read scoped diagnostics',reason='Review the lines from the failed operation.',refs=ids))
        base['trace'].append(dict(action='Request scoped evidence',reason=missing[0],refs=cited_refs))
    model,request=_model_note(base,candidate,reviewer,ask_next)
    if model:
        base['qwen']=model
        base['usage'].update(qwen_calls=model['calls'],tokens=model['total_tokens'],model=model['model'])
        if model['status'] in ('follow-up','advisory-stop'):
            base['usage'].update(next_read_tokens=model['total_tokens'],next_read_calls=model['calls'])
        if model['refs']:
            base['trace'].append(dict(action='Read Qwen advisory',reason=model['suggestion'],refs=model['refs']))
    if request:
        base['missing'].append(request['what'])
    base['retrieval19']['next_read']=request
    base['trace'].append(dict(action='Stop for human review',reason='The investigation has no permission to execute changes.',refs=cited_refs))
    base['evidence'].sort(key=lambda row:instant(row['at']))
    receipt=base['retrieval19']['source_receipt']
    if receipt:
        for row in receipt['records']:
            row['cited_in_diagnosis']=bool(set(row['report_refs']) & set(cited_refs))
    base['usage']['source_path_records']=len(witnesses)
    base['usage']['observed_step_diagnostics']=len(observations)
    base['gate']=gate.check(base,lean)
    base['evidence_verification']=guard20.check(base,candidates,lean,
                                              diagnostics=diagnostics if not candidate and not clear else ())
    return base
