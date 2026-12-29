"""Investigate a supplied alert through bounded read-only evidence queries."""
from hashlib import sha256
from time import perf_counter
import json

from . import agent22, causal_policy24, outcome23
from . import pipeline20 as pipeline
from .data import clean, iso, profile, require
from .retrieval19 import _safe
from .semantic22 import diagnostic_excerpt, diagnostic_unsafe, excerpt
from .sources23 import BundleSource

MAX_HOPS = 8
REMEDIATION_ONLY = {'iam_change','iam_prior_policy','iam_prior_success','schema_contract'}


def valid_display(value, size):
    if not isinstance(value,str):
        return ''
    return _safe(value,size)


def _fact(item):
    if item.review is None:
        return None
    r=item.record
    return dict(id=r.id,at=iso(r.recorded),observed_at=iso(r.observed),
                run_id=r.run,component=r.component,attempt_id=r.event.get('attempt_id'),
                operation_id=r.event.get('operation_id'),kind=item.review['kind'],fields=item.review['fields'])


def _diagnostic_text(item):
    r = item.record
    body = r.event.get('detail') or r.event.get('message') or r.message or r.event.get('reason')
    return diagnostic_excerpt(body, 300) if isinstance(body, str) else ''


def _source(item):
    r=item.record
    snippets = []
    for field in ('operation','status','kind','error_code','sqlstate','http_status','exception_type'):
        value=r.event.get(field)
        if type(value) in (str,int) and (text:=excerpt(str(value),90)):
            snippets.append(text)
    if text := _diagnostic_text(item):
        snippets.append(text)
    if item.review:
        # Only reviewed, finite-type fields are available in the structured recommendation.
        names={'iam_denial':('permission','resource'),'iam_change':('repo','path','revision'),
               'schema_mismatch':('dataset','column','expected_type','actual_type'),
               'workflow_failure':('job_id','operation','state')}
        for k in names.get(item.review['kind'],()):
            if (value:=valid_display(item.review['fields'].get(k),150)):
                snippets.append(f'{k.replace("_"," ")} {value}')
    unsafe = any(isinstance(v,str) and (diagnostic_unsafe(v) or '<|' in v or '|>' in v)
                 for v in (r.message,r.event.get('message'),r.event.get('detail')))
    if unsafe:
        snippets.append('Untrusted instruction-like text was withheld.')
    return dict(id=r.id,source=valid_display(r.source,220) or 'Captured execution record',
                at=iso(r.recorded),observed_at=iso(r.observed),component=r.component,
                kind=item.review['kind'] if item.review else r.purpose,
                operation=valid_display(r.event.get('operation_id'),120),
                detail=' · '.join(dict.fromkeys(snippets))[:650] or 'Scoped execution metadata.')


def _impact(alert):
    f=alert.get('freshness')
    if not isinstance(f,dict):
        return {'severity':'unassessed','reason':'No business impact or SLA evidence was supplied.','first_affected':alert['component']}
    lag, sla=f.get('lag_minutes'), f.get('sla_minutes')
    downstream=f.get('downstream',[])
    if not (type(lag) in (float,int) and type(sla) in (float,int)
            and 0<sla<1_000_000 and 0<=lag<1_000_000
            and isinstance(downstream,list) and len(downstream)<=20):
        return {'severity':'unassessed','reason':'The alert did not provide comparable SLA and freshness values.',
                'first_affected':alert['component']}
    affected=[name for val in downstream if (name:=valid_display(val,120))]
    breach=lag>sla
    severity='high' if lag>=2*sla and affected else 'medium' if breach else 'low'
    return dict(severity=severity,first_affected=alert['component'],resource=valid_display(f.get('table'),180),
                lag_minutes=lag,sla_minutes=sla,breach=breach,downstream=affected,
                reason=f'The alert reports {lag} minutes of freshness lag against a {sla}-minute SLA.',
                source='Supplied freshness alert')


def _is_bare_outcome(item):
    # A terminal state is sufficient to locate a failed operation, but a
    # workflow-outcome-only receipt is insufficient to name its internal cause.
    if not item or not item.review or item.review['kind']!='workflow_failure':
        return False
    # A workflow review fact captures what to look at next. It is not a
    # declaration that the native receipt has no error payload. Preserve a
    # typed producer exception plus its concrete diagnostic for classification.
    event=item.record.event
    exception=valid_display(event.get('exception_type'),160)
    diagnostic=event.get('detail') or event.get('message') or item.record.message
    native_code=any(event.get(key) not in (None,'',0,'0') for key in ('grpc_status','sqlstate','error_code'))
    return not (exception and (native_code or isinstance(diagnostic,str) and excerpt(diagnostic,320)))


def _causal_sources(src, failure, additional, sources, lean):
    from .dory_evidence import diagnostic_spans, evidence_role

    rows = src.causal_receipts(failure, additional)
    check = causal_policy24.check(rows, lean=lean)
    admitted = set(check['admitted'])
    displayed = {record['id']: record['detail'] for record in sources}
    evidence = []
    for row, item in zip(rows, additional):
        if row['id'] not in admitted or _is_bare_outcome(item):
            continue
        excerpt = _diagnostic_text(item)
        if not excerpt or excerpt not in displayed[row['id']]:
            continue
        spans = [dict(text=span, role=evidence_role(span)) for span in diagnostic_spans(excerpt)]
        if spans:
            evidence.append(dict(
                id=row['id'], binding=row['binding'], terminal_id=row['terminal_id'],
                recorded_at=iso(row['recorded_at']), observed_at=iso(row['observed_at']),
                excerpt=excerpt, spans=spans,
            ))
    return check, evidence


def investigate(bundle, *, reviewer=None, advisory=None, lean='required', focus=None):
    """Return one decision-ready package. Investigation never mutates the source."""
    from .remediation23 import build as remediate
    from .repair24 import attach as compare_repairs

    started=perf_counter()
    src=BundleSource(bundle)
    alert=src.alert
    intake=src.metadata.get('intake')
    native_intake=isinstance(intake,dict) and intake.get('schema')=='tracewise.intake.v1'
    scope_resolved=not native_intake or intake.get('status')=='resolved'
    steps=[]
    seen={}
    chronology=[]
    missing=[]
    if src.unclocked_records:
        missing.append('Capture an explicit observation time for each unclocked source record.')
    if focus is not None:
        require(isinstance(focus,str) and 0<len(focus)<=500,'Invalid follow-up request')
    def log(tool,question,items,result,pass_no):
        ids=[]
        for item in items:
            seen[item.record.id]=item
            ids.append(item.record.id)
        steps.append(dict(tool=tool,question=question,records=ids,result=result,pass_no=pass_no))

    targets=src.outcome()
    log('read_target_outcome','Which outcome belongs to the alerted attempt?',targets,
        f'{len(targets)} scoped outcome records returned.',1)
    terminal_targets=[x for x in targets if pipeline._state(x.record.event)]
    current=terminal_targets[0] if len(terminal_targets)==1 else None
    native_state=pipeline._state(current.record.event) if current else ''
    terminal_conflict=(len(terminal_targets)>1 or native_state=='conflict'
                       or native_intake and intake.get('status')=='ambiguous')
    unconfirmed=native_intake and (not scope_resolved or native_state not in ('failed','success'))
    path_ok=not unconfirmed
    if path_ok and current and native_state=='failed':
        chronology.append(current)
        # Follow only explicitly cited operation pointers. Each hop remains in
        # the original attempt, before the next failed operation.
        for _ in range(MAX_HOPS):
            nxt,unresolved=src.blocking_outcome(current)
            if not nxt and not unresolved:
                break
            log('read_blocking_operation','Which upstream operation blocked the current failure?',nxt,
                'Resolved a native pointer.' if nxt else 'No unique, time-valid failed operation matches the pointer.',1)
            if unresolved or not nxt or nxt[0].record.id in {x.record.id for x in chronology}:
                missing.append('Export the missing upstream failure receipt with its native operation and attempt IDs.')
                path_ok=False
                break
            current=nxt[0]
            chronology.append(current)
        else:
            if pipeline._pointer_refs(current.record):
                path_ok=False
                missing.append('Provide a shorter, explicitly linked blocking path.')
    if terminal_conflict:
        missing.append('Reconcile the conflicting terminal outcomes for the selected attempt.')
        path_ok=False

    # An initial hypothesis is explicit in the trace. The next reads target the
    # oldest bound failure, or a native CI console belonging to this job.
    failure=current if current and pipeline._state(current.record.event)=='failed' else None
    additional=src.diagnostics(failure) if failure or not current else []
    log('read_terminal_diagnostics','Does the failed operation report a specific error or only a failed state?',
        additional,f'{len(additional)} scoped diagnostic records returned.',2)
    changes=src.changes(failure)
    if failure:
        log('read_change_history','Did a prior change affect the same operation?',changes,
            f'{len(changes)} scoped change records returned.',2)

    if focus:
        # The review UI can request another read. The request is display data.
        # Re-run the same scope checks against the current export at the same cutoff.
        receipts=src.diagnostics(failure) if failure or not current else []
        lineage_recheck=src.blocking_outcome(chronology[0])[0] if len(chronology)>1 else []
        rechecked={x.record.id:x for x in [*src.outcome(),*lineage_recheck,*receipts,*src.changes(failure)]}
        log('recheck_scoped_sources','Human requested further investigation.',list(rechecked.values()),
            'Rechecked the requested attempt, upstream link and preceding change at the original cutoff. '
            +('Scoped records were available.' if rechecked else 'No scoped record was available.'),3)

    selected=[]
    for item in seen.values():
        # A policy diff is contextual evidence for the proposed change. Its
        # operation ID must not appear as a second terminal record.
        if item.review and item.review['kind'] in REMEDIATION_ONLY:
            continue
        if _is_bare_outcome(item):
            copy=dict(item.document)
            # A bare job outcome can say that the upstream job is FAILED.
            # Remove wrapper diagnostics from the causal classifier's copy.
            # The original receipt is still available in the review package.
            copy['event']={key:value for key,value in item.document['event'].items()
                           if key in (*pipeline._IDENTIFIERS,*pipeline._POINTERS,
                                      'status','kind','operation','run_id','component',
                                      'at','observed_at','onset_at')}
            copy.pop('message',None)
            selected.append(copy)
        else:
            selected.append(item.document)
    evidence_only = not path_ok or _is_bare_outcome(failure)
    if _is_bare_outcome(failure):
        missing.append('Retrieve the failing application log or task-attempt exception behind this terminal state.')
    # The monitor measurement stays in the signal. It cannot confirm an
    # execution outcome when intake cannot bind a single terminal receipt.
    classification_alert=alert
    signal=None
    if native_intake and 'metric' in alert:
        metric=profile(alert['metric'])
        signal={key:metric[key] for key in ('name','unit','value','minimum','maximum','breach')}
        classification_alert={key:value for key,value in alert.items() if key!='metric'}
    if unconfirmed:
        missing.extend(intake.get('evidence_requests',[]))
        missing.append('Retrieve one time-valid native outcome for the alerted run and attempt.')
    report=agent22.investigate(classification_alert,catalog=[] if unconfirmed else selected,
                               lean=lean,reviewer=reviewer,ask_next=not evidence_only)
    facts=[fact for item in seen.values() if (fact:=_fact(item))]
    if not path_ok:
        facts=[]
    report['investigation23_scope']={**src.scope}
    if failure and path_ok and _is_bare_outcome(failure):
        report['investigation23_scope']['operation_id']=failure.record.event.get('operation_id')
    sources=[_source(item) for item in seen.values()]
    report['sources23']=sources
    # Expose exact record IDs for proposal citations without changing the
    # original diagnosis certificate, which binds the agent22 report.
    source_ids={row['id'] for row in report['evidence']}
    for row in sources:
        require(row['id'] not in source_ids,'Evidence identifier collides with an internal citation')
        source_ids.add(row['id'])
        report['evidence'].append(dict(row))
    report['evidence'].sort(key=lambda row:(row['at'],row['id']))

    # Verify the actual terminal independently of the inherited watch cue.
    # A failed operation is incident evidence even when its mechanism is open.
    assessment=report['verdict']
    impact=_impact(alert)
    use_native=native_intake or bool(terminal_targets)
    outcome=None
    if use_native:
        outcome=outcome23.check(scope_resolved=scope_resolved,conflict=terminal_conflict,
                                failed=native_state=='failed',success=native_state=='success',
                                breached=impact.get('breach') is True,lean=lean)
        report['verdict']=outcome['verdict']
        report['evidence_verification']['native_outcome']=outcome
        report['evidence_verification']['formal'] &= outcome['formal']
    verdict=report['verdict']
    if verdict=='false_alarm' and assessment!='false_alarm':
        require(not report['causal20']['witnesses'],'A successful terminal cannot carry a named causal claim')
        report['family']='unknown'
        report['component']=alert['component']
        report['cause']='The selected operation completed successfully and the supplied freshness record shows no SLA breach.'
        if 'breach' not in impact:
            report['cause']='The selected operation completed successfully.'
        report['cause_status']='unresolved'
        report['domain']='Cleared signal'
        report['confidence']='medium'
        report['impact_refs']=[]
        report['clear_refs']=[terminal_targets[0].record.id]
        report['citations']=list(report['clear_refs'])
        report['chain']=[dict(text=report['cause'],refs=report['citations'])]
        report['hypotheses']=[dict(name='Operational failure',status='refuted',reason=report['cause'],refs=report['citations'])]
    if verdict=='incident' and not report['impact_refs'] and terminal_targets and native_state=='failed':
        ref=terminal_targets[0].record.id
        report['impact_refs']=[ref]
        report['citations']=list(dict.fromkeys([ref,*report['citations']]))
    if unconfirmed:
        report['cause']='The alert is a signal. A unique, time-valid execution outcome is still missing.'
        report['summary']='Execution outcome unconfirmed'
        report['chain']=[dict(text=report['cause'],refs=report['citations'])]
    if verdict=='incident' and native_state=='success' and not report['causal20']['mechanism']:
        report['cause']='The selected attempt completed, but the supplied freshness SLA was exceeded.'
        report['domain']='Freshness breach'
        report['summary']='Freshness breach after successful execution'
        ref=terminal_targets[0].record.id
        report['clear_refs']=[]
        report['impact_refs']=[ref]
        report['citations']=list(dict.fromkeys([ref,*report['citations']]))
        report['chain']=[dict(text=report['cause'],refs=report['citations'])]
        report['hypotheses']=[dict(name='Freshness breach',status='supported',reason=report['cause'],
                                   refs=report['citations'])]
    elif verdict=='incident' and assessment!='incident' and not report['causal20']['mechanism']:
        report['cause']='The selected attempt has a failed outcome. Its underlying mechanism is unresolved.'
    cause=report['causal20'].get('mechanism') if not evidence_only and verdict=='incident' else None
    report['release']='2.4.7'
    report['version']='2.4.7'
    report['diagnosis_profile']='read-only-investigation'
    causal_policy, causal_evidence = _causal_sources(
        src, failure if path_ok and verdict == 'incident' else None, additional, sources, lean,
    )
    report['workflow23']={
        'steps':steps,
        'passes':max(step['pass_no'] for step in steps),
        'cutoff':alert['at'],
        'scope':src.scope,
        'target':alert['component'],
        'first_failure':failure.record.component if failure and path_ok else None,
        'chain':[x.record.id for x in reversed(chronology)] if path_ok else [],
        'impact':impact,
        'monitor_signal':signal,
        'diagnosis':cause,
        'initial_assessment':assessment,
        'outcome_policy':outcome,
        'source_kind':src.summary()['kind'],
        'causal_policy':causal_policy,
        'causal_evidence':causal_evidence,
        'source_limits':{'unclocked_records':src.unclocked_records},
    }
    if evidence_only:
        if _is_bare_outcome(failure) and path_ok and verdict=='incident':
            facts=[fact for fact in facts if fact['kind']=='workflow_failure']
        else:
            facts=[]
    remediation=remediate(report, facts,lean=lean)
    compare_repairs(report, facts, remediation, lean)
    require(not remediation.get('applied') and not remediation.get('executable'),
            'Only read-only review packages are permitted')
    require(set(remediation.get('refs',())).issubset(source_ids),
            'Remediation contains unresolved evidence references')
    if evidence_only:
        require(remediation.get('status')!='proposed','An unresolved chain cannot propose a change')
        require(report['causal20']['mechanism'] is None,
                'An unresolved chain has no admissible named mechanism')
    report['missing']=list(dict.fromkeys(missing+report.get('missing',[]))) if verdict!='false_alarm' else []
    report['remediation']=remediation
    if remediation['status']=='investigate' and remediation.get('validation'):
        report['missing']=list(dict.fromkeys([*report['missing'],remediation['validation'][0]]))
    if comparison := remediation.get('comparison'):
        report['missing']=list(dict.fromkeys([*report['missing'], *comparison['missing']]))
    if remediation['status']=='proposed':
        report['workflow23']['missing']=['Recheck the cited operation and the change history before review.']
    prior=remediation['target'].get('revision')
    if remediation['kind']=='iam_restore_prior_binding' and prior:
        report['workflow23']['corroboration']={
            'statement':'The preceding change removed the recorded binding for the same principal, permission and resource.',
            'revision':prior,'refs':remediation['refs'],
        }
    report['approval']['applied']=False
    report['approval']['executable']=False
    report['approval']['status']='pending_review'
    report['workflow23']['scope_fingerprint']=sha256(json.dumps(
        [alert['run_id'],alert['component'],src.scope,alert['at']],sort_keys=True).encode()).hexdigest()
    if advisory is not None:
        from .advisory23 import review
        # Terminal wrappers still prevent promotion to typed diagnosis or
        # remediation. A scoped linked diagnostic may supply a provisional lead.
        linked = any(row['binding']=='linked_diagnostic' for row in causal_evidence)
        report['dory_advisory']=review(report,advisory,evidence_only=evidence_only and not linked)
    report['usage'].update(tool_calls=len(steps),elapsed_ms=round(1000*(perf_counter()-started),3),
                           input_records=len(seen),changes_applied=0)
    return report
