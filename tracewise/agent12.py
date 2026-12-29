"""Hybrid diagnosis with separate log severity and execution outcome semantics."""
import re
from datetime import timedelta
from . import agent11, hybrid12
from .bridge import Sources
from .data import instant,profile
from .playbooks import typed_family,failure

def _scope(e,c):
    return (e.get('component')==c['component'] and e.get('run_id',c['run_id'])==c['run_id']
            and timedelta(0)<=instant(c['at'])-instant(e['at'])<=timedelta(hours=2))

def _matches(log,run):
    # A record tied to an attempt cannot be resolved by a different or
    # unidentified attempt, even if it came from the same service.
    return all(not log.get(k) or log[k]==run.get(k) for k in
               ('trace_id','span_id','operation_id','attempt_id','lifecycle_id','operation'))

def prepare(c):
    """Only a log-level observation can be downgraded. Re-evaluate after every withdrawal."""
    bound=profile(c.get('metric',{}))['breach']
    if bound is True:return c,None
    operations=[x for x in c.get('operations',[]) if _scope(x,c)]
    # Contradictory terminal states for one attempt have no trustworthy order.
    # Keep both records for review instead of inferring an order from input rows.
    def key(e):
        return (instant(e['at']),) + tuple(str(e.get(k,'')) for k in
                ('operation','operation_id','attempt_id','lifecycle_id','trace_id','span_id'))
    overlaps={key(x) for x in operations if x.get('kind')=='success'} & {
        key(x) for x in operations if failure(x) and not typed_family(x)}
    if overlaps:
        uncertain=[dict(x,kind='warning',detail='Conflicting terminal status '+str(x.get('kind','unknown'))+'. '+str(x.get('detail','')))
                   if _scope(x,c) and key(x) in overlaps else x for x in c['operations']]
        # Earlier log severity cannot settle two conflicting terminal records.
        c=dict(c,operations=uncertain)
        operations=[x for x in uncertain if _scope(x,c)]
    # Keep explicit failures and their full diagnostic context.
    if any(failure(e) for e in operations):return c,None
    good=[x for x in operations if x.get('kind')=='success']
    # Local completion alone leaves downstream delivery unknown. Preserve
    # explicit destination receipts, checked outputs, and correlated spans.
    unresolved=set()
    if bound is None and not any(c.get(k) for k in ('checks','batch','schemas','settings')):
        for x in good:
            receipt=re.search(r'\b(?:delivered|received|receipt|acknowledged|reconciled|accepted|confirmed|committed|verified)\b',
                              str(x.get('message','')),re.I)
            if re.search(r'\b(?:not|never|without|no|pending|unconfirmed|unverified|awaiting|missing)\b',str(x.get('message','')),re.I):
                receipt=False
            if not receipt and not any(x.get(k) for k in ('trace_id','span_id','operation_id','attempt_id','operation','status')):
                unresolved.add(key(x))
    if unresolved:
        c=dict(c,operations=[dict(x,kind='warning',detail='Completion lacks a final delivery measurement. '+str(x.get('detail','')))
                 if _scope(x,c) and key(x) in unresolved else x for x in c['operations']])
    changed=held=0
    events=[]
    for x in c.get('events',[]):
        is_log=(x.get('kind')=='failed' and str(x.get('level','')).upper() in {'ERROR','CRITICAL','FATAL'}
                and _scope(x,c) and not typed_family(x)
                and not any(x.get(k) for k in ('status','error_code','sqlstate','grpc_status','exception_type',
                                                'blocked_by','blocked_span_id','expected','actual','setting')))
        if is_log:
            later=any(_matches(x,r) and instant(r['at'])>instant(x['at']) for r in good)
            # A later severity event cannot be cancelled by a previous success.
            older=any(_matches(x,r) and instant(r['at'])<instant(x['at']) for r in good)
            if later and bound is False:
                x=dict(x,kind='info',detail='Log severity '+x['level']+' preceded a successful run with an in-bounds measurement. '+str(x.get('detail','')))
                changed+=1
            elif older and not later and hybrid12.assess(x)[1] not in ('context','unsafe'):
                # A new failure can reopen an incident without an identified cause.
                # No earlier success can attest to the outcome of a later request.
                pass
            else:
                x=dict(x,kind='warning',detail='Unconfirmed log severity '+x['level']+'. Verify the final execution and measurement. '+str(x.get('detail','')))
                held+=1
        events.append(x)
    if not (changed or held or unresolved or overlaps):return c,None
    note=(f'In this pass, {changed} log entries were followed by a matching successful run with an in-bounds metric. '
          f'Entries awaiting confirmation in this pass total {held}. Explicit failures remain in scope.')
    if overlaps:note+=" The same attempt reports incompatible outcomes at one timestamp. Obtain a terminal receipt."
    if unresolved:note+=' A local completion lacks a final measurement or an explicit receipt.'
    return dict(c,events=events),note

class OutcomePolicy:
    family=staticmethod(hybrid12.family)
    compare=staticmethod(hybrid12.compare)
    prepare=staticmethod(prepare)
    @staticmethod
    def verify_report(r,lean):
        hybrid12.verify_report(r,lean)
        r['version']='1.2.2'

def investigate(case,sources=Sources(),lean='auto',*,withdraw=True):
    return agent11.investigate(case,sources,lean,withdraw=withdraw,planner=OutcomePolicy)
