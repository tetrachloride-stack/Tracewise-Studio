"""Evaluate competing origins on a scoped graph. No incident ID, metric name or
component name is a feature. A weak path can only support a likely finding.
"""
from collections import defaultdict
import re
from .recovery08 import known
from .playbooks import classify,typed_family,BOOKS,RXS,CLOUD,HEDGE
from .inquiry import UNSAFE

def family(e):
    prior = classify(e)
    if typed_family(e):
        return prior
    # Never turn inconclusive contract comparisons into witnessed failures.
    if str(e.get('kind','')).lower() in ('schema','quality','config'):
        return None
    msg=' '.join(str(e.get(k,'')) for k in
        ('message','detail','reason','operation','service','exception_type','error_code'))
    if HEDGE.search(msg) or UNSAFE.search(msg):
        return None
    # Split vendor exception/type identifiers into words. No incident string lookup.
    words=re.sub(r'(?<=[a-z])(?=[A-Z])',' ',re.sub(r'[_./-]+',' ',msg)).lower()
    choices={k for k,v in RXS.items() if v.search(words)}
    if 'cloud' in choices and CLOUD.search(words) and 'access' not in choices:
        return 'cloud'
    choices.discard('cloud')
    if re.search(r'\b(?:schema|contract|field type|column type|unexpected column|incompatible type|nullable|type mismatch|missing field)\b',words):
        if 'sql' not in choices or not re.search('syntax|statement|query compilation',words):
            return 'schema'
    if re.search(r'\b(?:cardinality|distinct count|completeness|freshness|invalid format|invalid key|duplicate|constraint violation|row count|empty partition|checksum|non unique|null rate)\b',words):
        return 'quality'
    if 'pipeline' in choices and not choices & {'access','schema','sql','quality'}:
        return 'pipeline'
    if prior:
        return prior
    if len(choices)==1:
        return next(iter(choices))
    return None

def compare(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
    """Direct blocking links take precedence. Test alternatives against time,
    execution identity, dependency direction and independent mechanism evidence.
    Never promote a broken link to confirmed or settle a tie by input order.
    """
    if conflict:
        step('Hold conflicting outcomes','The observed records disagree. Obtain a unique target attempt.',current+[routes])
        return {},True
    if leaf:
        # Detect contradictory testimony against the same operation on the same node.
        point=events[leaf]
        rival=[]
        for (unit,kind),refs in named.items():
            if unit!=point['component'] or (unit,kind) in ranked:continue
            for ref in refs:
                e=events[ref]
                if (when[ref]==when[leaf] and known(e.get('trace_id')) and
                    e['trace_id']==point.get('trace_id') and e.get('span_id')==point.get('span_id')
                    and typed_family(e) and typed_family(point) and typed_family(e)!=typed_family(point)):
                    rival.append(ref)
        if rival:
            missing.append('Reconcile incompatible mechanisms on the same terminal span.')
            step('Check for conflicting witnesses',missing[-1],[leaf]+rival)
            return {},True
        if ranked:
            for pair,refs in named.items():
                if pair not in ranked:
                    step('Exclude competing origin','The blocking path terminates at a different operation.',[leaf,routes]+refs)
            return ranked,False
        # Try a trace-compatible mechanism on a generic failed endpoint.
        ranked={}
        for pair,refs in named.items():
            if pair[0]!=point['component']:continue
            support=[r for r in refs if when[r]<=when[leaf] and
                     all(not known(point.get(k)) or not known(events[r].get(k)) or
                         point[k]==events[r][k] for k in ('trace_id','operation_id','attempt_id','lifecycle_id','operation'))]
            if support:
                ranked[pair]=(2 if any(known(point.get('trace_id')) and events[r].get('trace_id')==point['trace_id']
                                       for r in support) else 1,support+[leaf])
                step('Test adjacent evidence','Same component as the blocking endpoint. An independent record still needs verification.',support+[leaf,routes])
        return ranked,False
    if broken:
        # An explicit, unresolved reference rules out relying solely on timing.
        step('Check broken provenance','No unique chain reaches the target. Retain unverified leads separately.',current+[routes])
        return {},False
    if not named:return {},False
    scored={}
    for pair,refs in named.items():
        unit,kind=pair
        usable=[r for r in refs if latest is None or when[r]<=latest]
        if not usable:
            step('Exclude later failure','This event occurred after the target failed.',refs+current)
            continue
        shared=[r for r in usable if any(any(
            known(events[r].get(k)) and events[r][k]==events[t].get(k)
            for k in ('trace_id','operation_id','attempt_id','lifecycle_id')) for t in current)]
        direct=[r for r in usable if typed_family(events[r])==kind]
        # A generic HTTP wrapper on the target can represent a downstream symptom.
        wrapper=unit==target and all(str(events[r].get('status')) in ('500','502','503','504')
                and not events[r].get('error_code') for r in usable)
        if unit==target and direct and not wrapper:
            weight=6
        elif shared and unit!=target:
            weight=5 if set(direct)&set(shared) else 4
        elif unit==target:
            weight=3 if not wrapper else 2
        elif direct:weight=2
        else:weight=1
        chosen=shared or direct or usable
        tier=(3 if unit==target and not wrapper else 2 if shared and unit!=target else 1)
        scored[pair]=(weight,tier,chosen)
        step('Compare '+BOOKS[kind].title,
            f'{len(paths[unit])-1} dependency hops. '+('Shared execution identifier. ' if shared else 'No shared execution identifier. ')+
            ('Structured mechanism observed.' if direct else 'Indirect evidence only.'),chosen+current+[routes])
    maximum=max((w for w,_,_ in scored.values()),default=0)
    winners={p:(tier,rr) for p,(w,tier,rr) in scored.items() if w==maximum}
    if len(winners)>1:
        missing.append('Resolve tied origin candidates with a blocking span or operation identifier.')
    return winners,False
