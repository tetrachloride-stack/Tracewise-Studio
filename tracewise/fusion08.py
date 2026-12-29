"""Monitor the six workflow metrics alongside explicit policy rules, then investigate."""
from collections import deque
from dataclasses import replace
from datetime import timedelta
import hashlib
from pathlib import Path
from .compiler import CORE, Rule
from .data import load,node,LIMIT,require
from .monitor import Monitor,validate_row
from .monitor_feed import _keys,_unpack,_rolling
from .monitor_lean import verify
from .watch import Groups,review
from .bridge import Sources
from .detect08 import Detector,LEAVES,RULES
from .gate import check

def augment(plan):
    """Append one program for each metric and rule, preserving the original slots."""
    rules=list(plan.rules)
    start=len(plan.tests)
    for field in CORE:
        for name,ops,k,w in RULES:
            tokens=tuple(start+op if op>=0 else op for op in ops)
            rules.append(Rule('adaptive_'+field+'_'+name,
                 ' '.join(LEAVES[i] if i>=0 else {-1:'AND',-2:'OR',-3:'NOT'}[i] for i in ops),
                 tokens,k,w,'review',(field,)))
        start+=len(LEAVES)
    require(len({r.name for r in rules})==len(rules) and start<=256 and len(rules)<=128,
            'Policy collides with reserved adaptive IDs or exceeds Lean limits')
    source=Path(__file__).with_name('detect08.py').read_bytes()
    fingerprint=hashlib.sha256(plan.fingerprint.encode()+source+repr(rules).encode()).hexdigest()
    return replace(plan,rules=tuple(rules),version='adaptive-0.8+'+plan.version,fingerprint=fingerprint)

class Fusion:
    def __init__(self,plan,history):
        self.base=Monitor(plan,history)
        self.channels={k:Detector([row[k] for row in history],3600) for k in CORE}
        self.active=set()

    def step(self,row):
        base=self.base.step(row)
        leaves=list(base['leaves']);decisions=list(base['decisions'])
        fired=list(base['fired']);explain={};within=set()
        for name,detector in self.channels.items():
            result=detector.step(row.get(name))
            leaves.extend(result['leaves']);decisions.extend(result['decisions'])
            # Audit every statistical decision. Only present, new or continuing leads
            # can request an investigation. Contract signals always get through.
            if result['fired'] and (result['start'] or name in self.active or base['fired']):
                within.add(name)
                fired.extend('adaptive_'+name+'_'+s for s in result['fired'])
                explain[name]={k:result[k] for k in ('mode','policy','expected','score','start','fired')}
                explain[name]['period']=detector.plan.period
                explain[name]['value']=row[name]
        self.active=within
        return dict(leaves=leaves,decisions=decisions,fired=fired,profiles=explain,
                    contracts=base['fired'],values=base['values'])

def assess(plan,base,row,frame,sources,lean,cert,group,tick):
    # Review only the reported channels. The pre-gate decisions stay in the
    # full trace verified separately, including votes withheld during cooldown.
    active=set(frame['fired'])
    entries=[(r,b) for r,b in zip(plan.rules,frame['decisions']) if r.name in active]
    require(all(b==1 for r,b in entries) and len(active)==len(entries),'Unverified active rule')
    view=replace(plan,rules=tuple(r for r,b in entries))
    filtered=dict(frame,decisions=[b for r,b in entries])
    report=review(view,base,row,filtered,sources,lean,cert,group,tick)
    report['adaptive']=frame['profiles']
    report['contract_triggers']=frame['contracts']
    report['metric_leads']=sorted(frame['profiles'],key=lambda k:-abs(frame['profiles'][k]['score']))
    report['gate']=check(report,lean)
    return report

def process(plan,stream,sources=Sources(),lean='required',emit=None):
    augmented=augment(plan)
    states={};pending=[];ticks=0;retained=0
    live=emit is not None
    width=max(r.width for r in augmented.rules)
    while True:
        raw=stream.readline(LIMIT+1)
        if not raw:break
        item=load(raw)
        require(isinstance(item,dict),'Expected an hourly object')
        settings=item.pop('settings',[])
        when,base,row=_unpack(item)
        name=base['component']=item['component']
        if name not in states:
            require(len(states)<128,'Component limit')
            states[name]=dict(last=None,vm=None,warm=[],idx=-1,group=Groups(),
                              history=deque(maxlen=width) if live else [])
        s=states[name]
        if s['last'] is not None:
            require(when-s['last']==timedelta(hours=1),'Need consecutive hours per component')
        s['last']=when;s['idx']+=1
        if s['vm'] is None:
            s['warm'].append(validate_row(row,training=True))
            if len(s['warm'])==192:s['vm']=Fusion(plan,s.pop('warm'))
            continue
        base['run_id']=node(item.get('run_id'))
        base['settings']=settings
        _keys(base,row,lean)
        result=s['vm'].step(row);ticks+=1
        require(live or ticks<=60000,'Split large replays or use streaming mode')
        s['history'].append((result['leaves'],result['decisions']))
        if not result['fired']:continue
        if live:
            cert=verify(augmented.programs,[_rolling(augmented,s['history'])],lean)
            emit(assess(augmented,base,row,result,sources,lean,cert,s['group'],s['idx']))
        else:
            retained+=len(raw)
            require(retained<=64*LIMIT and len(pending)<10000,'Split large alert batches')
            pending.append((base,row,result,s['group'],s['idx']))
    require(states and all(s['idx']>=192 for s in states.values()),'Need 192 historical hours and a new sample per component')
    if live:return
    traces=[tuple(map(list,zip(*s['history']))) for s in states.values()]
    cert=verify(augmented.programs,traces,lean)
    reports=[assess(augmented,b,row,result,sources,lean,cert,g,i) for b,row,result,g,i in pending]
    return dict(verification=cert,ticks=ticks,reports=reports)

