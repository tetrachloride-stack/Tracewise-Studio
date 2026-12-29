"""Continuous compiler → scoped retrieval → review. Shared by CLI and paired replay."""
from collections import deque
from datetime import timedelta
import hashlib
from .monitor import Monitor,validate_row
from .monitor_feed import _rolling,_unpack,_keys
from .monitor_lean import verify
from .data import load,require,LIMIT,node
from .bridge import Sources,acquire
from .triage import diagnose
from .gate import check

class Groups:
    """Per-component state. Recheck continuing leads, deduplicate notifications."""
    def __init__(self):
        self.last=None
        self.episode=0
        self.groups={}
        self.previous=None
    def push(self,tick,run,report):
        if self.last is None or tick!=self.last+1:
            self.groups={};self.previous=None;self.episode+=1
        self.last=tick;self.run=run
        verdict=report['verdict']
        origin=(report['component'],report['family'])
        known=report['family']!='unknown'
        identity=(verdict,origin if known else ())
        active=self.previous
        token=hashlib.sha256((run+'\0'+report['target']).encode()).hexdigest()[:12]
        is_new=identity not in self.groups
        # Adjacent runs are investigated independently. Merge notification identity
        # only for a continuing outcome. Never copy evidence across runs.
        if active and verdict=='insufficient_evidence' and not report['impact_refs'] and not any(
                e['source']=='Execution record' for e in report['evidence']):
            self.groups[identity]=self.groups[active]
            is_new=False
        if active and verdict=='incident' and active[0]!='incident':
            is_new=True
        # Attributing a known impact revises its package without notifying twice.
        if verdict=='incident' and active and active[0]=='incident' and (not known or not active[1]):
            self.groups[identity]=self.groups[active];is_new=False
        if is_new:self.groups[identity]=f'{token}.{self.episode}.{len(self.groups)+1}'
        report['group']=self.groups[identity]
        report['id']=f"{report['group']}.{tick}"
        self.previous=identity
        return is_new

def signal(base,row,fired):
    metric=(dict(name='Publication age',value=row['age'],unit='min',max=row['deadline'])
            if row.get('age') is not None and row.get('deadline') is not None else
            dict(name='Triggered monitoring rules',value=len(fired),unit='rules'))
    return dict(base,metric=metric)

def review(plan,base,row,result,sources,lean,cert,group,tick,snapshot=None):
    fired=result['fired']
    require(fired and fired==[r.name for r,v in zip(plan.rules,result['decisions']) if v==1],
            'Inconsistent trigger history')
    if snapshot is None:snapshot=acquire(signal(base,row,fired),sources)
    details=dict(policy=plan.version,fingerprint=plan.fingerprint,verification=cert,
                 rules=[dict(id=r.name,condition=r.source,need=r.need,width=r.width,
                             inputs={k:row.get(k) for k in sorted(r.inputs)}) for r in plan.rules if r.name in fired])
    report=diagnose(*snapshot,fired,lean,details)
    for i,r in enumerate(details['rules']):
        ref=f'M{i+1}'
        report['evidence'].append(dict(id=ref,source='Compiled rule',at=base['at'],
            detail=f"{r['id']} · {r['need']} of {r['width']} · {r['condition']} · "+
                ', '.join(str(k)+' '+str(v) for k,v in r['inputs'].items())))
        report['trace'][0]['refs'].append(ref);report['citations'].append(ref)
    report['released']=group.push(tick,base['run_id'],report)
    report['gate']=check(report,lean)
    return report

def process(plan,stream,sources=Sources(),lean='required',emit=None):
    """Emit on each active hour with a group and release bit. No future source reads."""
    states={};pending=[];ticks=0;live=emit is not None
    width=max(r.width for r in plan.rules)
    retained=0
    while True:
        raw=stream.readline(LIMIT+1)
        if not raw:break
        item=load(raw)
        settings=item.pop('settings',[])
        when,base,row=_unpack(item)
        base['component']=name=item['component']
        if name not in states:
            require(len(states)<128,'Component limit')
            states[name]=dict(last=None,vm=None,warm=[],idx=-1,group=Groups(),
                              history=deque(maxlen=width) if live else [])
        s=states[name]
        if s['last'] is not None:
            require(when-s['last']==timedelta(hours=1),'Hourly windows must be consecutive per component')
        s['last']=when;s['idx']+=1
        if s['vm'] is None:
            s['warm'].append(validate_row(row,training=True))
            if len(s['warm'])==192:s['vm']=Monitor(plan,s.pop('warm'))
            continue
        base['run_id']=node(item.get('run_id'))
        base['settings']=settings
        _keys(base,row,lean)
        result=s['vm'].step(row);ticks+=1
        require(live or ticks<=250000,'Split replay into smaller streams')
        s['history'].append((result['leaves'],result['decisions']))
        if not result['fired']:continue
        if live:
            cert=verify(plan.programs,[_rolling(plan,s['history'])],lean)
            emit(review(plan,base,row,result,sources,lean,cert,s['group'],s['idx']))
        else:
            retained+=len(raw)
            require(retained<=64*LIMIT and len(pending)<10000,'Split large alert batches')
            pending.append((base,row,result,s['group'],s['idx']))
    require(states and all(s['idx']>=192 for s in states.values()),'Need 192 historical hours and a new sample per component')
    if live:return
    traces=[tuple(map(list,zip(*s['history']))) for s in states.values()]
    cert=verify(plan.programs,traces,lean)
    reports=[review(plan,b,row,r,sources,lean,cert,g,i) for b,row,r,g,i in pending]
    return dict(verification=cert,ticks=ticks,reports=reports)
