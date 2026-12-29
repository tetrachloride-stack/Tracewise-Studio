"""Timeline diagnosis with scoped evidence grouping and independent alternatives."""
from datetime import timedelta
from math import exp

from . import agent11, agent15, agent16, evidence16, guard17, retrieve15, triage
from . import relations17
from .bridge import Sources, page
from .data import ancestors, instant, require
from .playbooks import BOOKS, failure
from .semantics15 import normalize_event, safe_clause
from .inquiry import UNSAFE

def unique(items):
    return list(dict.fromkeys(items))

def earlier_context(case, snapshot):
    """Return bounded same-run context from records supplied by the caller."""
    end=instant(snapshot['at'])
    units=ancestors(snapshot['lineage'],snapshot['component'])
    run=snapshot['run_id']
    result=[]
    for record in case.get('events',[])+case.get('operations',[]):
        if record.get('run_id',run)!=run or record['component'] not in units:
            continue
        when=instant(record['at'])
        observed=instant(record.get('observed_at',record['at']))
        if not timedelta(hours=2) < end-observed <= timedelta(hours=24):
            continue
        if not (record.get('kind')=='deploy' or failure(record)):
            continue
        if when>end or observed>end:
            continue
        fields=('message','detail','reason')
        cleaned={field:safe_clause(record[field]) for field in fields if isinstance(record.get(field),str)}
        cleaned={field:value for field,value in cleaned.items() if value and not UNSAFE.search(value)}
        if not cleaned:
            continue
        ids=('at','observed_at','onset_at','component','attempt_id','lifecycle_id','trace_id','operation_id')
        row={key:record[key] for key in ids if key in record}
        row.update(cleaned,kind='deploy' if record.get('kind')=='deploy' else 'info',run_id=run,history17=True)
        item=normalize_event(row,end)
        if item is not None:
            result.append(item)
    result.sort(key=lambda row:instant(row['at']))
    return result[-12:][:max(0,250-len(snapshot['events']))]

class Diagnosis(agent16.Diagnosis):
    scalar_profile='v09'

    def prepare(self,case):
        self.mechanisms17=[]
        self.alternatives17=[]
        self.intake17=[]
        self.packet17=[]
        return super().prepare(case)

    def refine(self,report,case,snapshot,meta,fired,lean,sources):
        self.final=True
        self.cutoff=instant(snapshot['at'])-timedelta(hours=2)
        if not report['conflict'] and report['cause_status']!='confirmed':
            snapshot,meta,self.reads=retrieve15.fetch(case,snapshot,meta,None)
            historical=earlier_context(case,snapshot)
            if historical:
                snapshot=dict(snapshot,events=sorted(snapshot['events']+historical,key=lambda item:instant(item['at'])))
                meta=dict(meta,queries=meta['queries']+[(
                    'Read earlier same-run observations',
                    f'Retained {len(historical)} earlier failure or change records as context.',1
                )])
        return triage.diagnose(snapshot,meta,fired,lean,planner=self)

    def _propose(self,facts,target,cutoff,step):
        if not self.reader:
            return
        refs,lines=evidence16.packet(facts,target,cutoff)
        if not lines:
            return
        self.packet17=refs
        key=tuple(lines)
        if key not in self.reviews:
            self.reviews[key]=self.reader.review(lines)
        self.review16=self.reviews[key]
        result=self.review16
        for choice in result['proposals']:
            citations=[refs[i] for i in choice['indices']]
            self.alternatives17.append(dict(
                family=choice['family'],model_refs=citations,status='advisory',choice=choice['choice']
            ))
            step('Record model alternative',
                 f"Qwen proposed {choice['family']} for review.",citations)
        if self.alternatives17:
            # The 1.6 compatibility view accepts a proposal with two citations.
            compat=next((item for item in self.alternatives17 if len(item['model_refs'])==2),None)
            if compat:
                self.proposal16=dict(family=compat['family'],model_refs=compat['model_refs'],
                     prompt_sha256=result['digest'],support_refs=[],component=None,used=False)
        self.review16=dict(result,choice=result['proposals'][0]['choice'] if result['proposals'] else 'J')

    def compare(self,ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
        args=(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes)
        old,_=agent15.Diagnosis.compare(self,*args)
        if not self.final or broken or conflict or leaf:
            if self.final:
                self.decision16='Ordered blocking evidence' if leaf else 'Conflicting or incomplete identity'
            return old, bool(conflict)
        if old and next(iter(old.values()))[0]>=3:
            self.decision16='Typed execution witness'
            return old,False

        cutoff=self.cutoff+timedelta(hours=2)
        facts=relations17.collect(events,current,latest,paths,self.stale16,self.active,self.cutoff)
        self.intake17=[ref for ref,row in facts.items() if row['event'].get('history17')]
        self._propose(facts,target,cutoff,step)
        components={name:unit for unit,name in self.names.items()}
        options={}
        for candidate in self.candidates:
            unit=components[candidate['component']]
            options[unit,candidate['family']]=dict(candidate,score=min(candidate['score'],2.46),qualified=False)

        groups={}
        proposed_groups=relations17.evaluate(facts,paths,target=target)
        for choice in self.alternatives17:
            supported=relations17.structural(facts,paths,target=target,
                family=choice['family'],model_refs=choice['model_refs'])
            if supported:
                proposed_groups.append(supported)
        for group in proposed_groups:
            unit,family=group['component'],group['family']
            key=(unit,family)
            candidate=dict(
                family=family,component=self.names[unit],score=round(group['score'],5),
                refs=unique(group['refs']+[routes]),
                sources=['comparison' if family=='cloud' else 'semantic'],
                specific=group['specific'],independent=group['independent'],active=group['active'],
                history_only=group['history_only'],weak=not group['specific'],
                linked=bool(options.get(key,{}).get('linked')),qualified=group['qualified'],
                factors=[group['basis']],
            )
            old_candidate=options.get(key)
            if old_candidate is None or (candidate['qualified'],candidate['score'])>(
                old_candidate['qualified'],old_candidate['score']
            ):
                options[key]=candidate
                groups[key]=group

        possible=[]
        for choice in self.alternatives17:
            if len(choice['model_refs'])<2:
                continue
            for key,group in groups.items():
                if group['family']!=choice['family'] or not group['qualified']:
                    continue
                if not relations17.model_support(group,choice['model_refs']):
                    continue
                refs=group['refs']
                # Keep one local mechanism and the overlap with the model
                # even when the independent group contains several records.
                local=[ref for ref in refs if facts[ref]['component']==key[0]]
                overlap=[ref for ref in refs if ref in choice['model_refs']]
                grouped=unique(local[:1]+overlap[:1]+refs)[:4]
                if len({facts[k]['message'] for k in grouped})>=2:
                    possible.append((options[key]['score'],key,choice,grouped))
        if possible:
            _,key,choice,support=max(possible,key=lambda item:(item[0],item[1]))
            unit,family=key
            row=options[key]
            same=[k for k in support if facts[k]['component']==unit]
            if same:
                row['score']=round(row['score']+.26,5)
                row['refs']=unique(row['refs']+list(support))
                row['sources'].append('qwen')
                row['factors'].append('Model cites the independently supported mechanism')
                choice['status']='corroborated'
                self.proposal16=dict(family=family,model_refs=choice['model_refs'],
                    support_refs=list(support),component=row['component'],used=True,
                    prompt_sha256=self.review16['digest'])
                self.d['qwen']=[dict(family=family,refs=same,role='cause',accepted=True,digest=self.review16['digest'])]
                self.review16['choice']=choice['choice']
                step('Corroborate model alternative', 'An independent mechanism supports the same explanation.', unique(list(support)+choice['model_refs']))

        items=sorted(options.items(),key=lambda pair:(-pair[1]['score'],pair[0][1],pair[0][0]))
        self.candidates=[row for _,row in items]
        floor=2.54
        mass=exp(floor)+sum(exp(row['score']) for row in self.candidates)
        self.d['unknown_probability']=exp(floor)/mass
        self.d['ranking']=[]
        named.clear()
        for (unit,family),row in items:
            row['probability']=exp(row['score'])/mass
            self.d['ranking'].append({key:row[key] for key in ('family','component','probability','refs','factors')})
            named[unit,family]=[ref for ref in row['refs'] if ref!=routes]
            group=groups.get((unit,family))
            if group:
                self.mechanisms17.append(dict(
                    family=family,component=row['component'],qualified=row['qualified'],
                    refs=group['refs'],basis=group['basis'],
                ))

        if not items:
            self.decision16='No supported mechanism'
            return {},False
        pair,winner=items[0]
        # Several locations for the same cause family do not create a rival
        # mechanism. Preserve them as alternatives and keep location uncertain.
        alternative=next((row['score'] for (unit,family),row in items[1:]
                          if family!=winner['family'] and row['qualified']),floor)
        margin=winner['score']-max(floor,alternative)
        if not winner['qualified'] or margin<.20:
            self.decision16='More evidence needed to distinguish causes'
            missing.append(BOOKS[winner['family']].seek)
            step('Withhold final diagnosis',self.decision16,winner['refs'])
            return {},False
        missing.append(BOOKS[winner['family']].seek)
        if any(row['qualified'] and row['family']==winner['family'] and row['component']!=winner['component']
               and winner['score']-row['score']<.20 for _,row in items[1:]):
            missing.append('Verify the initiating component among the alternative locations.')
        self.decision16='Independent evidence supports a likely cause'
        step('Rank evidence-supported causes', self.decision16, winner['refs'])
        return {pair:(2 if winner['linked'] else 1,named[pair])},False

    def verify_report(self, report, lean):
        super().verify_report(report,lean)
        report['version']='1.7.0'
        report['diagnosis17']=dict(decision=self.decision16,mechanisms=self.mechanisms17,
             model_alternatives=self.alternatives17,historical_refs=self.intake17,prompt_refs=self.packet17)
        report['decision_verification17']=guard17.check(report,lean)


def investigate(case,sources=Sources(),lean='auto',*,withdraw=True,reviewer=None,catalog=None,ci_log=None):
    if ci_log is not None or 'ci_log' in case:
        from .ci16 import with_ci_log, load_ci_log
        case=dict(case)
        if ci_log is not None:
            require('ci_log' not in case,'Specify one CI log')
            case['ci_log']=load_ci_log(ci_log)
        case=with_ci_log(case)
    case=agent11.adapt(case)
    cutoff=instant(case['at'])
    probes=[dict(item) for item in case.get('probes',[])]
    if 'probes' in case:
        case['probes']=probes
    for item in [case]+probes:
        for key in ('events','operations'):
            if key in item:
                item[key]=[row for row in item[key] if
                    max(instant(row['at']),instant(row.get('observed_at',row['at'])))<=cutoff]
    if catalog:
        extra=list(case.get('catalog15',[]))
        for row in page(catalog):
            if row.get('run_id')==case['run_id']:
                require(len(extra)<256,'Too many same-run records')
                extra.append(row)
        case['catalog15']=extra
    planner=Diagnosis(reviewer)
    report=agent11.investigate(case,sources,lean,withdraw=withdraw,planner=planner)
    require(len(planner.passes)==1+len(report['withdrawals']),'Missing withdrawal checks')
    for row,(formal,location) in zip(report['withdrawals'],planner.passes[1:]):
        row.update(evidence_checked=formal,location=location,location_changed=location!=planner.passes[0][1])
    usage=report['usage']
    usage['qwen_calls']=len(planner.reviews)
    for key in ('prompt_tokens','completion_tokens'):
        usage[key]=sum(row[key] for row in planner.reviews.values())
    usage['tokens']=usage['prompt_tokens']+usage['completion_tokens']
    if planner.reviews:
        usage['model']=reviewer.spec['repo']+' Q4_K_M'
    report['decision_verification17']=guard17.check(report,lean)
    return report
