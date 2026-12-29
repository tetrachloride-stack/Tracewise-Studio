"""Tracewise 1.4. Independent fault location and mechanism inference."""
from collections import defaultdict
from math import exp
from . import agent11,agent12,agent13,hybrid12,triage,guard14,evidence14,qwen14
from .bridge import Sources
from .data import require,instant
from datetime import timedelta
from .playbooks import BOOKS, failure,typed_family

def unique(seq):return list(dict.fromkeys(seq))

def empty():
    return dict(location=None,location_refs=[],ranking=[],unknown_probability=1.,qwen=[],
                model_only=False,window_hours=2,requests=[],observations=[],
                method='Evidence-weighted softmax with unresolved alternative. Relative weights are uncalibrated.')

class Diagnosis:
    family=staticmethod(hybrid12.family)
    def __init__(self,reviewer):
        self.reviewer=reviewer
        self.cache={}
        self.passes=[]
    def prepare(self,c):
        self.final=False;self.d=empty();self.note=None
        return agent12.prepare(c)
    def bind(self,names,bad,stale):
        self.names=names;self.active=set(bad)-stale
    def refine(self,r,c,snap,meta,fired,lean,sources):
        self.final=True
        self.cutoff=instant(snap['at'])-timedelta(hours=2)
        # A measurement can trigger an investigation. It cannot turn older
        # evidence into a current failure, or make a missing pointer valid.
        context=any(failure(e) and (typed_family(e) or
                 (evidence14.observe(e,True) or {}).get('role')=='mechanism') for e in snap['events'])
        if not context and not r['conflict']:
            snap,meta,self.d['window_hours']=evidence14.extend(c,snap,meta,sources)
        return triage.diagnose(snap,meta,fired,lean,planner=self)
    def model(self,obs,events,step):
        if not self.reviewer:return
        order=sorted(obs,key=lambda k:(obs[k]['role']=='mechanism',bool(obs[k]['cues']),obs[k]['active'],
                                        not obs[k]['deploy'],len(obs[k]['fragment'])),reverse=True)
        keys=[];blocks=[];seen=set()
        for k in order:
            o=obs[k];s=o['fragment']
            if not s or s in seen or o['deploy'] or o['prior'] or o['typed']:continue
            if not o['scores'] and not o['cues'] and not o['symptom']:continue
            if o['symptom'] and not o['scores'] and o['cues']<=set(['api','cloud','pipeline']):continue
            blocks.append(s);keys.append(k);seen.add(s)
            if len(keys)==6:break
        if not keys:return
        key=tuple(blocks)
        if key not in self.cache:self.cache[key]=self.reviewer.choose(blocks)
        q=self.cache[key];k=keys[q['index']];o=obs[k];f=q['family']
        accepted=f!='unknown' and (f in o['scores'] or (f in o['cues'] and o['active']))
        if accepted:
            if f not in o['scores']:o['scores'][f]=1.58
            o['scores'][f]+=0.68
            o['boost']=f
        self.note=dict(q,refs=[k],accepted=accepted)
        self.d['qwen'].append(dict(family=f,refs=[k],accepted=accepted))
        step('Check Qwen extraction',('Corroborated ' if accepted else 'Withheld ')+f+' reading of the cited observation.',[k])
    def localize(self,obs,events,when,current,latest,target,paths,step,routes):
        # Graph propagation is conditional on observations at both endpoints.
        # Never promote an unobserved static parent.
        groups=defaultdict(list)
        for k in obs:groups[events[k]['component']].append(k)
        support={};loc=[]
        for u,ks in groups.items():
            active=[k for k in ks if obs[k]['active']]
            mechanisms=[k for k in ks if obs[k]['role']=='mechanism' and not obs[k]['deploy'] and not obs[k]['prior']]
            indications=[k for k in ks if not obs[k]['deploy'] and not obs[k]['prior'] and obs[k]['symptom']]
            if not (active or mechanisms or indications):continue
            if u!=target and not active and not any(agent13.linked(events[k],events[j]) for k in ks for j in current):continue
            trace=any(agent13.linked(events[k],events[j]) for k in active for j in current)
            starts=[when[k] for k in active+mechanisms+indications]
            first=min(starts)
            propagated=[]
            for downstream in paths[u][1:]:
                candidates=[k for k in groups.get(downstream,[]) if obs[k]['symptom'] and when[k]>=first]
                if candidates:propagated.append(candidates[0])
            changed=[k for k in ks if obs[k]['deploy'] and when[k]<=first]
            factors=[];score=0
            for cond,value,label in [(active,1.0,'Active failure'),(mechanisms,1.2,'Specific failure evidence'),
                    (indications and not active,.42,'Observed impairment'),(u!=target and trace,.7,'Shared request'),
                    (changed,.48,'Preceding change'),(propagated,.8,'Downstream symptoms follow'),
                    (u!=target and latest and first<latest,.28,'Precedes affected operation'),
                    (any(obs[k]['typed'] for k in active),.6,'Structured witness')]:
                if cond:score+=value;factors.append(label)
            refs=unique(mechanisms[:1]+active[:1]+indications[:1]+changed[:1]+propagated[:2]+[routes])
            support[u]=(score,trace,factors,refs)
            loc.append((score,u))
        loc.sort(reverse=True)
        if loc and loc[0][0]>=.95 and (len(loc)==1 or loc[0][0]-loc[1][0]>.22):
            s,u=loc[0];refs=support[u][3]
            self.d.update(location=self.names[u],location_refs=refs)
            step('Localize the fault independently',self.names[u]+' / '+', '.join(support[u][2])+'.',refs)
        return support
    def compare(self,ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
        args=(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes)
        if not self.final:return hybrid12.compare(*args)
        d=self.d
        if conflict or broken:
            d['requests']=['Obtain one ordered blocking span and the conflicting terminal receipts.']
            return {},conflict
        if leaf:
            winners,conflict=hybrid12.compare(*args)
            if not conflict:
                d.update(location=self.names[events[leaf]['component']],location_refs=[leaf,routes])
                if len(winners)==1:
                    (u,f),(_,ks)=next(iter(winners.items()))
                    if (f in ('api','cloud') and typed_family(events[leaf]) and
                            not (evidence14.observe(events[leaf],True) or {}).get('typed')):
                        d['requests'].append('Obtain the initiating error behind the blocked response.')
                        missing.extend(d['requests'])
                        step('Separate endpoint from mechanism','The blocking span locates a service. Its response is a symptom.',[leaf,routes])
                        return {},False
                    d.update(unknown_probability=0.,ranking=[dict(component=self.names[u],family=f,
                        probability=1.,refs=ks+[routes],factors=['Unique explicit blocking endpoint'])])
            return winners,conflict
        obs={}
        for k,e in events.items():
            if e['component'] not in paths or (latest and when[k]>latest):continue
            if current and not any(agent13.compatible(e,events[j]) for j in current):continue
            if 'blocked_by' in e or 'blocked_span_id' in e:continue
            # Use the trusted timestamp. Input metadata is discarded by contract normalization.
            o=evidence14.observe(dict(e,_history14=when[k]<self.cutoff),k in self.active)
            if o:obs[k]=o
        named.clear()
        support=self.localize(obs,events,when,current,latest,target,paths,step,routes)
        def scoped(k,o):
            u=events[k]['component']
            return u in support and (u==target or o['active'] or o['prior'] or
                                      any(agent13.linked(events[k],events[j]) for j in current))
        self.model({k:o for k,o in obs.items() if scoped(k,o)},events,step)
        candidates=defaultdict(list)
        # Region and provider indicators may come from independent sources.
        for k,o in obs.items():
            u=events[k]['component']
            d['observations'].append(dict(ref=k,role=o['role'],component=self.names[u],history=o['prior']))
            if u not in support or o['deploy']:continue
            if u!=target and not o['active'] and not o['prior'] and not any(agent13.linked(events[k],events[j]) for j in current):continue
            if o['scope'] and o['symptom'] and 'cloud' not in o['scores']:
                other=[j for j,v in obs.items() if j!=k and v['wide'] and v['symptom']
                       and v['fragment']!=o['fragment'] and agent13.compatible(events[k],events[j])]
                if other:o['scores']['cloud']=2.6;o['context']=other[0]
            for f,strength in o['scores'].items():
                if o['prior'] and not any(v['active'] and events[j]['component']==u for j,v in obs.items()):continue
                candidates[u,f].append((strength-(1.20 if o['prior'] else .36 if not o['active'] else 0.),k))
        scores=[]
        for (u,f),rows in candidates.items():
            rows.sort(reverse=True);strength,key=rows[0]
            ss,linked,factors,locrefs=support[u];factors=list(factors)
            o=obs[key];ks=[key];typed=o['typed']==f and o['active']
            score=strength+min(.94,ss*.28)
            if o.get('boost')==f:factors.append('Grounded Qwen agreement')
            if o['prior']:factors.append('Earlier same-run context')
            if o.get('context') and f=='cloud':ks.append(o['context']);factors.append('Independent scope observation')
            if u!=target and not linked:score-=.23
            for v,j in rows[1:]:
                if v>=1.5 and obs[j]['fragment']!=o['fragment'] and obs[j]['active'] and agent13.compatible(events[key],events[j]):
                    score+=.36;factors.append('Distinct corroborating observation');ks.append(j);break
            if typed:ks=[key]
            if f=='cloud' and not (o['provider'] or o['scope'] or o['wide']):score=min(score,1.45)
            named[u,f]=ks
            scores.append((score,u,f,ks,typed,linked,factors,locrefs))
        scores.sort(reverse=True)
        base=1.95
        total=exp(base)+sum(exp(row[0]) for row in scores)
        d['unknown_probability']=exp(base)/total
        d['ranking']=[dict(component=self.names[u],family=f,probability=exp(s)/total,refs=unique(ks+lr),
                         factors=fac) for s,u,f,ks,ty,li,fac,lr in scores]
        if scores:
            s,u,f,ks,typed,linked,fac,lr=scores[0]
            margin=s-max(base,scores[1][0] if len(scores)>1 else base)
            step('Compare mechanisms with unresolved alternative',
                 f'{len(scores)} hypotheses. Leading log weight margin {margin:.2f}. These weights are uncalibrated.',unique(ks+lr))
            if margin>=.34 and d['ranking'][0]['probability']>=.38:
                tier=3 if typed and u==target else 2 if linked and u!=target else 1
                if not typed:d['requests'].append(BOOKS[f].seek)
                if u!=target:d['requests'].append('Obtain a blocking span connecting this component to the affected attempt.')
                return {(u,f):(tier,ks)},False
            if len(scores)>1:d['requests'].append('Compare independent failure receipts for the two highest-ranked mechanisms.')
        if any(o['scope'] for o in obs.values()):d['requests'].append('Retrieve regional provider status and a healthy comparison region.')
        if any(o['deploy'] for o in obs.values()):d['requests'].append('Read the deployed diff and a matching pre-change run.')
        d['requests'].append('Retrieve the first failed operation, provider response or exception with request identifiers.')
        missing.extend(d['requests'])
        return {},bool(len(scores)>1 and scores[1][0]>base and scores[0][0]-scores[1][0]<.34)
    def verify_report(self,r,lean):
        hybrid12.verify_report(r,lean)
        r['version']='1.4.0';r['diagnosis14']=self.d
        if self.reviewer:
            q=self.note or {}
            r['qwen']=dict(model=qwen14.REPO,revision=qwen14.REV,sha256=qwen14.SHA,gpu_layers=0,
                runtime='llama-cpp-python '+self.reviewer.version,choice=q.get('choice'),refs=q.get('refs',[]),
                status='skipped' if not q else 'suggested' if q['accepted'] else 'abstained',
                suggestion='Supported reading / '+q['family'] if q.get('accepted') else 'No model weight applied.',
                calls=int(bool(q)),**{k:q.get(k,0) for k in ('prompt_tokens','completion_tokens','total_tokens','elapsed_ms')})
        check=r['evidence_verification']=guard14.check(r,lean)
        self.passes.append((check['formal'],self.d['location']))

def investigate(case,sources=Sources(),lean='auto',*,withdraw=True,reviewer=None):
    planner=Diagnosis(reviewer)
    r=agent11.investigate(case,sources,lean,withdraw=withdraw,planner=planner)
    require(len(planner.passes)==1+len(r['withdrawals']),'Missing evidence checks')
    for w,(formal,location) in zip(r['withdrawals'],planner.passes[1:]):
        w.update(evidence_checked=formal,location=location,location_changed=location!=planner.passes[0][1])
    u=r['usage']
    u.update(qwen_calls=len(planner.cache),**{a:sum(q[a] for q in planner.cache.values()) for a in ('prompt_tokens','completion_tokens')})
    u['tokens']=u['prompt_tokens']+u['completion_tokens']
    if planner.cache:u['model']=qwen14.REPO+' Q4_K_M'
    r['evidence_verification']=guard14.check(r,lean)
    return r
