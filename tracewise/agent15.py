"""Evidence-preserving, multi-hypothesis incident investigation with a calibrated review gate."""
from collections import defaultdict
from math import exp
from datetime import timedelta
from pathlib import Path
from . import agent11,agent12,agent13,agent14,hybrid12,evidence14,semantics15 as sem,calibration15 as cal
from . import retrieve15,guard15,triage
from .agent14 import unique
from .data import instant,require
from .bridge import Sources,page
from .playbooks import failure,BOOKS
from .qwen14 import fragment

class Diagnosis(agent14.Diagnosis):
    tracks_time=True
    def prepare(self,c):
        cutoff=instant(c['at'])
        c=dict(c)
        for key in ('events','operations'):
            c[key]=[x for e in c.get(key,[]) if (x:=sem.normalize_event(e,cutoff)) is not None]
        self.reads=[];self.facts=[];self.symptoms=[];self.candidates=[]
        return super().prepare(c)

    def refine(self,r,c,snap,meta,fired,lean,sources):
        self.final=True;self.cutoff=instant(snap['at'])-timedelta(hours=2)
        # External source adapters may have preserved additional event times.
        filtered=[]
        for e in snap['events']:
            if 'observed_at' in e or 'onset_at' in e:
                if instant(e.get('observed_at',e['at']))>instant(snap['at']):continue
                if 'onset_at' in e:require(instant(e['onset_at'])<=instant(e['at']),'Invalid event interval')
            filtered.append(e)
        snap=dict(snap,events=filtered)
        if not r['conflict'] and r['cause_status']!='confirmed':
            snap,meta,self.reads=retrieve15.fetch(c,snap,meta,None)
            if not any(failure(e) and (sem.extract(e,True,False) or {}).get('role')=='mechanism' for e in snap['events']):
                snap,meta,self.d['window_hours']=evidence14.extend(c,snap,meta,sources)
        return triage.diagnose(snap,meta,fired,lean,planner=self)

    def semantic_vote(self,obs,events,target):
        if not self.reviewer:return None
        eligible=[]
        for ref,o in obs.items():
            if not o['excerpt'] or o['typed'] or o['prior'] or o['deploy'] or o['role']=='comparison':continue
            if not (o['active'] or o['fault'] or o['concepts'] or o['symptom'] or o['retrieved']):continue
            # Select informative non-duplicate excerpts, independent of ID and model.
            importance=(int(bool(o['concepts']))*3+int(o['active'])+int(o['fault'])+int(bool(o['retrieved']))+
                        int(bool(o['region'] and o['symptom']))+int(o['contrast']))
            channel='dependency' if events[ref]['component']!=target else 'target'
            block=fragment(channel+' '+o['excerpt'])[:128]
            if block:eligible.append((-importance,block,ref))
        keys=[];blocks=[]
        for _,s,k in sorted(eligible):
            if s in blocks:continue
            keys.append(k);blocks.append(s)
            if len(blocks)==4:break
        if not keys:return None
        prompt=tuple(blocks)
        if prompt not in self.cache:self.cache[prompt]=self.reviewer.choose(blocks)
        result=self.cache[prompt]
        import hashlib,json
        return dict(result,ref=keys[result['index']],digest=hashlib.sha256(json.dumps(blocks).encode()).hexdigest())

    def compare(self,ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
        args=(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes)
        if not self.final or conflict or broken or leaf:
            winners,state=super().compare(*args)
            if self.final and self.d['ranking']:
                self.candidates=[dict(x,sources=['pointer'],score=6.,specific=True,independent=True,active=True,
                    history_only=False,weak=False,linked=True) for x in self.d['ranking']]
            return winners,state
        named.clear()
        obs={};groups=defaultdict(list);d=self.d
        for k,e in events.items():
            u=e['component']
            if u not in paths or 'blocked_by' in e or 'blocked_span_id' in e:continue
            if current and not any(agent13.compatible(e,events[j]) for j in current):continue
            if failure(e) and k not in self.active:continue
            if e.get('kind')=='success':continue
            prior=when[k]<self.cutoff
            onset=instant(e['onset_at']) if e.get('onset_at') else None
            late=bool(latest and when[k]>latest)
            if latest and onset and onset>latest:
                step('Exclude subsequent onset','The event began after the affected operation.',[k]);continue
            if late and (e.get('kind')=='deploy' or (not onset and agent13.linked(e,events[current[0]]) and u==target)):continue
            o=sem.extract(e,k in self.active,prior)
            if not o:continue
            o.update(retrieved=e.get('retrieved15'),late=bool(late and not onset),onset=onset,component=u)
            if late:step('Separate observation and onset','Earlier onset documented.' if onset else
                'Late discovery without onset can supply context only. Request a time interval.',[k])
            obs[k]=o;groups[u].append(k)
            d['observations'].append(dict(ref=k,role=o['role'],component=self.names[u],history=prior))
            self.facts.append(dict(ref=k,component=self.names[u],role=o['role'],observed_at=e['at'],
                onset_at=e.get('onset_at'),timing='late clue' if o['late'] else 'historical' if prior else 'current',
                concepts=sorted(o['concepts']),regional=o['region'],comparison=o['contrast'],channel=o['retrieved']))
            if o['symptom']:self.symptoms.append(dict(component=self.names[u],refs=[k]))
        active_target=bool(current)
        support={};location=[]
        for u,ks in groups.items():
            active=[k for k in ks if obs[k]['active'] and not obs[k]['prior'] and not obs[k]['late']]
            linked=[k for k in ks if any(agent13.linked(events[k],events[j]) for j in current)]
            records=[k for k in ks if obs[k]['retrieved'] and not obs[k]['late'] and (obs[k]['fault'] or obs[k]['symptom'])]
            if not active and not records and not (u==target and active_target) and not linked:continue
            incident=active+records
            direct=[k for k in incident if obs[k]['typed']]
            mechanism=[k for k in ks if obs[k]['role']=='mechanism' and not obs[k]['late'] and not obs[k]['prior'] and
                       not obs[k]['deploy'] and (k in incident or obs[k]['fault'])]
            prior_change=[k for k in ks if obs[k]['deploy'] and any(when[k]<when[j] for j in incident)]
            earlier=[k for k in incident if latest and (obs[k]['onset'] or when[k])<latest]
            prop=[k for k in current if k in obs and obs[k]['symptom'] and u!=target]
            attrs=[];points=0.
            for cond,inc,reason in [(active,1.,'Active failure'),(records,.55,'Additional source'),(mechanism,.93,'Specific observation'),
                  (direct,.9,'Structured witness'),(prior_change,.43,'Earlier change'),(u==target,.24,'Target impact'),
                  (u!=target and linked,.88,'Correlated identity'),(u!=target and earlier and prop,.66,'Earlier dependency impairment')]:
                if cond:points+=inc;attrs.append(reason)
            lr=unique(direct[:1]+mechanism[:1]+active[:1]+records[:1]+prior_change[:1]+linked[:1]+earlier[:1]+prop[:1]+[routes])
            support[u]=(points,bool(linked and u!=target),attrs,lr)
            if points>=.85:location.append((points,u))
        location.sort(reverse=True)
        if location and (len(location)==1 or location[0][0]-location[1][0]>=.22):
            _,u=location[0]
            d.update(location=self.names[u],location_refs=support[u][3])
            step('Estimate location independently',self.names[u]+' / '+', '.join(support[u][2]),support[u][3])
        # A later report can contribute a hypothesis even if its onset is unknown.
        # Alone it cannot establish a preceding event or a structured witness.
        eligible={k:o for k,o in obs.items() if o['component'] in support or (o['late'] and o['active'])}
        vote=self.semantic_vote(eligible,events,target)
        rows=defaultdict(list)
        for k,o in eligible.items():
            u=o['component']
            if o['deploy'] or not o['text'] and not o['typed']:continue
            if o['prior'] and not any(obs[j]['active'] for j in groups[u]):continue
            if not o['active'] and not o['retrieved'] and not (o['fault'] or o['concepts']):continue
            if u!=target and not (o['active'] or o['retrieved'] or o['prior'] or any(agent13.linked(events[k],events[j]) for j in current)):continue
            sources=defaultdict(set);weights={};refs=defaultdict(list)
            def add(f,weight,reason,more=()):
                if f not in BOOKS:return
                weights[f]=max(weight,weights.get(f,0.));sources[f].add(reason);refs[f].extend(more)
            if o['old']:add(o['old'],2.04,'parser13')
            for f,val in o['legacy'].items():add(f,min(val,2.65),'parser14')
            for f in sorted(o['concepts']):add(f,2.63,'semantic')
            if o['typed'] and not o['late'] and not o['prior']:add(o['typed'],4.9,'structured')
            comparisons=[j for j,v in obs.items() if j!=k and (v['contrast'] or v['wide']) and not v['prior']
                         and agent13.compatible(events[k],events[j])]
            scope=[j for j,v in obs.items() if j!=k and v['region'] and not v['prior'] and agent13.compatible(events[k],events[j])]
            regional=o['region'] or bool(scope)
            distributed=(o['contrast'] or o['wide'] or bool(comparisons))
            cloud=(o['platform'] and (distributed or regional) or regional and distributed)
            if o['symptom'] and not o['local'] and cloud:
                add('cloud',2.69 if distributed else 2.16,'comparison',unique(scope[:1]+comparisons[:1]))
            if o['old']=='cloud' and not o['local'] and (o['platform'] or regional):add('cloud',2.73,'semantic')
            if 'cloud' in weights and (o['local'] or not (cloud or o['platform'] or o['old']=='cloud' or o['typed']=='cloud')):
                weights['cloud']=min(weights['cloud'],.72)
            if o['wrapper']:
                for f in ('api','pipeline'):
                    if f in weights and f!=o['typed'] and not agent13.AUTONOMOUS.search(o['text']):weights[f]=min(weights[f],1.22)
            if o['symptom'] and not o['concepts'] and not o['typed']:
                for f in weights:
                    if f!='cloud' and not o['fault']:weights[f]=min(weights[f],1.35)
            # Preserve owner-specific mechanisms when a generic exception or remote rejection coexists.
            if 'sql' in o['concepts'] and 'code' in weights and not o['typed']:
                weights['code']-=.95
            if 'schema' in o['concepts'] and 'api' in weights and not o['typed']:
                weights['api']-=.90
            if 'access' in o['concepts'] and 'api' in weights and not o['typed']:
                weights['api']-=.54
            if 'pipeline' in weights and (o['concepts']-{'pipeline','api'}) and not o['typed'] and not agent13.AUTONOMOUS.search(o['text']):
                weights['pipeline']-=.67
            if vote and vote['ref']==k:
                f=vote['family']
                backed=f in weights or (f in o['tags'] and (o['fault'] or o['symptom'] or o['retrieved']))
                if f=='cloud':backed=backed and not o['local'] and (cloud or o['old']=='cloud')
                if f!='unknown' and not o['bare'] and backed and not o['late'] and (not o['typed'] or f==o['typed']):
                    if f not in weights:add(f,1.65,'semantic')
                    sources[f].add('qwen')
                    weights[f]+={'cause':.76,'effect':.16,'context':.24}[vote['role']]
            for f,v in weights.items():
                if len(sources[f]-{'qwen'})>=2:v+=.18
                if o['bare'] and 'comparison' not in sources[f]:v=min(v,.55)
                if o['prior']:v-=1.32
                elif o['late']:v-=1.08
                elif not o['active'] and not o['retrieved']:v-=.40
                if o['retrieved']:v+=.09
                rows[u,f].append((v,k,sources[f],refs[f]))
        if vote:
            k=vote['ref'];f=vote['family']
            accepted=any(j==k and 'qwen' in s for _,j,s,_ in rows.get((obs[k]['component'],f),[]))
            self.note=dict(vote,accepted=accepted,refs=[k])
            d['qwen'].append(dict(family=f,refs=[k],accepted=accepted,role=vote['role'],digest=vote['digest']))
            step('Check the model reading',f+' / '+vote['role']+' / '+('supported' if accepted else 'insufficient independent support'),[k])
        scored=[]
        for (u,f),items in rows.items():
            items.sort(key=lambda v:(-v[0],v[1]));s,k,src,context=items[0]
            o=obs[k];src=set(src)
            points,linked,why,locrefs=support.get(u,(0.,False,[],[routes]))
            why=list(why);ks=[k];extra=list(context)
            direct=o['typed']==f and 'structured' in src
            corroborated=False
            for v,j,src2,r2 in items[1:]:
                if 'qwen' in src2:
                    src.update(src2);ks.append(j)
                if v>=1.65 and obs[j]['text']!=o['text'] and not obs[j]['prior'] and not obs[j]['late'] and agent13.compatible(events[k],events[j]) and not corroborated:
                    if bool(o['retrieved'])!=bool(obs[j]['retrieved']) or bool(events[k].get('level'))!=bool(events[j].get('level')):
                        s+=.36;corroborated=True;ks.append(j);src.update(src2);extra.extend(r2);why.append('Independent channel')
            if 'qwen' in src:why.append('Cited model agreement')
            if 'comparison' in src:why.append('Scope or matched contrast')
            if o['late']:why.append('Observation after impact with unknown onset')
            if u!=target:
                src.add('graph')
                if not linked:s-=.13
            s+=min(points*.18,.62)
            if o['late'] or o['prior']:s=min(s,1.8)
            ks=unique(ks);named[u,f]=ks
            specific=f in o['concepts'] or 'comparison' in src or direct
            candidate=dict(family=f,component=self.names[u],score=round(s,5),sources=sorted(src),refs=unique(ks+extra+locrefs),
                    specific=specific,independent=corroborated,active=o['active'],history_only=o['late'] or o['prior'],
                    weak=bool(o['symptom'] and not specific),linked=linked,factors=why)
            scored.append((candidate,u,ks,direct))
        scored.sort(key=lambda z:(-z[0]['score'],z[0]['family'],z[1]))
        self.candidates=[r[0] for r in scored]
        base=1.75
        total=sum(exp(x['score']) for x in self.candidates)+exp(base)
        d['unknown_probability']=exp(base)/total
        for x in self.candidates:
            x['probability']=exp(x['score'])/total
            d['ranking'].append({key:x[key] for key in ('family','component','probability','refs','factors')})
        if scored:
            top,u,ks,direct=scored[0];f=top['family']
            runner=scored[1][0]['score'] if len(scored)>1 else base
            margin=top['score']-max(base,runner)
            p=cal.predict(self.candidates)['probability']
            step('Compare supported mechanisms',f'{len(scored)} candidates. Margin {margin:.2f}. Estimated family accuracy {p:.2f} on development data.',top['refs'])
            tied=bool(len(scored)>1 and runner>=base and margin<.19)
            if not tied and margin>=.19 and p>=.48 and not top['history_only']:
                tier=3 if direct and u==target else 2 if top['linked'] else 1
                if tier<3:d['requests'].append(BOOKS[f].seek)
                if u!=target:d['requests'].append('Verify the dependency with an ordered blocking span.')
                return {(u,f):(tier,ks[:1] if tier==3 else ks)},False
            d['requests'].extend(BOOKS[i['family']].seek for i in self.candidates[:2])
        else:tied=False
        if any(o['region'] or o['platform'] for o in obs.values()):d['requests'].append('Compare the identical operation in a healthy region and check provider status at onset.')
        if any(o['late'] for o in obs.values()):d['requests'].append('Determine whether the late observation overlaps the incident onset.')
        d['requests']=unique(d['requests']+['Request the first failing operation and the original request identity.'])
        missing.extend(d['requests'])
        return {},tied

    def verify_report(self,r,lean):
        hybrid12.verify_report(r,lean)
        r['version']='1.5.0';r['diagnosis14']=self.d
        r['diagnosis15']=dict(candidates=self.candidates,cutoff=r['at'],model_votes=self.d['qwen'],
                calibration=cal.predict(self.candidates),symptoms=self.symptoms,
                retrieval=[dict(purpose=e['channel'],refs=[e['ref']]) for e in self.facts if e['channel']],
                lookups=[dict(action=a,result=b) for a,b,_ in self.reads],facts=self.facts)
        if self.reviewer:
            q=self.note or {}; spec=self.reviewer.spec
            r['qwen']=dict(model=spec['repo'],revision=spec['rev'],sha256=spec['files'][0][2],
                shards=[f[2] for f in spec['files']],gpu_layers=0,runtime='llama-cpp-python '+self.reviewer.version,
                choice=q.get('choice'),role=q.get('role'),refs=q.get('refs',[]),
                status='skipped' if not q else 'suggested' if q['accepted'] else 'abstained',
                suggestion='Supported reading / '+q['family'] if q.get('accepted') else 'No model weight applied.',
                calls=int(bool(q)),**{k:q.get(k,0) for k in ('prompt_tokens','completion_tokens','total_tokens','elapsed_ms')})
        check=r['evidence_verification']=guard15.check(r,lean)
        self.passes.append((check['formal'],self.d['location']))

def investigate(case,sources=Sources(),lean='auto',*,withdraw=True,reviewer=None,catalog=None):
    case=agent11.adapt(case)
    # Apply the time boundary before graph inference as well as before ranking.
    cutoff=instant(case['at'])
    def temporal(view):
        view=dict(view)
        for field in ('events','operations'):
            if field in view:view[field]=[e for e in view[field] if max(instant(e['at']),instant(e.get('observed_at',e['at'])))<=cutoff]
        return view
    case=temporal(case)
    if 'probes' in case:case['probes']=[temporal(x) for x in case['probes']]
    if catalog:
        rows=list(case.get('catalog15',[]))
        for e in page(catalog):
            if e.get('run_id')==case.get('run_id'):
                require(len(rows)<256,'Too many follow-up records for a single run')
                rows.append(e)
        case=dict(case,catalog15=rows)
    planner=Diagnosis(reviewer)
    r=agent11.investigate(case,sources,lean,withdraw=withdraw,planner=planner)
    require(len(planner.passes)==1+len(r['withdrawals']),'Missing evidence checks')
    for w,(formal,location) in zip(r['withdrawals'],planner.passes[1:]):
        w.update(evidence_checked=formal,location=location,location_changed=location!=planner.passes[0][1])
    u=r['usage']
    u.update(qwen_calls=len(planner.cache),**{a:sum(q[a] for q in planner.cache.values()) for a in ('prompt_tokens','completion_tokens')})
    u['tokens']=u['prompt_tokens']+u['completion_tokens']
    if planner.cache:u['model']=reviewer.spec['repo']+' Q4_K_M'
    r['evidence_verification']=guard15.check(r,lean)
    return r
