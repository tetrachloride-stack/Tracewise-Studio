"""Evidence-constrained attribution. The optional review model never votes on diagnosis."""
import re
from . import agent11, agent12, hybrid12, guard13
from .bridge import Sources
from .data import require
from .inquiry import UNSAFE
from .playbooks import typed_family, failure, HEDGE, CLOUD
from .recovery08 import known

# Match concepts, never case, vendor incident, customer, service instance or alert IDs.
def rx(s):
    return re.compile(r'\b(?:'+s+r')\b',re.I)

PROVIDER=rx(r'cloud|managed (?:database|compute|platform|storage|warehouse|cluster|queue|service)|'
    r'provider|hosted service|availability zone|regional (?:service|backend|control plane)|'
    r'control plane|object storage|cloudfront|cloudflare|rds|eks|aks|cosmos db|blob storage')
BREADTH=rx(r'(?:several|multiple|all|other|many|unrelated|different|independent) (?:\w+ ){0,2}'
           r'(?:projects?|customers?|organizations?|accounts?|tenants?|subscriptions?|regions?|zones?|services?)|'
           r'(?:region|zone|fleet|provider|platform|service) wide|cross (?:tenant|region|project)|'
           r'availability zone|regional|across (?:the )?(?:region|zones|projects|accounts|users|tenants|services)|'
           r'(?:provider|service|platform) (?:health|status|advisory)|status (?:page|dashboard)|control plane')
IMPAIR=rx(r'outages?|degrad\w*|unavailab\w+|unhealthy|disrupt\w*|impair\w*|incident|'
          r'down|backend (?:errors?|failures?)|internal (?:server |service |backend )?(?:errors?|failures?)|'
          r'service (?:interruption|failure)|capacity (?:shortage|exhaustion)|elevated (?:error\w*|latency)|'
          r'failures?|failed|errors?|5\d\d|throttl\w*|timeouts?|timed out')
SPECIFIC=rx(r'outages?|disrupt\w*|degrad\w*|impair\w*|service interruption|provider (?:fault|incident)|'
            r'(?:platform|service|provider|regional|backend|internal) (?:side )?(?:failures?|errors?|unavailable)')
LOCAL=rx(r'(?:customer|client|tenant|project|account|user) (?:side |specific )?(?:quota|limit|setting|configuration)|'
         r'permission denied|access denied|forbidden|expired (?:token|certificate)|invalid credentials|'
         r'out of memory|misconfiguration|invalid query|syntax error|invalid configuration|401|403')
NEG=rx(r'not (?:an? |the )?(?:provider|cloud|regional|experiencing|degraded|down|unavailable)|'
       r'no (?:reported |known |active |current )?(?:cloud |regional |provider |platform )?(?:incident|degradation|outage)|'
       r'no (?:evidence|indication) of|unconfirmed|suspect\w*|speculat\w*|possibly|maybe|might|could be')
ROLE=rx(r'upstream|predecessor|prerequisite|parent (?:job|run|step|task|service)|'
        r'input (?:stage|source|feed|task)|dependency|dependencies|producer|dependent service')
WAIT=rx(r'blocked|waiting|waits?|await\w*|failed|missing|stopped|skipped|delayed|unavailable|'
        r'timed out|not (?:finish\w*|run|arriv\w*|complet\w*|start\w*)|not ready|did not|could not|prevent\w*|'
        r'not delivered|no (?:input|data|output|response)|never|cannot|due to|because')
AUTONOMOUS=rx(r'cyclic|cycle|deadlock|cron|missed schedule|scheduler (?:failure|crash\w*)|'
              r'lease expired|heartbeat|checkpoint|watermark|misfire')
WRAPPER=rx(r'50[0234]|timeout|timed out|unavailable|gateway|dependency|upstream|no response|deadline')

def statements(e):
    raw=' '.join(str(e.get(k,''))[:512] for k in ('message','detail','reason'))
    if UNSAFE.search(raw) or '[masked]' in raw or '[untrusted' in raw:return []
    out=[]
    for part in hybrid12.SPLIT.split(raw):
        s=re.sub(r'[_-]+',' ',part.lower()).strip()
        if not s or any(p.search(s) for p in (HEDGE,hybrid12.BACKGROUND,hybrid12.NEUTRAL,NEG)):continue
        out.append(s)
    return out

def provider(e):
    # A named platform and a 503 by themselves do not establish a provider outage.
    scope=fault=False
    excluded=typed_family(e) in ('access','sql','quality','schema','code','config','pipeline')
    svc=str(e.get('service',''))[:120]
    for s in statements(e):
        if LOCAL.search(s):excluded=True
        name=bool(CLOUD.search(svc+' '+s) or PROVIDER.search(svc+' '+s) or hybrid12.VENDOR.search(svc+' '+s))
        breadth=bool(BREADTH.search(s))
        if name or (breadth and SPECIFIC.search(s)):
            scope=True
            if IMPAIR.search(s) and (breadth or SPECIFIC.search(s)):fault=True
    return scope,fault,excluded

def symptom(e):
    return any(ROLE.search(s) and WAIT.search(s) and not AUTONOMOUS.search(s)
               for s in statements(e))

def compatible(a,b):
    return all(not known(a.get(k)) or not known(b.get(k)) or a[k]==b[k]
               for k in ('trace_id','run_id','attempt_id','lifecycle_id'))

def linked(a,b):
    return compatible(a,b) and any(known(a.get(k)) and a[k]==b.get(k)
                                    for k in ('trace_id','operation_id','lifecycle_id'))

def facts(**values):
    return {k:bool(values.get(k,False)) for k in guard13.FIELDS}

class Attribution:
    def __init__(self,lean):
        self.lean=lean
        self.passes=[]

    def prepare(self,c):
        self.used=[]
        self.checks=[]
        return agent12.prepare(c)

    def evaluate(self,reason,refs,**vals):
        verdict=guard13.check(facts(**vals),self.lean)
        self.checks.append(dict(reason=reason,refs=list(dict.fromkeys(refs)),**verdict))
        return verdict

    def family(self,e):
        base=hybrid12.family(e)
        if not failure(e):return base
        scope,fault,exclude=provider(e)
        if scope and fault and not exclude:return 'cloud'
        if base=='cloud':
            # A provider name alone is never an independent witness.
            msg=' '.join(statements(e))
            if LOCAL.search(msg):
                if re.search('denied|forbidden|401|403|credential|token|certificate',msg):return 'access'
                if re.search('query|syntax',msg):return 'sql'
                return 'config'
            if WRAPPER.search(msg) or str(e.get('status','')) in ('408','429','500','502','503','504'):
                return 'api'
            return None
        return base

    def compare(self,ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
        # Called only on an established impact. Explicit blocking pointers have priority.
        def log(a,b,refs):step(a,b,list(dict.fromkeys(refs)))
        for pair in list(named):
            unit,kind=pair
            if kind!='cloud':continue
            good=[]
            for i in named[pair]:
                scope,fault,excluded=provider(events[i])
                permit=self.evaluate('provider evidence',[i],incident=True,provider_scope=scope,
                    provider_fault=fault,direct_exclusion=excluded,conflict=conflict or broken)
                if permit['allow_cloud']:good.append(i)
            if good:
                named[pair]=good
                log('Check provider scope','An active failure names a provider impairment or shared impact. Verify the status timeline independently.',good)
            else:
                del named[pair]
                ranked.pop(pair,None)
        if not (broken or conflict or leaf):
            # Do not turn a dependent wait into a second independent scheduler failure.
            blocked=[i for i,e in events.items() if e['component']==target and failure(e)
                     and latest and when[i]<=latest and symptom(e)]
            for pair,refs in list(named.items()):
                if pair[0]!=target or pair[1] not in ('pipeline','api'):continue
                keep=[i for i in refs if i not in blocked or
                      (typed_family(events[i]) and not WRAPPER.search(' '.join(statements(events[i]))))]
                if len(keep)!=len(refs):
                    log('Separate dependency symptom','Waiting for a predecessor does not identify a scheduler defect.',[i for i in refs if i not in keep])
                if keep:named[pair]=keep
                else:
                    del named[pair]
                    ranked.pop(pair,None)
            # Only the current target failure or earlier scoped wait can connect a dependency.
            # Older waits cannot cross an attempted recovery on this target.
            blocked=[i for i in blocked if any(compatible(events[i],events[t]) for t in current)
                     and not any(e['component']==target and e.get('kind')=='success'
                                 and when[i]<=when[j]<=latest for j,e in events.items())]
            causes=[]
            for pair,refs in list(named.items()):
                unit,kind=pair
                if unit==target:continue
                support=[]
                bridges=[]
                for i in refs:
                    if not latest or when[i]>latest:continue
                    for j in (blocked+current):
                        a,b=events[i],events[j]
                        if when[i]>when[j] or not compatible(a,b):continue
                        if not linked(a,b) and not (j in blocked and when[i]<when[j] and len(paths[unit])==2):continue
                        if any(v['component']==unit and v.get('kind')=='success' and
                               when[i]<=when[k]<=when[j] and compatible(v,a) for k,v in events.items()):continue
                        support.append(i);bridges.append(j)
                        break
                if support:
                    causes.append((pair,list(dict.fromkeys(support)),list(dict.fromkeys(bridges))))
                else:
                    log('Hold coincident upstream error','An earlier error alone does not connect two requests. Check a blocking observation or shared trace.',refs+current+[routes])
                    del named[pair]
                    ranked.pop(pair,None)
            if causes:
                local=[i for (n,k),rr in named.items() if n==target for i in rr
                       if not (k=='api' and WRAPPER.search(' '.join(statements(events[i]))))]
                competing=len(causes)!=1 or bool(local)
                for pair,rr,links in causes:
                    ids=rr+links+[routes]
                    decision=self.evaluate('upstream correlation',ids,incident=True,lineage=pair[0] in paths,
                        causal_link=bool(links),ordered=all(when[i]<=latest for i in rr),
                        upstream_failure=all(failure(events[i]) for i in rr),conflict=competing)
                    if decision['allow_upstream']:
                        shared=any(linked(events[i],events[j]) for i in rr for j in links)
                        log('Trace the dependency failure',
                            'One earlier failed predecessor matches the active dependency path and a shared execution or blocked target. Attribution remains provisional.',ids)
                        return {pair:(2 if shared else 1,rr+links)},False
                if competing:
                    log('Retain competing causes','Several independent mechanisms could explain this failure. Request the blocking span.',current+[routes]+local)
                    missing.append('Identify the blocking span before attributing the incident.')
                    return {},True
        winners,conflict=hybrid12.compare(ranked,named,events,when,current,latest,target,paths,leaf,
                                           broken,conflict,step,missing,routes)
        # An upstream span finding still needs provenance and chronology.
        if leaf and not (broken or conflict) and len(winners)==1:
            (unit,kind),(tier,refs)=next(iter(winners.items()))
            if unit!=target:
                permit=self.evaluate('explicit blocking path',refs+current+[routes],incident=True,
                    lineage=unit in paths,causal_link=events[leaf]['component']==unit,
                    ordered=bool(latest and when[leaf]<=latest),upstream_failure=failure(events[leaf]))
                if not permit['allow_upstream']:return {},False
        return winners,conflict

    def verify_report(self,r,lean):
        hybrid12.verify_report(r,lean)
        r['version']='1.3.0'
        review=self.evaluate('final disposition',[],incident=r['verdict']=='incident',conflict=r['conflict'])
        if r['family']!='unknown' and r['component']!=r['target']:
            require(any(c['allow_upstream'] and set(c['refs']) & set(r['citations']) for c in self.checks),
                    'Missing upstream verification')
        if r['family']=='cloud':
            require(any(c['allow_cloud'] and set(c['refs']) & set(r['citations']) for c in self.checks),
                    'Missing provider verification')
            # Keep service naming provider-neutral for non-GCP evidence.
            def neutral(s):return s.replace('Google Cloud service','Cloud service')
            for k in ('cause','domain','summary'):r[k]=neutral(r[k])
            for item in r['chain']:item['text']=neutral(item['text'])
        r['attribution_verification']=dict(formal=review['formal'],version=review['version'],
            checked_rows=review['checked_rows'],checks=self.checks)
        self.passes.append(review['formal'])

def investigate(case,sources=Sources(),lean='auto',*,withdraw=True,reviewer=None):
    planner=Attribution(lean)
    r=agent11.investigate(case,sources,lean,withdraw=withdraw,planner=planner)
    require(len(planner.passes)==1+len(r['withdrawals']),'Incomplete verification history')
    for w,formal in zip(r['withdrawals'],planner.passes[1:]):w['attribution_checked']=formal
    if reviewer is not None:reviewer.annotate(r)
    require(r['approval']['applied'] is False and r['approval']['executable'] is False,
            'Review boundary violated')
    return r
