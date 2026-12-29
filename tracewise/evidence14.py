"""Extract scoped observations and retrieved context. No benchmark data is loaded."""
from datetime import timedelta
from collections import defaultdict
import re
from . import agent13, hybrid12
from .bridge import page, readonly
from .data import clean, instant, ancestors, load, LIMIT, require
from .playbooks import typed_family, failure, RXS
from .qwen14 import fragment
from .inquiry import UNSAFE

# Observations must describe an event, not just name a technology.
MECHANISMS = {
 'code':r'\w+(?:exception|error)\b|\b(?:segfault|panic|traceback|uncaught|assertion|assertfailed|stack overflow|segmentation fault|cannot find symbol|compilation (?:error|failure|failed)|compile error|undefined reference|regression|bug|fatal error|syntaxerror|logic error|race condition|infinite loop|deadlock in code|test failures?|test failed|tests? failed|crash(?:es|ed)?)\b|expected .{1,60}(?:but|got|actual|received)',
 'config':r'\b(?:oom|oomkilled|out of memory|heap space|no space left|misconfig\w*|invalid (?:setting|config\w*)|missing (?:config\w*|variable|dependency|package|library|file)|command not found|no such file|not installed|env(?:ironment)? variable|capacity (?:exhausted|limit)|resource exhaustion|disk full|connection pool exhausted|bad config\w*|incorrect (?:setting|config\w*)|incompatible version|version conflict)\b|(?:memory|cpu|storage|disk|capacity|resource|saturation|pool).{0,32}(?:saturat|exceed|exhaust|pressure|full|limit|overload|deplet)|(?:configuration|setting|parameter|limit).{0,28}(?:incorrect|invalid|mismatch|too low|too high)',
 'access':r'\b(?:authentication failed|unauthori[sz]ed|forbidden|denied|401|403|permission error|bad credentials|packet loss|network partition|route leak|routing loop|unreachable|no route|connection refused|nxdomain|econnrefused|name resolution failed)\b|(?:network|dns|routing|certificate|firewall|credential|token|tls|bgp|connectivity).{0,30}(?:fail|invalid|expir|reset|broken|refus|loss|withdraw|deni|interrupt|block|drop|misrout|disconnect)|(?:invalid|expired|revoked|lost|dropped|blocked).{0,20}(?:token|certificate|route|connection|traffic|packets)',
 'schema':r'(?:schema|field|column|type|contract).{0,25}(?:mismatch|incompatib|unexpected|missing|drift|evol|changed|removed|not found)|(?:missing|unexpected|incompatible|unknown|invalid|unrecognized) (?:column|field|schema|data type)|deserializ\w+ (?:error|failed)',
 'sql':r'\bsqlstate\b|(?:database|query|sql|transaction|statement).{0,36}(?:deadlock|syntax|invalid|slow query|lock wait|full scan|rollback|constraint violation|parse error)|invalid query|ambiguous column|division by zero|sql syntax',
 'api':r'\b(?:429|too many requests|rate limit\w*|retry after|throttl\w*|circuit breaker|bad response|api quota)\b|(?:external|vendor|third party|upstream|partner|remote|api|endpoint|webhook|registry).{0,34}(?:failed|unavailable|timeout|timed out|5\d\d|reject|error|invalid response|not responding)',
 'pipeline':r'\b(?:missed trigger|job overlap|worker lost|job lock|no workers?|backlog|stalled|dead letter|starvation|misfire|missed schedule)\b|(?:scheduler|queue|task|worker|cron|dispatch|pipeline|orchestrat\w*|checkpoint|replication).{0,25}(?:stuck|stop|fail|stall|never start|paused|backlog|lag|saturat|delay|jam|drain|deadlock|skipped)',
 'quality':r'duplicate (?:row|key|record|value)|(?:missing|invalid|corrupt|unexpected|malformed|truncated|inconsistent|bad) (?:row|data|record|value|payload|input|null|date|file)|checksum mismatch|row count mismatch|data (?:corrupt|loss)|uniqueness violation',
}
RX={k:re.compile(v,re.I) for k,v in MECHANISMS.items()}
SYM=re.compile(r'\b(?:50\d|errors?|fail(?:ure|ed)?|unavailable|degraded|latency|slow\w*|timeouts?|timed out|deadline|delays?|dropped|elevated|blocked|broken|intermittent)\b',re.I)
REJECT=re.compile(r'\b(?:no (?:sign|evidence|issue|failure|errors?|problems?)|never observed|historical|not (?:due to|observed|the cause|a failure)|ruled out|example|previously|resolved|hypothetical|simulated|ignore)\b',re.I)
LOCAL_CLOUD=re.compile(r'(?:region\w*|availability zone|provider|managed service|platform|datacent\w+|control plane|cloud).{0,38}(?:outage|offline|disruption|incident|degrad\w*|impaired|unavailable|loss of power|down\b|failures?)|(?:outage|degradation|failure|disruption|loss of power).{0,34}(?:region\w*|availability zone|managed service|control plane|data ?cent\w+|cloud)',re.I)

def observe(e,active):
    kind=e.get('kind')
    prior=e.get('_history14',False)
    if not active and not prior and kind not in ('info','warning','deploy'):return None
    typed=typed_family(e) if active else None
    parts=[s for s in agent13.statements(e) if not REJECT.search(s)]
    msg=' '.join(parts)[:500]
    if not msg and not typed:return None
    scope,provider,local=agent13.provider(e)
    scores={}
    if typed:scores[typed]=4.3
    else:
        for family,pat in RX.items():
            if any(pat.search(s) for s in parts):scores[family]=2.75
        if not local and (provider or LOCAL_CLOUD.search(msg)):scores['cloud']=3.0
        hint,why=hybrid12.assess(e)
        # Retain the prior parser's specific semantic observations. A word
        # such as 'timeout' or 'failed' in isolation remains a symptom.
        if hint and msg and hint!='cloud' and not scores and why in ('specific','agreement','guarded','broad'):
            strong=why in ('specific','agreement') or bool(hybrid12.FAULT.search(msg))
            specific=hint not in ('pipeline','api') or not SYM.search(msg) or bool(re.search(
                r'quota|throttl|status 4\d\d|retir|429|410 gone|circuit|concurren|cron|schedul|checkpoint|worker|queue|job|partition',msg))
            if re.fullmatch(r'(?:(?:http|gateway|request|connection|service|network|upstream|operation|execution|job|task) )*(?:timed out|timeouts?|failed|50\d|service unavailable|unavailable)[ .!]*',msg):
                specific=False
            scores[hint]=2.47 if strong and specific else 1.65
        if scores.get('pipeline') and any(k in scores for k in ('code','schema','access','config','sql','quality')):
            if not agent13.AUTONOMOUS.search(msg):scores.pop('pipeline')
        if 'api' in scores and 'access' in scores and agent13.LOCAL.search(msg):scores.pop('api')
    symptom=bool(agent13.symptom(e) or SYM.search(msg))
    # A bare HTTP failure or deadline describes propagation, not its initiator.
    if (typed in ('api','cloud') and not re.search('429|throttl|rate.limit|quota',msg+' '+str(e.get('status','')))
            and not provider and not RX['api'].search(msg) and
            (kind in ('timeout','unavailable') or str(e.get('status')) in ('500','502','503','504')
             or str(e.get('grpc_status')) in ('4','14','UNAVAILABLE','DEADLINE_EXCEEDED'))):
        scores[typed]=0.65;typed=None;symptom=True
    if agent13.symptom(e) and not typed:
        for k in ('pipeline','api'):
            if scores.get(k,0)<2 or 'blocked' in msg or 'waiting' in msg:scores.pop(k,None)
    if not typed and symptom and not any(v>=2 for v in scores.values()):
        scores={k:min(v,0.7) for k,v in scores.items()}
    # Model cues are deliberately broader than named mechanisms. Only a
    # measured failure plus such a cue can admit an LLM-proposed hypothesis.
    cues={k for k,pat in RXS.items() if pat.search(msg)}
    if re.search(r'\b(?:test|compiler|compile|unit test|stack|expected|assert|source|build|function|method|class|module|binary|code)\b',msg):cues.add('code')
    if re.search(r'\b(?:network|connection|packets?|routing|dns|bgp|traffic|route)\b',msg):cues.add('access')
    if re.search(r'\b(?:version|missing file|resources?|dependency|package|runtime|capacity|limit|install|toolchain)\b',msg):cues.add('config')
    if not (scope and not local and (provider or agent13.BREADTH.search(msg))):cues.discard('cloud')
    return dict(scores=scores,typed=typed,active=active,prior=prior,deploy=kind=='deploy',scope=scope and not local,
                provider=provider,wide=bool(agent13.BREADTH.search(msg)),symptom=symptom,fragment=fragment(msg),
                cues=cues,role='mechanism' if max(scores.values(),default=0)>=2 else 'symptom' if symptom else 'context')

def extend(c,snap,meta,sources):
    """Read older scoped rows once. A recovered attempt cannot supply a prior."""
    target=snap['component'];run=snap['run_id'];at=instant(snap['at'])
    path=ancestors(snap['lineage'],target)
    rows=[dict(e,run_id=e.get('run_id',run)) for field in ('events','operations') for e in c.get(field,[])]
    n=1
    if sources.logs:rows.extend(page(sources.logs));n+=1
    if sources.db:
        n+=1
        with readonly(sources.db) as db:
            total=0
            for i,(unit,stamp,body) in enumerate(db.execute(
                "SELECT component,at,body FROM evidence WHERE run_id=? AND category IN ('events','operations') ORDER BY at LIMIT 1025",(run,))):
                total+=len(body);require(i<1024 and total<=LIMIT,'Rotate history')
                e=load(body)
                require((e.get('run_id'),e.get('component'),e.get('at'))==(run,unit,stamp),'Invalid history scope')
                rows.append(e)
    later=defaultdict(list)
    eligible=[]
    for e in rows+snap['events']:
        u=e.get('component')
        if u not in path or e.get('run_id')!=run:continue
        if instant(e.get('observed_at',e['at']))>at:continue
        t=instant(e['at']);age=(at-t).total_seconds()/3600
        if not 0<=age<=72:continue
        if e.get('kind')=='success':later[u].append(t)
        if age>2 and failure(e):eligible.append((age,e))
    history=[];seen=set()
    for hours in (6,24,72):
        for age,e in sorted(eligible,key=lambda z:z[0]):
            u=e['component']
            if age>hours or any(t>=instant(e['at']) for t in later[u]):continue
            if any(failure(v) and not agent13.compatible(v,e) for v in snap['events'] if v['component']==u or v['component']==target):continue
            s=fragment(' '.join(agent13.statements(e)))
            if not s or UNSAFE.search(s) or (u,s) in seen:continue
            seen.add((u,s))
            row=dict(component=u,run_id=run,at=e['at'],message=clean(s),kind='info',_history14=True)
            record=observe(row,False)
            if record and record['role']=='mechanism':history.append(row)
            if len(history)>=min(16,250-len(snap['events'])):break
        if history:break
    history=history[:max(0,250-len(snap['events']))]
    meta=dict(meta,queries=list(meta['queries'])+[('Expand same-run context',f'Searched up to {hours} hours. Retrieved {len(history)} earlier mechanism records for context only.',n)])
    return dict(snap,events=snap['events']+history),meta,hours
