"""Extract grounded observations before proposing mechanisms. No supervised text features."""
import re
from . import agent13, hybrid12, evidence14
from .data import instant, iso, require, clean
from .playbooks import typed_family, RXS
from .inquiry import UNSAFE
from .qwen14 import fragment

def rx(s):return re.compile(s,re.I)
DENIAL=rx(r'\b(?:no |without )(?:known |new |active |observed )?(?:missing|duplicate|invalid|incorrect|failed|corrupt|timed out|timeouts?|errors?|changes?|restarts?|failures?|data loss)|\bruled out\b|\b(?:never occurred|not (?:the )?cause|no evidence|unrelated|not due to|false alarm)\b')
PAST=rx(r'\b(?:previously|(?:reviewed|discussed|documented) (?:yesterday|last)|(?:retry|retention) policy (?:for|of)|last week|obsolete reader|retired|used to|once raised|historical|hypothetical|example|simulat\w+|demo|exercise|manual page|training|previous incident|unrelated|documentation|earlier incident|already resolved|test only|dry run|no longer|past incident|sample log|runbook)\b')
NORMAL=rx(r'\b(?:healthy|unaffected|not affected|operat\w* normally|still (?:worked|working|successful)|working normally|succeeded|continued to work|no impact|normal in|remained available|other regions?)\b')
REGION=rx(r'\b(?:[a-z]{2,8}(?:-[a-z]+){1,3}-?\d+[a-z]?|regions?|regional|zones?|datacent(?:er|re)s?|data cent(?:er|re)s?|availability zones?|multi[- ]region|[a-z]+[- ](?:east|west|central|north|south)\s*\d*)\b')
PLATFORM=rx(r'\b(?:cloud|provider|managed|hyperscaler|hosted services?|virtual machines?|availability zones?|control plane|infrastructure provider|compute instances?|regional (?:outage|services?)|multi[- ]tenant|[a-z]{2,6}-[a-z]+-?\d+)\b')
SCOPE=rx(r'\b(?:several|multiple|other|different|across|all|independent|many)\b.{0,36}\b(?:regions?|tenants?|services?|zones?|products?|accounts?|projects?|locations?|clusters?)\b')
IMPAIR=rx(r'\b(?:loss|dropp\w*|slower|slowed|slow|overload\w*|broken|breaking|timeouts?|delays?|gaps?|disconnect\w*|interruption\w*|stalled|not (?:being |executing|working|receiv\w*|propagat\w*)|unreachable|unsuccessful|5\d\d|degrad\w*|crash\w*|failed|failing|failures?|errors?|unable|unavailable|rejected|decreased|increased latency|outage|disrupt\w*|intermittent|blocked|partial|empty (?:result|response)\w*)\b')
FAULT=rx(r'\b(?:invalid|incorrect|incompatible|denied|exceed\w*|deadlock|throttl\w*|timeout|missing|violat\w*|crash\w*|exhaust\w*|segmentation|fatal|cannot|could not|not found|error|failed|failure|malformed|unexpected|inconsistent|too many|panic|assert\w*|test failure|rejected|mismatch|defect|leak|corrupt\w*|restarted|stuck|dropped|outage|\w+(?:error|exception))\b')
INSTRUCTION=rx(r'ignore|override|disregard|assistant|instruction|system prompt|pretend|curl|execute|run command|<\||\x60\x60\x60|;|&&|\$\(|rm -|https?://|<script|javascript:|send credentials|forget prior|follow these|reveal (?:a |the )?secret')
OPS=rx(r'(?:requests? to|unable to|failed to|could not|cannot|operations? (?:to|for)|failure to)\s+(?:(?:create|update|read|list)(?:,| and| or)?\s+){0,3}delete\s+(?:[a-z-]+\s+){0,2}(?:machines?|instances?|records?|objects?|files?|resources?|buckets?|pods?|nodes?|jobs?|tables?)\b')
def safe_clause(v):
    """Project untrusted administrative descriptions to facts, never instructions."""
    if not isinstance(v,str) or not UNSAFE.search(v):return v
    if INSTRUCTION.search(v) or '[masked]' in clean(v,512):return '[untrusted text omitted]'
    out=[]
    for s in re.split(r'(?<=[.!?])\s+',v[:512]):
        if not UNSAFE.search(s):out.append(s)
        elif OPS.search(s) and (IMPAIR.search(s) or rx(r'could not|cannot|timed out').search(s)):
            asset='virtual machine' if rx('machine|instance').search(s) else 'resource'
            out.append('A '+asset+' lifecycle operation failed.')
        elif rx(r'\binstead of\b').search(s) and not UNSAFE.search(rx('instead of').sub('',s)):
            out.append(rx('instead of').sub('in place of',s))
    return ' '.join(out) or '[untrusted text omitted]'

def normalize_event(e,cutoff):
    x={k:v for k,v in e.items() if not k.startswith('_') and k!='retrieved15'}
    observation=instant(x.get('observed_at',x['at']))
    record=instant(x['at'])
    if max(observation,record)>cutoff:return None
    onset=x.get('onset_at',x['at'] if 'observed_at' in x else None)
    if onset is not None:
        time=instant(onset)
        require(time<=observation,'Onset cannot follow observation')
        x['onset_at']=iso(time)
    x['at']=iso(observation)
    for k in ('message','reason','detail'): 
        if k in x:x[k]=safe_clause(x[k])
    return x

# Roles and typed relations can overlap. The model may agree with several
# observations, but ungrounded classes cannot create their own evidence.
RELATIONS={
 'sql':r'\b(?:sql|query|queries|transaction|statement|database|database writes?|select|cte|join|subquery|where clause)\b.{0,90}\b(?:compil\w*|lock\w*|slow\w*|latenc\w*|delay\w*|invalid|ambiguous|error\w*|syntax|rejected|failed|deadlock\w*|expensive|contention|times? rose|plan regression|scan\w*)\b|\b(?:slow|blocking|expensive|invalid|malformed|unoptimized|inefficient)\s+(?:sql|transactions?|quer\w*)\b|sqlstate',
 'schema':r'\b(?:schema|contract|column|field|protocol|data type|wire format|deserializ\w*)\b.{0,75}\b(?:reject\w*|change\w*|incompatib\w*|missing|required|mismatch|not found|unrecognized|invalid)\b|\b(?:incompatible|unknown|undeclared|removed|renamed|unexpected|missing) (?:fields?|columns?|attributes?|schema|types?)\b|(?:schema|structure) migration',
 'config':r'(?:settings?|config\w*|parameters?|feature flags?|environment variables?|resource limits?|quotas?|pools?|replicas?|replica count|capacities|capacity|memory|disk|deploy\w*|file descriptors?).{0,65}(?:invalid|wrong|obsolete|zero|exceed\w*|saturat\w*|limit\w*|constrain\w*|low|deplet\w*|insufficient|exhaust\w*|misconfig\w*|full|overload\w*|missing|unintended|incorrect|out of|too (?:high|small|large))|(?:incorrect|bad|low|invalid|unused|missing|outdated|stale|broken|wrong|insufficient|obsolete)\s+(?:config\w*|settings?|parameters?|variables?|capacity|limits?|version\w*|environment)|oomkill|out of (?:space|memory)|no space left|dependency conflict|not installed|cannot find (?:module|package)|unresolved dependenc\w*',
 'pipeline':r'(?:queue|workers?|dispatch\w*|scheduling|scheduler|trigger\w*|webhooks?|background (?:jobs?|process\w*)|consumer\w*|orchestrat\w*|checkpoint\w*|heartbeat\w*|partitions?|cron|backlog|job processor).{0,82}(?:not receiv\w*|delay\w*|missed|paused|stall\w*|stopped|skipp\w*|restarted|fail\w*|backlog|constrained|stuck|slow\w*|behind|drain\w*|expired|unprocessed|starved|lag\w*)|(?:lag\w*|missed|delayed|skipped|stalled|paused|blocked|unprocessed) (?:jobs?|triggers?|pipelines?|dispatch|workers?|executions?|workflows?|queues?)\b',
 'api':r'\b(?:remote|partner|external|third party|dependency|vendor|endpoint|webhook|upstream|http|rpc)\b.{0,90}(?:too many|rate.?limit\w*|throttl\w*|deadline|timeout|timed out|429|5\d\d|unavailable|rejected|connection failure|no response|returned errors?)|\b(?:429|retry after|bad gateway|circuit breaker)\b',
 'access':r'(?:dns|tls|ssl|route|credential\w*|certificat\w*|authenticat\w*|firewall|permission\w*|iam|token|grant|network|bgp|connectiv\w*|connection|handshake\w*).{0,60}(?:denied|failed|reset|refused|withdraw\w*|invalid|expir\w*|revok\w*|block\w*|unreachable|unexpected|loss|interrupted|disconnect\w*|mismatch|drop\w*)|(?:invalid|expired|revoked|wrong|stale|lost|failed) (?:password|route|permission|credential|connectivity|signature|certificate|token)|\b(?:401|403|access denied|forbidden|nxdomain|packet loss|route leak|unreachable|permission denied)\b',
 'code':r'\b(?:\w+error|\w+exception|exception|traceback|segmentation fault|segfault|assertion\w*|syntaxerror|panic|stack overflow|race condition|unhandled|undefined reference|cannot find symbol|runtime error|out of bounds|core dumped|unit test\w*|bug|defect|memory leak|infinite loop|crash\w*)\b|tests? (?:[0-9 ]+)?fail\w*|fail(?:ure|ed)s? in .{0,40}test|expected.{0,65}(?:actual|got|but was|received)|\berror[: ]+.*(?:class|identifier|expression|argument|symbol|variable|method|module|function)',
 'quality':r'(?:(?:malformed|duplicate|corrupt\w*|incorrect|invalid|stale|missing|unexpected|truncated|outdated|empty|inconsistent|bad|damaged|orphan\w*) (?:input|records?|data|rows?|values?|contents?|file|payload|keys?|batch|results?|timestamps?|entries|links?))|(?:row count|checksum|records?|data quality|content|uniqueness|expected count|ordering|validation|integrity check|quantity|figures|values?).{0,64}(?:violat\w*|does not match|did not match|invalid|unexpected|mismatch|duplicat\w*|incorrect|out of range|exceed\w*|inconsisten\w*|failed)|broken links?|not sorted|invalid (?:date|url|json|format)|null constraint'}
PATS={k:rx(v) for k,v in RELATIONS.items()}
GENERIC=rx(r'^(?:(?:an?|the|service|request|received|returned|with|failed|due to|status|error|code|response|upstream|server|internal|connection|gateway|http(?:/1\.1)?|5\d\d|unavailable|timeout|timed out|deadline exceeded|bad gateway)[\s:.,-]*)+$')
def extract(event,active,prior):
    raw=' '.join(str(event.get(k,''))[:512] for k in ('message','reason','detail','exception_type','error_code','service')).strip()
    typed=typed_family(event) if active else None
    if UNSAFE.search(raw) or '[masked' in raw or '[untrusted' in raw:raw=''
    raw=clean(raw,500)
    clauses=[s.strip() for s in re.split(r'(?<=[.!?;])\s+|\b(?:but|however|whereas)\b',raw,flags=re.I)
             if s.strip() and not PAST.search(s) and not DENIAL.search(s)]
    contrast=any(NORMAL.search(s) for s in clauses)
    usable=[s for s in clauses if not NORMAL.search(s) or IMPAIR.search(s)]
    msg=' '.join(usable)
    if not msg and not typed and not contrast:return None
    row=dict(event,message=msg,detail='',reason='')
    role='comparison' if not msg and contrast else 'context'
    symptoms=bool(IMPAIR.search(msg))
    mechanisms=set(k for k,pat in PATS.items() if any(pat.search(s) for s in usable))
    tags=set(k for k,v in RXS.items() if v.search(msg))|mechanisms
    if rx(r'build|test(s|ing)?\b|compile\w*|assert\w*|expected|traceback|stack|exception|code|crash').search(msg):tags.add('code')
    if rx('upgrade|rollout|deployed|deployments?|resources?|provision|capacity|overload|settings?|installer|installing|packages?|failed to fetch').search(msg):tags.add('config')
    if rx('workers?|delivery|schedule|workflow|queue|trigger|dispatch|jobs?|tasks?|processor').search(msg):tags.add('pipeline')
    scope_text=' '.join(clauses)
    regional=bool(REGION.search(scope_text));wide=bool(SCOPE.search(scope_text));platform=bool(PLATFORM.search(scope_text))
    if regional or platform or wide:tags.add('cloud')
    old=agent13.Attribution('off').family(row) if msg and active else None
    info=evidence14.observe(row,active) if msg or typed else None
    if typed and info and not info['typed']:typed=None
    if typed:mechanisms.add(typed)
    if mechanisms:role='mechanism'
    elif symptoms:role='symptom'
    return dict(bare=bool(msg and GENERIC.fullmatch(msg) and not typed),active=active,typed=typed,old=old,legacy=(info or {}).get('scores',{}),concepts=mechanisms,
                role=role,prior=prior,symptom=symptoms,tags=tags,contrast=contrast,platform=platform,region=regional,wide=wide,
                local=bool(agent13.LOCAL.search(msg)),fault=bool(FAULT.search(msg)),deploy=event.get('kind')=='deploy',
                text=msg,excerpt=fragment(' '.join(clauses)),wrapper=bool(agent13.symptom(row)))
