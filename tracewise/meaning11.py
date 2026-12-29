"""Conservative interpretation of observation text. No incident, component,
dataset or answer IDs are features. Structured mechanisms take precedence."""
import re
from . import causal10
from .playbooks import typed_family,HEDGE,CLOUD
from .inquiry import UNSAFE

# An ERROR severity is not a causal claim. Reject negated, retrospective,
# training, documentation, hypothetical and successful messages as witnesses.
CONTEXT=re.compile(
 r'\b(?:how to|runbook|documentation|manual|training|tutorial|documentation|handbook|example|sample|mock|fixture|simulat\w*|exercise|drill|test(?:ing|s)?|playbook|meeting|policy|guideline|ticket|workshop|release notes?|postmortem|dashboard label|alert template|glossary|changelog|maintenance window|scheduled maintenance|previous incident|historical|archive[ds]? log|yesterday|last (?:week|month)|retrospective|review\w*|reminder|expected behavio\w*|as (?:planned|intended|expected)|known good|healthy|benign|nominal|normal(?:ly)?|intentionally|optional|succeeded|successfully|resolved|recovered|mitigated|ruled out|hypothetical|discussion|rehearsal|dry run|planned|draft|rename[ds]?|expired warning|warning only|informational|false positive|false alarm|example only|will be|might|would|could be|risk of|in case of|potential|checklist|if (?:the|a|an)|confirmed absent)\b'
 r'|\b(?:no|without|never|zero|0)\s+(?:evidence of |active |new |observed |recent |current |more |further |additional |reported |actual |known |unexpected |detected |an? )?(?:errors?|issues?|incidents?|failures?|outage|retries|timeouts?|exceptions?|signs?|regression|mismatch|schema drift|duplicates?|violations?|permission|loss|breach|anomaly|impact|denials?|changes?|degradation)\b'
 r'|\bnot (?:a |an )?(?:problem|error|failure|failing|observed|affected|detected|present|reproduced|related)\b'
 r'|\b(?:updated|added|adjusted|increased|raised|changed|configured|disabled|discussed|rotated|extended|renewed)\b.{0,65}\b(?:threshold|setting|interval|policy|documentation|limit|certificate|rule|message|description)\b'
 r'|\b(?:setting|threshold|policy|template|interval|certificate|renewal)\b.{0,60}\b(?:raised|updated|adjusted|changed|complete\w*|extended|renewed|approved|reviewed)\b',re.I)

# Lateral evidence is useful only with an observed mechanism. A bare failed
# operation or unrelated deploy is not enough to choose a family.
RULES={
'access':r'\b(?:40[13]|unauthori[zs]ed|forbidden|eacces|accessdenied|permissiondenied|econnrefused|nxdomain|eai again|handshake|tls|iam|oauth|unreachable|authentication|authorization|dns|certificate|credential|service account|identity|principal|firewall|network route|connection (?:refused|reset|timed out)|no route to host|invalid signature)\b|\b(?:permission|access|login|grant|role|token|request signature|auth|key|scope|identity|secret)\b.{0,65}\b(?:not granted|denied|missing|denial|revoked|reject\w*|fail\w*|expired|insufficient|invalid|turned down|no longer valid|blocked|forbidden|lacks?|refused)\b|\b(?:denied|invalid|missing|insufficient|lacks?|expired|revoked)\b.{0,42}\b(?:access|role|permission\w*|token|credential\w*|scope|grant|key)\b',
'schema':r'\b(?:schema|contract (?:validation|breach|mismatch|rejected|violation)|deseriali[zs]\w*|unexpected column|incompatible type|type mismatch|unknown field|missing (?:required )?(?:field|property|attribute|column)|field type|cannot coerce|wire format)\b|\b(?:column|field|attribute|property|header|payload|producer|feed|key name|record layout)\b.{0,82}\b(?:renam\w*|disappeared|dropped|removed|not (?:found|present)|missing|unknown|absent|type|changed|requires|expected|incompatible|instead of)\b|\b(?:renam\w*|dropped|removed|missing|absent|changed|unexpected|incompatible|required|unrecognized)\b.{0,45}\b(?:field|column|attribute|property|datatype|payload|type|record format)\b',
'sql':r'\b(?:sql\w*|query|syntax error|select statement|invalid identifier|invalid cast|cast error|aggregate function|group by|bad join|dbt|division by zero|table .{0,32}does not exist|column reference|relation .{0,34}does not exist|transform expression|statement failed|cannot cast|unrecognized name)\b',
'code':r'\b(?:traceback|panic|stack trace|stack overflow|segmentation fault|segfault|nil pointer|uncaught|unhandled|index out of bounds|runtime exception|assertion failed|dereference|bug|crashed|unexpected keyword argument|module not found|recursion|off by one|\w+(?:error|exception)|not callable|not subscriptable|null pointer|framework defect|code regression)\b|[.](?:py|java|js|go|cpp|ts)\b.{0,24}\d+',
'quality':r'\b(?:duplicate\w*|repeated (?:key|row|record)|nulls?|empty (?:file|input|partition|record|batch)|negative (?:[\w-]+ ){0,2}(?:weight\w*|balance\w*|price\w*|amount\w*|quantit\w*|value\w*|duration\w*|count\w*)|values? (?:are |is )?negative|missing (?:values?|rows?|records?|keys?)|completeness|cardinality|uniqueness|referential|malformed|invalid (?:date|row|time|value|enum|record|format)|corrupt\w*|checksum|data quality|row count|not unique|out of range|out of bounds value|blank|empty values?|truncated (?:input|file)|orphaned? (?:row|record)|constraint violation)\b',
'pipeline':r'\b(?:scheduler|schedule[ds]?|orchestrat\w*|not triggered|missed trigger|watermark|dag|deadlock|heartbeat|checkpoint|dependency cycle|job lock|cron|lease|backfill|sensor|zombie|upstream task|missed run)\b|\b(?:workflow|job|worker|task|run|pipeline|batch|trigger|operator|step|queue|stage|consumer)\b.{0,50}\b(?:stuck|never (?:started|ran|fired)|starv\w*|hung|did not start|not scheduled|blocked|late|stall\w*|inactive|missed|waiting|not run|overdue|skipped|not launched|no progress|paused)\b',
'config':r'\b(?:misconfigur\w*|out of (?:space|memory)|no space|enospc|evicted|eviction|oom\w*|file descriptor|container|environment variable|disk|heap|memory (?:limit|pressure|allowance|usage|budget|exhausted)|capacity limit|worker pool|configuration (?:drift|mismatch|error)|cpu (?:limit|quota|throttl\w*)|resource (?:limit|exhaust\w*)|pod|kubernetes|volume|filesystem|storage full|mount|wrong port|crashloop\w*|parameter mismatch|inode\w*|invalid config\w*)\b|\b(?:config\w*|setting|variable|flag|limit|parameter)\b.{0,48}\b(?:invalid|wrong|differs|mismatch|unset|drift|incorrect|expected|exceeded|misconfigured|too (?:low|small)|missing)\b',
'api':r'\b(?:429|50[234]|rate (?:limit\w*|cap)|too many requests|request (?:allowance|budget)|quota|retry after|slow down|throttl\w*|circuit break\w*|bad gateway|gateway timeout|provider outage|service unavailable|deadline exceeded|api error|remote call|upstream timeout|http 5\d\d)\b|\b(?:endpoint|partner|api|vendor|provider|gateway|http|remote|third party|webhook|upstream service|external service|request)\b.{0,66}\b(?:unavailable|reject\w*|timeouts?|time[ds] out|fail\w*|overload\w*|exhausted|backoff|capacity|refus\w*|not responding|error\w*|slow|5\d\d)\b',
}
RULES={k:re.compile(v,re.I) for k,v in RULES.items()}
def body(e):
    raw=' '.join(str(e.get(k,''))[:512] for k in ('exception_type','error_code','detail','message','reason','status','service'))
    return re.sub(r'[_-]+',' ',raw.casefold()).strip()

def family(e):
    typed=typed_family(e)
    if typed:return typed
    if e.get('kind') in ('config','schema','quality'):return None
    s=body(e)
    if not s or '[untrusted' in s or UNSAFE.search(s) or CONTEXT.search(s) or HEDGE.search(s):return None
    tags={k for k,v in RULES.items() if v.search(s)}
    if 'access' in tags and ('config' not in tags or re.search(r'\b(40[13]|forbidden|auth\w*|denied|certificate|permission)\b',s)):
        return 'access'
    if CLOUD.search(s) and re.search(r'outage|degrad|unavailable|quota|region|zone |capacity|slot|resource|internal error|service disruption|backend|reservation|throttl|not enabled|exhausted|5\d\d|down\b|latency|limit',s):
        return 'cloud'
    if 'code' in tags and re.search(r'\b(?:\w+(?:error|exception)|traceback|null pointer|panic|stack trace)\b',s) and not re.search('sqlstate|sql error|syntaxerror.*(?:query|sql)',s):return 'code'
    if 'sql' in tags and re.search(r'sql|query|syntax|cast|dbt|statement',s):return 'sql'
    if 'schema' in tags:return 'schema'
    for k in ('quality','config','pipeline','api','code','sql','access'):
        if k in tags:return k
    return None

def compare(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
    for ref,e in events.items():
        if CONTEXT.search(body(e)) and not typed_family(e):
            step('Exclude contextual language','The record describes a qualification, benign context or past event. Its severity alone cannot identify a cause.',[ref])
    winners,conflict=causal10.compare(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes)
    if not conflict and len(winners)==1:
        (unit,kind),(level,refs)=next(iter(winners.items()))
        # Reject a purely coincident branch if its observed request is explicitly different.
        if unit!=target and not leaf and level==1:
            seen={events[j].get('trace_id') for j in current if events[j].get('trace_id')}
            keys={events[j].get('trace_id') for j in refs if events[j].get('trace_id')}
            if seen and keys and seen.isdisjoint(keys):
                step('Hold an unrelated request','Timing alone cannot join the two distinct request identifiers.',refs+current)
                missing.append('Obtain the request mapping between services.')
                return {},False
    return winners,conflict
