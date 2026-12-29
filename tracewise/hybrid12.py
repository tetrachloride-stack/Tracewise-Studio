"""Scoped fusion of 1.0 candidates and 1.1 evidence checks. No IDs or labels are features."""
import re
from . import causal10, meaning11
from .playbooks import typed_family, failure, HEDGE, CLOUD, NATIVE
from .inquiry import UNSAFE

# Separate independent statements. Documentation and denials cannot contribute
# to a family. A genuine failure in a contrasting clause can still stand.
SPLIT=re.compile(r'(?:[;\n]+|(?<=[.!?])\s+|(?:,\s*)?\b(?:but|however|whereas|although|yet|instead)\b\s*[:,]?\s*)',re.I)
BACKGROUND=re.compile(
 r'\b(?:runbook|monitoring rules?|alerting rules?|rule update|log format|message template|alert (?:rule|text|description)|reference material|quoted|how to|documentation|documented example|tutorial|sample|mock|fixture|simulat\w*|training|demonstration|playbook|exercise|drill|rehearsal|workshop|manual page|example|meeting|postmortem|guide|handbook|alert template|changelog|glossary|release notes?|dashboard label|checklist|test case|unit test|dry run|test only|ticket|reviewed|reminder|investigation notes?|retrospective|historical|previous incident|prior incident|archive[ds]?|yesterday|last (?:week|month)|known good|healthy|benign|nominal|as (?:planned|intended|expected)|intentionally|success(?:ful|fully)?|succeeded|resolved|recovered|mitigated|cleared|ruled out|discussion|hypothetical|planned|draft|maintenance window|maintenance complete|warning only|informational|false (?:alarm|positive)|will be|might|would|risk of|potential|if (?:the|an?)|confirmed absent|was a test|no longer failing|working normally|working correctly)\b'
 r'|\b(?:no|without|never|zero|0)\s+(?:evidence of |active |new |observed |recent |current |more |further |additional |reported |actual |known |unexpected |detected |an? )?(?:errors?|issues?|incidents?|failures?|outage|retries|timeouts?|exceptions?|signs?|regression|mismatch|schema drift|duplicates?|violations?|permission denials?|loss|breach|anomaly|impact|denials?|changes?|degradation)\b'
 r'|\b(?:not (?:a |an )?(?:problem|error|failure|failing|observed|affected|detected|present|reproduced|related|caused|responsible)|did not (?:fail|occur|cause)|could be (?:the |an? )?(?:cause|related|due|responsible)|(?:was|is|were|are) (?:fine|normal|ok|green)|passed (?:the )?(?:checks?|validation))\b',re.I)
CHANGE=re.compile(r'\b(?:adjusted|revised|updated|increased|raised|configured|discussed|rotated|extended|renewed|changed|planned|added|edited|completed|approved|enabled)\b')
FAULT=re.compile(r'\b(?:\w*(?:error|exception|denied|failed)|failures?|exceed\w*|evict\w*|deni\w*|expired|abort\w*|reject\w*|violat\w*|unavailable|exhaust\w*|could not|cannot|killed|exit\w*|dropped|blocked|revoked|removed|outage|stopped|mismatch|broken|invalid|insufficient|crash\w*|missing|too (?:low|small|large)|incompatible|lost|prevent\w*|incorrect\w*|unable|timed out|refused|unreachable|breach\w*|malformed|incorrect|4\d\d|5\d\d)\b')
NEUTRAL=re.compile(r'\b(?:no|not|without)\s+(?:(?:a|an|any|the|current|active|actual|observed|known|new|further|reported)\s+){0,3}(?:schema|type|data|configuration|field|column|format|contract|policy|resource|network|access|api|provider|permission|service|database|sql|code|system|connection)\s+(?:changes?|drift|mismatch|denied|denial|errors?|issues?|faults?|outage|failure|problem|regression|violation|incident|timeouts?|breach|loss)\b|\b(?:unchanged|no evidence of|not due to|no sign of)\b',re.I)
# Patterns with direct failure semantics resolve collisions between a generic
# word like 'limit' and a mechanism such as rate limiting or worker memory.
STRONG={k:re.compile(r'\b(?:'+s+r')\b',re.I) for k,s in {
'access':r'40[13]|iam|oauth\w*|(?:principal|identity|role|caller|account|token|credentials?) .{0,60}(?:lacks?|no longer|expired|insufficient|revoked|denied|missing|unauthori[zs]ed)|access ?denied|permission ?denied|forbidden|unauthori[sz]ed|credentials?|authentication|expired token|service account|signature (?:invalid|mismatch)|(?:grant|permission|scope)\w* .{0,36}(?:missing|revoked|denied)|dns|nxdomain|tls|firewall|handshake|certificate|network (?:route|unreachable)|connection (?:reset|refused)|no route to host',
'cloud':r'regional (?:outage|degradation|disruption)|(?:managed|cloud) (?:service|provider) (?:outage|unavailable|failure)|availability zone .{0,28}(?:down|outage|unavailable)',
'api':r'429|50[234]|http [45]\d\d|too many requests|retry after|rate limit\w*|circuit breaker|(?:rpc|endpoint|webhook|api|remote call|partner|vendor|upstream service|http|gateway)\b.{0,72}\b(?:timeouts?|timed out|deadline|slow|5\d\d|throttl\w*|refused|unavailable|quota|no response|overload\w*|did not respond|bad response|retries|respond\w*|returned|reject\w*|fail\w*)',
'code':r'traceback|panic|stack (?:trace|overflow)|null ?pointer\w*|segmentation fault|nil pointer|(?:\w+error|\w+exception)|unhandled|uncaught|assertion\w*|index out of (?:range|bounds)|off by one|(?:application|logic|code) (?:bug|defect|regression)|dereferenc\w*|recursion',
'sql':r'sql\w*|query (?:plan|compil\w*|parse\w*|syntax|reject\w*|failed)|syntax error|invalid identifier|ambiguous (?:alias|column)|unrecognized name|join (?:condition|key|predicate)|group by|grouping|window function|aggregate function|(?:select|having|where|from|merge|union) (?:statement|list|clause|expression)|cannot cast|bad cast|subquery|invalid cast|dbt',
'quality':r'duplicat\w*|non unique|not unique|missing (?:rows?|records?|values?)|repeated (?:identifier|id|keys?|rows?|records?)|uniqueness|referential integrity|data quality|invalid (?:date|timestamp|value|enum)|negative (?:\w+ ){0,2}(?:amounts?|weights?|prices?|values?|durations?)|null (?:rate|values?|count)|checksum|empty (?:partition|file|batch)|(?:allowed|valid|acceptable|permitted) (?:set|range|domain)|out of range|completeness|blank (?:values?|fields?|keys?)|corrupt\w* (?:rows?|records?|file)',
'schema':r'schema|deseriali[sz]\w*|contract (?:version|mismatch|change|violation)|(?:payload|record|message) .{0,45}(?:encod\w*|expected|requires|unexpected)|wire format|avro|protobuf|(?:unexpected|missing|required|unknown|renamed|dropped|unrecognized|incompatible) (?:field|column|attribute|property)|(?:field|column|header|attribute|type|payload) .{0,60}(?:absent|missing|renam\w*|removed|incompatible|changed|dropped|disappeared|mismatch|expected|no longer|instead of)|type mismatch',
'config':r'oom\w*|out of (?:memory|space)|memory (?:limit|pressure|budget)|heap|disk (?:full|space|quota)|cpu (?:limit|quota|throttl\w*)|no space left|enospc|resource (?:exhaust\w*|limit)|misconfig\w*|configuration (?:drift|mismatch|error)|invalid (?:configuration|setting|parameter)|(?:wrong|invalid|incorrect|missing|absent) (?:port|setting|value|parameter|configuration)|(?:thread|worker|replica|instance|pool) (?:count|size|limit) .{0,30}(?:zero|0|too low)|environment variable|env var|file descriptor|worker pool|pod (?:evict\w*|killed)|storage full',
'pipeline':r'orchestrat\w*|scheduler|cron|trigger\w*|dependency cycle|circular dependenc\w*|cycle .{0,30}(?:dependenc\w*|prerequisit\w*)|dag|heartbeat|watermark|checkpoint|backfill|(?:job|run|task|worker|queue|batch|step|pipeline|stage|consumer|workflow) .{0,55}(?:skipp\w*|stuck|hung|never|paused|blocked|starv\w*|wait\w*|not (?:run|start\w*)|stalled|backlog|overlap\w*|lock|lease|not launched|not scheduled)|(?:abandoned|orphaned|stale) (?:lease|lock|job|run|reservation)|missed (?:schedule|window|run)',
}.items()}
VENDOR=re.compile(r'\b(?:aws|azure|s3|dynamodb|ec2|lambda|kinesis|redshift|bigquery|snowflake|cloud provider|managed service)\b',re.I)
OUTAGE=re.compile(r'outage|degrad|unavailable|quota|region|zone |capacity|slot|internal error|service disruption|backend|reservation|throttl|not enabled|exhaust|5\d\d|down\b|latency|limit|replica|resource|incident|unhealthy|maintenance',re.I)
IGNORED=re.compile(r'\b(?:[a-z]+ )?(?:job|task|run|step|batch|operation|request|process|pipeline|workload|execution|target|service|action|attempt|stage|check|worker|dispatch|workflow|export|import|validation|processing|delivery|sync|output|incident|activity|system|transaction|update|refresh|publish|publication)\b',re.I)

def _clause(s):
    if (not s or HEDGE.search(s) or BACKGROUND.search(s) or NEUTRAL.search(s)
        or (CHANGE.search(s) and not FAULT.search(s) and not re.search(r'renam\w*|(?:type|field|column|schema) changed|changed (?:the )?(?:schema|type|field|column)',s))):
        return None,'context'
    event={'kind':'failed','message':s}
    broad=causal10.family(event)
    strict=meaning11.family(event)
    hits={k for k,v in STRONG.items() if v.search(s)}
    if 'access' in hits:return 'access','specific'
    if (CLOUD.search(s) or VENDOR.search(s)) and OUTAGE.search(s):return 'cloud','specific'
    if 'cloud' in hits:return 'cloud','specific'
    if 'api' in hits and not ('config' in hits and '429' not in s):return 'api','specific'
    if 'sql' in hits and ('sql' in s or 'query' in s or 'select ' in s):return 'sql','specific'
    if 'code' in hits and not re.search('sqlstate|schema|sql error|conversion error|syntax error',s):return 'code','specific'
    for k in ('sql','quality','schema','config','pipeline','code','api'):
        if k in hits:return k,'specific'
    if broad==strict and broad:return broad,'agreement'
    if broad and strict and broad!=strict:return None,'conflict'
    if broad or strict:
        # Bare references to a service, component or operational action are weak.
        detail=IGNORED.sub(' ',s)
        remaining=re.sub(r'\b(?:fault|unavailable|error|failure|failed|aborted|unexpected|terminated|unknown|nonzero|exit|status|unsuccessful|stopped|ended|other|with|an|a|the|was|is|returned|has|for|of|at|no|details?|\d+)\b','',detail)
        if not re.search(r'\w',remaining):return None,'generic'
        return broad or strict,'broad' if broad else 'guarded'
    return None,'generic'

def _text(raw):
    if UNSAFE.search(raw) or '[untrusted' in raw or '[masked]' in raw:return None,'unsafe'
    pieces=[]
    for c in SPLIT.split(raw):
        s=re.sub(r'[_-]+',' ',c.lower()).strip(' ,.:')
        if s:pieces.append(_clause(s))
    labels={v for v,r in pieces if v}
    if len(labels)>1 or any(r=='conflict' for _,r in pieces):return None,'conflict'
    if not labels:return None,'context' if any(r=='context' for _,r in pieces) else 'generic'
    family=next(iter(labels))
    return family,next(r for v,r in pieces if v==family)

def assess(e):
    typed=typed_family(e)
    if typed:return typed,'structured'
    if not failure(e) or e.get('kind') in NATIVE:return None,'generic'
    if e.get('sqlstate') or e.get('grpc_status') or str(e.get('status','')) in ('401','403','408','429','500','502','503','504'):
        return None,'conflict'
    # Preserve order and contrast markers. Never concatenate a past record
    # into a separate event. Service and exception hints provide local context.
    raw=' '.join(str(e[k])[:512] for k in ('service','exception_type','error_code','message','detail','reason') if e.get(k))
    label,why=_text(raw)
    # A setting name on a failed operation is a pointer to a comparison.
    # Let the graph bind that record to a unique measured mismatch.
    if e.get('setting') and label=='config':return None,'generic'
    return label,why

def family(e):
    return assess(e)[0]

def compare(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes):
    audit={'context':'Ignore quoted, historical, benign or negated language.',
           'conflict':'Distinct explanations lack a unique supported cause.',
           'broad':'The broader 1.0 rules suggest a lead. Confirmation still requires a structured witness.',
           'guarded':'The 1.1 rules suggest a lead. Confirmation still requires a structured witness.',
           'agreement':'Both rule sets agree on a possible mechanism.',
           'specific':'A specific mechanism in the current statement takes precedence over a generic term.'}
    eligible={ref for refs in named.values() for ref in refs}
    for ref,e in events.items():
        if not failure(e):continue
        label,reason=assess(e)
        if reason in audit and (ref in eligible or reason in ('context','conflict')):
            step('Check wording in context',audit[reason],[ref])
    winners,conflict=causal10.compare(ranked,named,events,when,current,latest,target,paths,leaf,broken,conflict,step,missing,routes)
    if not conflict and len(winners)==1:
        (unit,kind),(level,refs)=next(iter(winners.items()))
        if unit!=target and not leaf and level==1:
            seen={events[j].get('trace_id') for j in current if events[j].get('trace_id')}
            keys={events[j].get('trace_id') for j in refs if events[j].get('trace_id')}
            if seen and keys and seen.isdisjoint(keys):
                step('Hold an unrelated request','Timing alone cannot join distinct request identifiers.',refs+current)
                missing.append('Obtain the request mapping between services.')
                return {},False
    return winners,conflict

def verify_report(r,lean):
    from .guard12 import check
    r['version']='1.2.0'
    r['hybrid_verification']=check(r,lean)
