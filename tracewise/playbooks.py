"""Mechanism probes and human review plans. No incident names or executable actions."""
import re
from dataclasses import dataclass
from .inquiry import signature, UNSAFE
from .policy import ACTIONS


@dataclass(frozen=True)
class Book:
    title: str
    cues: str
    seek: str
    proposal: str
    risk: str
    validate: str
    rollback: str


BOOKS = {}


def add(key, title, cues, seek, policy):
    response = ACTIONS[policy][2:] if isinstance(policy, str) else policy
    BOOKS[key] = Book(title, cues, seek, *response)


add('pipeline', 'Pipeline orchestration',
    r'schedul|orchestrat|sensor|trigger|watermark|checkpoint|\bdag\b|backfill|heartbeat|\blease\b|stall|stuck|no progress|deadlock|job lock|cursor|offset|backlog|dispatch|task queue|worker lost|no worker|partition (?:late|missing)|job (?:skipped|never)|did not (?:start|run)|cron|no run|run overlap|job dependency|dependency cycle|missed run|run window|job paused|missed deadline',
    'Verify run transitions, scheduler ownership and the last completed partition.',
    ('Review the first incomplete stage and propose an idempotent replay from its last verified checkpoint.',
     'A second dispatch could duplicate accepted items.',
     'Simulate one partition and compare keys and checkpoint movement.',
     'Keep the original checkpoint and retain the last complete partition.'))
add('schema', 'Schema or data contract',
    r'schema|contract version|deserializ|incompatible (?:field|column|type)|(?:missing|renamed|unexpected|unknown|required|absent) (?:field|column|attribute)|(?:field|column|attribute) .{0,38}(?:missing|changed|absent|expected|removed|not found|incompatible)|(?:type|field|column|wire format) (?:mismatch|drift|change)|avro|protobuf|parquet type|nullability|type promotion',
    'Compare producer and reader types, nullability and deployed schema versions.', 'schema')
add('sql', 'SQL or transformation',
    r'\bsql|syntax|(?:query|statement) (?:invalid|failed|parse|rejected|plan)|invalid query|unrecognized name|division by zero|divide by zero|join (?:key|condition|fan|cardinality)|ambiguous (?:name|column)|\bcast\b|group by|aggregate|window function|grouping|relation .{0,30}does not exist|invalid identifier|alias|subquery|merge statement|numeric overflow|transform expression|query compilation',
    'Inspect query revision, plan and input types for the failing transformation.', 'sql_error')
add('cloud', 'Cloud service',
    r'backend|unavailable|outage|service (?:error|degrad|unhealthy)|capacity|quota|slot|reservation|region|location|zone|service disruption|resource exhausted|internal error|maintenance|degrad|throttl|misconfig|not enabled|replica|worker pool|backenderror|capacity|project limit',
    'Compare regional service health, project quotas and effective resource settings.',
    ('Check provider health and compare with a healthy regional baseline before proposing a scoped correction.',
     'Failover may change cost or data residency.',
     'Check a read-only probe and a comparable job in the same region.',
     'Retain the original regional route and known-good resource settings.'))
add('access', 'Identity, permissions or connectivity',
    r'authentica|authori[sz]|permission|\biam\b|credential|forbidden|denied|grant|access (?:control|revoked)|token (?:expired|invalid)|expired token|certificate|\btls\b|\bdns\b|name resolution|connection (?:refused|reset|rejected|timed out)|network (?:route|unreachable)|no route|firewall|handshake|socket|unreachable|econn|nxdomain|access policy|invalid signature|scope missing',
    'Check caller identity, access policy, certificates and network path.',
    ('Compare the caller identity and network route with a known-good request. Review a narrowly scoped policy or route correction.',
     'A broader grant may expose unrelated data.',
     'Simulate denied and permitted requests or use a non-writing connectivity probe.',
     'Retain the prior approved policy and network route.'))
add('config', 'Infrastructure or configuration',
    r'config|setting|environment variable|disk|memory|\boom|evict|cpu limit|container|resource limit|out of space|volume|replica|wrong port|worker pool|thread pool|mount|no space|file descriptor|\bpod\b|kubernetes|heap|storage full|capacity limit|parameter|env var|resource exhausted|inode|flag mismatch',
    'Compare the runtime value against the deployed contract and resource limits.', 'config')
add('api', 'API or upstream dependency',
    r'http|429|retry.after|rate.?limit|throttl|endpoint|response (?:code|status)|too many requests|\bapi\b|gateway|circuit breaker|service unavailable|bad response|timeout|timed out|upstream service|request deadline|quota|remote (?:service|call)|vendor|partner|rpc|webhook',
    'Inspect provider status, request timing, idempotency and retry headers.',
    ('Review provider recovery, retry spacing and concurrency. Check idempotency before proposing any replay.',
     'Retries can amplify load or duplicate accepted requests.',
     'Validate a read-only probe and compare error rates, queue age and duplicate counts.',
     'Keep the prior request limits and pause any proposed replay.'))
add('quality', 'Source data quality',
    r'duplicate|malformed|invalid (?:record|date|value|row|timestamp|payload)|out of range|negative (?:weight|amount|value|quantity)|empty (?:file|batch|input|partition|extract)|data quality|(?:unexpected|disallowed) (?:value|null)|\bnulls?\b|uniquen|referential|orphan|checksum|corrupt|outlier|truncated|missing (?:row|key|record)|row count|invalid enum|constraint violation|blank|stale data|invalid character',
    'Compare source constraints and unique keys with the declared scope.', 'quality')
add('code', 'Framework or application defect',
    r'exception|traceback|panic|assert|segmentation|stack (?:trace|overflow)|index out|out of bounds|undefined|nullpointer|nil pointer|dereferenc|off.by.one|infinite loop|regression|recursi|logic (?:error|bug)|\bbug\b|invariant|importerror|module not found|[a-z]+error\b|classnotfound|no such method|crash|dividebyzero|overflowerror|unhandled|library version|dependency conflict|framework|unsupported operation',
    'Inspect the failing frame, framework version and deployed code revision.',
    ('Propose a regression test for the failing input and a minimal change at the verified execution site.',
     'A new branch can change successful paths.',
     'Reproduce on the deployed version and replay boundary cases.',
     'Keep the previous known-good artifact and dependency lock.'))


CLOUD = re.compile(r'\bgcp\b|google cloud|bigquery|cloud (?:run|storage|functions|sql|composer|tasks|spanner)|pub.?sub|\bgcs\b|dataflow|dataproc|bigtable|\bgke\b|googleapis|spanner|cloudsql|cloudrun', re.I)
NATIVE = {'schema':'schema', 'quality':'quality', 'sql_error':'sql', 'permission_denied':'access',
          'rate_limited':'api', 'unavailable':'api', 'timeout':'api', 'config':'config',
          'reconciliation':'quality'}
RXS = {k:re.compile(b.cues, re.I) for k,b in BOOKS.items()}
FAILED = {'failed','failure','error','fatal','late'} | set(NATIVE)
HEDGE = re.compile(r'\b(?:ruled out|hypothetical|no error|not caused|example only|resolved|possible cause|suspected|unrelated|not (?:a |an )?(?:timeout|permission|denied)|no timeout)\b', re.I)


_GRPC = {
    '4':'api', '7':'access', '8':'api', '14':'api', '16':'access',
    'UNAUTHENTICATED':'access', 'PERMISSION_DENIED':'access', 'UNAVAILABLE':'api',
    'RESOURCE_EXHAUSTED':'api', 'DEADLINE_EXCEEDED':'api',
}
_ERROR = {
    'ACCESSDENIED':'access', 'UNAUTHENTICATED':'access', 'PERMISSIONDENIED':'access',
    'ECONNREFUSED':'access', 'EAIAGAIN':'access', 'ENOTFOUND':'access',
    'INVALIDQUERY':'sql', 'INVALIDSQL':'sql', 'SYNTAXERROR':'sql',
    'QUOTAEXCEEDED':'api', 'RATELIMITEXCEEDED':'api', 'BACKENDERROR':'api',
    'SERVICEUNAVAILABLE':'api', 'TOOMANYREQUESTS':'api', 'DEADLINEEXCEEDED':'api',
    'OOMKILLED':'config', 'ENOMEM':'config', 'ENOSPC':'config',
    'SCHEMAMISMATCH':'schema', 'SCHEMAINCOMPATIBLE':'schema',
    'UNIQUEVIOLATION':'quality', 'NOTNULLVIOLATION':'quality',
    'MISFIRE':'pipeline', 'DAGCYCLE':'pipeline', 'HEARTBEATTIMEOUT':'pipeline',
}
_EXCEPTION = re.compile(r'(?:^|\.)(?:indexerror|keyerror|typeerror|attributeerror|recursionerror|'
                        r'nullpointerexception|illegalstateexception|arrayindexoutofboundsexception)$', re.I)
_SQL = re.compile('[0-9A-Z]{5}')


def _error(e):
    return re.sub('[_ -]+','',str(e.get('error_code', '')).strip().upper())


def failure(e):
    sql = str(e.get('sqlstate','')).strip().upper()
    grpc = str(e.get('grpc_status','')).strip().upper()
    return (str(e.get('kind','')).lower() in FAILED or
            bool(re.fullmatch('[45][0-9][0-9]', str(e.get('status','')).strip())) or
            (bool(_SQL.fullmatch(sql)) and sql[:2] not in {'00','01','02'}) or
            grpc in _GRPC or grpc in {str(i) for i in range(1,17)} or _error(e) in _ERROR)


def _text(e):
    return ' '.join(str(e.get(k,''))[:512] for k in
                    ('detail','reason','message','exception_type','operation','service','status','setting'))[:3500]


def typed_family(e):
    """A direct machine-readable mechanism. Abstain for incompatible signals."""
    if not failure(e):
        return None
    orig = str(e.get('kind','')).lower()
    status = str(e.get('status','')).strip()
    cloud = bool(CLOUD.search(re.sub('[_-]+', ' ', _text(e))))
    if orig in ('schema','quality','config'):
        pair = e.get('expected'), e.get('actual')
        if any(v in (None,'','[masked]','[untrusted text omitted]') for v in pair) or pair[0] == pair[1]:
            return None
    candidates = set()
    if orig in NATIVE:
        candidates.add('cloud' if cloud and orig in ('unavailable','timeout','config','rate_limited') else NATIVE[orig])
    sql = str(e.get('sqlstate','')).strip().upper()
    if _SQL.fullmatch(sql):
        if sql in {'42501', '28000', '28P01'} or sql.startswith('08'):
            candidates.add('access')
        elif sql.startswith('23'):
            candidates.add('quality')
        elif sql.startswith(('42','22','2F','40')):
            candidates.add('sql')
    for candidate in (_ERROR.get(_error(e)), _GRPC.get(str(e.get('grpc_status','')).strip().upper())):
        if candidate:
            candidates.add('cloud' if candidate == 'api' and cloud else candidate)
    if status in ('401','403'):
        candidates.add('access')
    # A generic 5xx wrapper is weaker than a specific machine-readable code.
    if not candidates and _EXCEPTION.search(str(e.get('exception_type',''))):
        candidates.add('code')
    if not candidates and status in ('408','429','500','502','503','504'):
        candidates.add('cloud' if cloud else 'api')
    return next(iter(candidates)) if len(candidates) == 1 else None


def classify(e):
    """Mechanism family, or None to request further investigation.

    Prefer direct typed evidence. For untyped failures the probes classify
    mechanisms, independent of component identifiers and the affected users.
    """
    if not failure(e):
        return None
    orig = str(e.get('kind','')).lower()
    status = str(e.get('status','')).strip()
    text = _text(e)
    body = re.sub('[_-]+',' ',text.casefold())
    cloud = bool(CLOUD.search(body))
    typed = typed_family(e)
    if typed or orig in NATIVE or status in ('401','403','408','429','500','502','503','504') or (
            _error(e) in _ERROR or str(e.get('grpc_status','')).strip().upper() in _GRPC):
        return typed
    if UNSAFE.search(text) or HEDGE.search(body):
        return None
    hits = {name for name,rx in RXS.items() if rx.search(body)}
    if 'access' in hits:
        return 'access'
    if cloud and 'cloud' in hits:
        return 'cloud'
    hits.discard('cloud')
    if 'schema' in hits and not re.search(r'(sqlstate|query syntax|sql compilation)',body):
        return 'schema'
    if 'sql' in hits and not re.search(r'(zero|value|type|index)error',body):
        return 'sql'
    for k in ('config','quality','code','api','pipeline'):
        if k in hits:
            return 'cloud' if k=='api' and cloud else k
    guesses = signature(body)
    return NATIVE.get(guesses[0]) if len(guesses)==1 else None
