"""Attribute a failed operation or its linked blocker, preserving the source receipt.

A contextual observation and a named cause use different admission tests. A
message cannot supply an execution identity, a blocking edge, or a timestamp.
"""
from dataclasses import replace
from decimal import Decimal
import re

from . import fencing242 as fencing, pipeline20 as path
from .data import instant, iso, node
from .inquiry import CONTEXT, HEDGE, UNSAFE
from .retrieval19 import CASE_LIMIT, Catalog, _display_id, _identity, _safe


# Keys describe the immediate failure returned by the operation. No inference
# about a deployment, a platform-wide outage, or who changed a policy.
_CODES = {
    **path._CODES,
    fencing.MECHANISM: fencing.FAULT,
    'QUERYCANCELED': ('sql', 'query_canceled', 'The database reported that the statement was canceled. The trigger is unknown.'),
    'TASKTIMEOUT': ('pipeline', 'task_timeout', 'The task reached its execution deadline. The reason for the delay is unverified.'),
    'FILENOTFOUND': ('config', 'file_not_found', 'The operation could not open a required file. Its provenance remains unverified.'),
    'MISSINGOBJECT': ('cloud', 'object_not_found', 'Object storage could not locate the requested object. Its prior existence is unknown.'),
    'MISSINGBUCKET': ('cloud', 'bucket_not_found', 'Object storage could not locate the named bucket or container.'),
    'ENDPOINTUNREACHABLE': ('api', 'upstream_host_unreachable', 'The client could not resolve or reach the upstream host.'),
    'SERVERLIMIT': ('sql', 'connection_limit_exceeded', 'The database declined a new connection because its connection limit had been reached.'),
    'READONLYDB': ('sql', 'read_only_transaction', 'The database refused a write in a read-only transaction.'),
    'SQLTYPEERROR': ('sql', 'data_type_mismatch', 'The query engine rejected incompatible data types.'),
    'NETWORKRESET': ('api', 'connection_reset', 'The connection was reset. The trigger for that reset remains unknown.'),
    'RATELIMITED': ('api', 'rate_limited', 'The endpoint refused the operation under a request rate limit.'),
    'QUERYREJECTED': ('sql', 'invalid_query', 'The query engine rejected the submitted query.'),
    'SYNTAXERROR': ('sql', 'sql_syntax_error', 'The database rejected the statement syntax.'),
    'DIVISIONBYZERO': ('sql', 'division_by_zero', 'A division by zero stopped the database operation.'),
    'UNDEFINEDTABLE': ('sql', 'undefined_table', 'The referenced relation was unavailable to this query.'),
    'UNDEFINEDCOLUMN': ('sql', 'undefined_column', 'The database could not resolve a referenced column.'),
    'SERIALIZATIONFAILURE': ('sql', 'serialization_failure', 'The database aborted this transaction on a serialization conflict.'),
    'CERTEXPIRED': ('access', 'certificate_expired', 'Certificate expiry prevented the connection.'),
    'NXDOMAIN': ('access', 'dns_name_not_found', 'DNS returned a nonexistent name for the requested host.'),
    'CONNECTIONREFUSED': ('api', 'upstream_connection_refused', 'The upstream connection was refused.'),
    'CONNECTTIMEOUT': ('api', 'upstream_timeout', 'The outbound operation reached its connection or read deadline.'),
    'CERTVERIFYFAILED': ('access', 'tls_certificate_failure', 'The client could not verify its peer certificate.'),
    'RUNTIMEINCOMPATIBILITY': ('config', 'runtime_incompatibility', 'The loaded runtime could not supply the requested API or binary interface. The incompatible versions are unverified.'),
    'DEPENDENCYRESOLUTIONFAILURE': ('config', 'dependency_resolution_failure', 'The runtime could not resolve a required dependency. The installation or repository state is unverified.'),
    'UNIQUEVIOLATION': ('quality', 'duplicate_keys', 'The database rejected a duplicate key under an enforced uniqueness constraint.'),
    'NOTNULLVIOLATION': ('quality', 'null_constraint_violation', 'The operation supplied a null to a required field.'),
    'FOREIGNKEYVIOLATION': ('quality', 'foreign_key_violation', 'The database rejected the write under a foreign key constraint.'),
    'MISSINGEXECUTABLE': ('config', 'missing_executable', 'A required executable could not be found.'),
    'STORAGEWRITEFULL': ('config', 'disk_space_exhausted', 'The filesystem rejected a write because storage was full.'),
}
_SQL = {'55P03': 'LOCKNOTAVAILABLE', '40P01': 'LOCKDEADLOCK', '40001': 'SERIALIZATIONFAILURE',
        '42501': 'PERMISSIONDENIED', '28P01': 'UNAUTHENTICATED', '28000': 'UNAUTHENTICATED',
        '42601': 'SYNTAXERROR', '22012': 'DIVISIONBYZERO', '42P01': 'UNDEFINEDTABLE',
        '42703': 'UNDEFINEDCOLUMN', '23505': 'UNIQUEVIOLATION', '23502': 'NOTNULLVIOLATION',
        '23503': 'FOREIGNKEYVIOLATION', '53300': 'SERVERLIMIT', '25006': 'READONLYDB',
        '42804': 'SQLTYPEERROR', '57014': 'QUERYCANCELED', '53100': 'STORAGEWRITEFULL'}
_GRPC = {'7': 'PERMISSIONDENIED', 'PERMISSION_DENIED': 'PERMISSIONDENIED',
         '16': 'UNAUTHENTICATED', 'UNAUTHENTICATED': 'UNAUTHENTICATED'}
_HTTP = {'401': 'UNAUTHENTICATED', '403': 'PERMISSIONDENIED', '429': 'RATELIMITED'}
_ALIASES = {
    # SQLite extended constraint names identify the violated rule. The bare
    # SQLITE_CONSTRAINT code is ambiguous, so it remains unclassified.
    'SQLITECONSTRAINTFOREIGNKEY': 'FOREIGNKEYVIOLATION',
    'SQLITECONSTRAINTNOTNULL': 'NOTNULLVIOLATION',
    'SQLITECONSTRAINTUNIQUE': 'UNIQUEVIOLATION',
    'SQLITECONSTRAINTPRIMARYKEY': 'UNIQUEVIOLATION',
    'QUERYCANCELEDERROR':'QUERYCANCELED', 'QUERYCANCELEDEXCEPTION':'QUERYCANCELED',
    'AIRFLOWTASKTIMEOUT':'TASKTIMEOUT', 'TASKTIMEOUTEXCEPTION':'TASKTIMEOUT',
    'OUTOFDISKSPACE':'STORAGEWRITEFULL','DISKFULL':'STORAGEWRITEFULL',
    'NOSPACELEFTONDEVICE':'STORAGEWRITEFULL','CREDENTIALSNOTFOUND':'UNAUTHENTICATED',
    'NOCREDENTIALSERROR':'UNAUTHENTICATED','INVALIDGRANT':'UNAUTHENTICATED',
    'FORBIDDEN':'PERMISSIONDENIED','UNAUTHORIZED':'UNAUTHENTICATED',
    'RATEEXCEEDED':'RATELIMITED','THROTTLEDEXCEPTION':'RATELIMITED',
    'TRDEADLOCKDETECTED':'LOCKDEADLOCK','DEADLOCKEXCEPTION':'LOCKDEADLOCK',
    'DEADLOCKVICTIM':'LOCKDEADLOCK','DEADLOCKFOUND':'LOCKDEADLOCK',
    'OPERATIONNOTPERMITTED':'PERMISSIONDENIED',
    'AUTHENTICATIONFAILURE':'UNAUTHENTICATED','UNAUTHORIZEDACCESS':'PERMISSIONDENIED',
    'CERTIFICATEVERIFYFAILED':'CERTVERIFYFAILED','SQLSYNTAXERROREXCEPTION':'SYNTAXERROR',
    'EXPIREDTOKEN': 'UNAUTHENTICATED', 'EXPIREDTOKENEXCEPTION': 'UNAUTHENTICATED',
    'INVALIDCLIENTTOKENID':'UNAUTHENTICATED','UNRECOGNIZEDCLIENTEXCEPTION':'UNAUTHENTICATED',
    'AUTHENTICATIONEXCEPTION':'UNAUTHENTICATED','INVALIDAUTHENTICATIONTOKEN':'UNAUTHENTICATED',
    'INVALIDACCESSKEYID':'UNAUTHENTICATED','SIGNATUREDOESNOTMATCH':'UNAUTHENTICATED',
    'AUTHORIZATIONPERMISSIONMISMATCH':'PERMISSIONDENIED','AUTHORIZATIONFAILED':'PERMISSIONDENIED',
    'UNAUTHORIZEDOPERATION':'PERMISSIONDENIED',
    'AUTHORIZATIONEXCEPTION':'PERMISSIONDENIED','NOTAUTHORIZED':'PERMISSIONDENIED',
    'ACCESSDENIEDERROR':'PERMISSIONDENIED','AUTHORIZATIONERROR':'PERMISSIONDENIED',
    'SLOWDOWN':'RATELIMITED','REQUESTLIMITEXCEEDED':'RATELIMITED','THROTTLING':'RATELIMITED',
    'PROVISIONEDTHROUGHPUTEXCEEDEDEXCEPTION':'RATELIMITED','TOOMANYREQUESTS':'RATELIMITED',
    'READTIMEOUTERROR':'CONNECTTIMEOUT','CONNECTTIMEOUTERROR':'CONNECTTIMEOUT',
    'SOCKETTIMEOUT':'CONNECTTIMEOUT','CONNECTIONREFUSEDERROR':'CONNECTIONREFUSED',
    'UNKNOWNHOSTEXCEPTION':'ENDPOINTUNREACHABLE','EAIAGAIN':'ENDPOINTUNREACHABLE',
    'EHOSTUNREACH':'ENDPOINTUNREACHABLE','NOSUCHKEY':'MISSINGOBJECT','BLOBNOTFOUND':'MISSINGOBJECT',
    'NOSUCHBUCKET':'MISSINGBUCKET','CONTAINERNOTFOUND':'MISSINGBUCKET',
    'FILENOTFOUNDERROR':'FILENOTFOUND','FILENOTFOUNDEXCEPTION':'FILENOTFOUND',
    'NOSUCHFILEEXCEPTION':'FILENOTFOUND','CONNECTIONRESETERROR':'NETWORKRESET',
    'ECONNRESET':'NETWORKRESET','TOOMANYCONNECTIONS':'SERVERLIMIT',
    'READONLYSQLTRANSACTION':'READONLYDB','DATATYPEMISMATCH':'SQLTYPEERROR','SCHEMAVALIDATIONFAILED':'SCHEMAMISMATCH',
    'INVALIDSCHEMA':'SCHEMAMISMATCH','UNRESOLVEDCOLUMN':'UNDEFINEDCOLUMN',
    'TABLEORVIEWNOTFOUND':'UNDEFINEDTABLE','NOSUCHTABLEEXCEPTION':'UNDEFINEDTABLE','UNDEFINEDTABLEERROR':'UNDEFINEDTABLE',
    'UNDEFINEDCOLUMNERROR':'UNDEFINEDCOLUMN','LOCKNOTAVAILABLEERROR':'LOCKNOTAVAILABLE','DEADLOCKDETECTEDERROR':'LOCKDEADLOCK',
    'ACCESSDENIED': 'PERMISSIONDENIED', 'ACCESSDENIEDEXCEPTION': 'PERMISSIONDENIED',
    'INSUFFICIENTPRIVILEGE': 'PERMISSIONDENIED', 'PERMISSIONERROR': 'PERMISSIONDENIED',
    'EACCES': 'PERMISSIONDENIED', 'AUTHENTICATIONFAILED': 'UNAUTHENTICATED',
    'INVALIDCREDENTIALS': 'UNAUTHENTICATED', 'INVALIDPASSWORD': 'UNAUTHENTICATED',
    'QUOTAEXCEEDED': 'PROVIDERQUOTAEXCEEDED', 'SERVICEQUOTAEXCEEDEDEXCEPTION': 'PROVIDERQUOTAEXCEEDED',
    'THROTTLINGEXCEPTION': 'RATELIMITED', 'TOOMANYREQUESTSEXCEPTION': 'RATELIMITED',
    'RATELIMITEXCEEDED': 'RATELIMITED', 'JOBRATELIMITEXCEEDED': 'RATELIMITED',
    'INVALIDQUERY': 'QUERYREJECTED', 'DEADLOCKDETECTED': 'LOCKDEADLOCK',
    'SCHEMAMISMATCHEXCEPTION': 'SCHEMAMISMATCH', 'INCOMPATIBLESCHEMA': 'SCHEMAMISMATCH',
    'CERTIFICATEEXPIREDEXCEPTION': 'CERTEXPIRED', 'CERTIFICATEEXPIRED': 'CERTEXPIRED',
    'ECONNREFUSED': 'CONNECTIONREFUSED', 'CONNECTTIMEOUTEXCEPTION': 'CONNECTTIMEOUT',
    'SOCKETTIMEOUTEXCEPTION': 'CONNECTTIMEOUT', 'SSLCERTVERIFICATIONERROR': 'CERTVERIFYFAILED',
    'ERLOCKDEADLOCK': 'LOCKDEADLOCK', 'ERLOCKWAITTIMEOUT': 'LOCKNOTAVAILABLE',
    'TOPICAUTHORIZATIONEXCEPTION': 'PERMISSIONDENIED', 'ACCESSCONTROLEXCEPTION': 'PERMISSIONDENIED',
    'SASLAUTHENTICATIONEXCEPTION': 'UNAUTHENTICATED', 'QUOTAEXCEEDEDEXCEPTION': 'PROVIDERQUOTAEXCEEDED',
    'EXCEEDEDQUOTA': 'PROVIDERQUOTAEXCEEDED', 'QUOTAFAILURE': 'PROVIDERQUOTAEXCEEDED',
    'SCHEMAVALIDATIONEXCEPTION': 'SCHEMAMISMATCH', 'SCHEMAINCOMPATIBLE': 'SCHEMAMISMATCH',
    'MODULENOTFOUNDERROR': 'DEPENDENCYRESOLUTIONFAILURE', 'MODULENOTFOUND': 'DEPENDENCYRESOLUTIONFAILURE',
    'CLASSNOTFOUNDEXCEPTION': 'DEPENDENCYRESOLUTIONFAILURE', 'NOCLASSDEFFOUNDERROR': 'DEPENDENCYRESOLUTIONFAILURE',
    'ERRMODULENOTFOUND': 'DEPENDENCYRESOLUTIONFAILURE',
    'NOSUCHMETHODERROR': 'RUNTIMEINCOMPATIBILITY', 'NOSUCHMETHODEXCEPTION': 'RUNTIMEINCOMPATIBILITY',
    'NOSUCHFIELDERROR': 'RUNTIMEINCOMPATIBILITY', 'ABSTRACTMETHODERROR': 'RUNTIMEINCOMPATIBILITY',
    'UNSUPPORTEDCLASSVERSIONERROR': 'RUNTIMEINCOMPATIBILITY', 'MISSINGMETHODEXCEPTION': 'RUNTIMEINCOMPATIBILITY',
    'INCOMPATIBLECLASSCHANGEERROR': 'RUNTIMEINCOMPATIBILITY', 'INSUFFICIENTPRIVILEGES': 'PERMISSIONDENIED',
    'LOCKWAITTIMEOUT': 'LOCKNOTAVAILABLE', 'LOCKTIMEOUT': 'LOCKNOTAVAILABLE', 'ENOSPC': 'STORAGEWRITEFULL',
    'LOCKTIMEOUTEXCEPTION': 'LOCKNOTAVAILABLE', 'DEADLOCKLOSERDATAACCESSEXCEPTION': 'LOCKDEADLOCK',
}
_VENDOR_SQL = {
    'MYSQL': {'1213': 'LOCKDEADLOCK', '1205': 'LOCKNOTAVAILABLE', '1045': 'UNAUTHENTICATED',
              '1142': 'PERMISSIONDENIED', '1146': 'UNDEFINEDTABLE', '1054': 'UNDEFINEDCOLUMN', '1064': 'SYNTAXERROR'},
    'SQLSERVER': {'1205': 'LOCKDEADLOCK', '1222': 'LOCKNOTAVAILABLE', '229': 'PERMISSIONDENIED',
                  '18456': 'UNAUTHENTICATED', '207': 'UNDEFINEDCOLUMN', '208': 'UNDEFINEDTABLE'},
    'ORACLE': {'60': 'LOCKDEADLOCK', '54': 'LOCKNOTAVAILABLE', '1031': 'PERMISSIONDENIED',
               '1017': 'UNAUTHENTICATED', '904': 'UNDEFINEDCOLUMN'},
}
_SQL_DIAGNOSTIC = {
    '1213': ('LOCKDEADLOCK', r'\bdeadlock found when trying to get lock\b'),
    '1205': ('LOCKNOTAVAILABLE', r'\block wait timeout exceeded\b'),
    '1045': ('UNAUTHENTICATED', r'\baccess denied for user\b'),
    '1064': ('SYNTAXERROR', r'\berror in your SQL syntax\b'),
}
_AUTH_ABSENT = re.compile(r'\b(?:no (?:valid |usable )?credentials (?:provided|available|found)|'
                          r'(?:failed|unable) to (?:find|obtain|locate) (?:any |a )?(?:Kerberos )?(?:TGT|ticket|credentials))\b', re.I)
_BUDGET_FAILURE = re.compile(r'\b(?:killed|terminated|evicted|rejected|aborted|failed)\b.{0,90}'
                             r'\b(?:exceed\w*|over)\b.{0,60}\b(?:limit|budget)s?\b', re.I)
# Only operation-specific native diagnostic clauses may fill a missing code.
_TEXT = (
    ('TASKTIMEOUT', r'\b(?:AirflowTaskTimeout|TaskTimeoutException|task execution timed out)\b'),
    ('UNAUTHENTICATED', r'\b(?:credentials have expired|invalid grant|credentials (?:have |had )?expired|invalid authentication token|failed to authenticate)\b'),
    ('FILENOTFOUND',r'\b(?:FileNotFoundError|FileNotFoundException|NoSuchFileException|no such file or directory)\b'),
    ('NETWORKRESET',r'\b(?:ECONNRESET|connection reset by peer|ConnectionResetError)\b'),
    ('ENDPOINTUNREACHABLE',r'\b(?:UnknownHostException|temporary failure in name resolution|no route to host)\b'),
    ('UNAUTHENTICATED',r'\b(?:token (?:has |is )?expired|invalid access token|signature does not match|ExpiredTokenException|UnrecognizedClientException)\b'),
    ('PERMISSIONDENIED',r'\b(?:not authori[sz]ed to|does not have (?:the )?(?:required )?(?:permissions?|privileges?) to|AuthorizationPermissionMismatch|AccessDeniedException)\b'),
    ('SCHEMAMISMATCH',r'\b(?:incompatible (?:field|column) type|schema (?:is |was )?incompatible|schemas? do not match)\b'),
    ('MISSINGOBJECT',r'\b(?:NoSuchKey|BlobNotFound|the specified key does not exist)\b'),
    ('MISSINGBUCKET',r'\b(?:NoSuchBucket|ContainerNotFound|the specified bucket does not exist)\b'),
    ('READONLYDB',r'\bcannot execute \w+ in a read-only transaction\b'),
    ('SERVERLIMIT',r'\b(?:remaining connection slots are reserved|too many connections for (?:role|database)|too many clients already)\b'),
    ('UNDEFINEDTABLE',r'\b(?:TABLE_OR_VIEW_NOT_FOUND|relation [\w."`]+ does not exist)\b'),
    ('UNDEFINEDCOLUMN',r'\b(?:UNRESOLVED_COLUMN|column [\w."`]+ does not exist)\b'),
    ('PERMISSIONDENIED', r'\b(?:access (?:was )?denied|permission denied|insufficient (?:[\w-]+ ){0,2}(?:privileges?|permissions?|scopes?)|AccessDeniedException|EACCES|not authori[sz]ed to|(?:lacks?|missing) (?:the )?(?:required )?(?:[A-Z]+ )?(?:privileges?|permissions?))\b'),
    ('UNAUTHENTICATED', r'\b(?:authentication failed|invalid credentials|unauthenticated)\b'),
    ('EGRESSPOLICYDENIED', r'\b(?:egress (?:network )?policy (?:blocked|denied|rejected)|(?:blocked|denied|rejected) by (?:the |an )?egress (?:network )?policy)\b'),
    ('LOCKDEADLOCK', r'\b(?:deadlock detected|deadlock found when trying to get lock|deadlock victim|DeadlockDetected|ORA-00060)\b'),
    ('CONNECTIONREFUSED', r'\b(?:connection refused|ECONNREFUSED)\b'),
    ('CONNECTTIMEOUT', r'\b(?:connection|connect|read|socket) timed out\b'),
    ('CERTVERIFYFAILED', r'\b(?:certificate verify failed|PKIX path building failed)\b'),
    ('LOCKNOTAVAILABLE', r'\b(?:could not obtain lock on|lock not available|LockNotAvailable|lock wait timeout exceeded|cancell?ed? (?:the )?statement (?:due to|on) lock timeout)\b'),
    ('SCHEMAMISMATCH', r'\b(?:schema mismatch|incompatible schema|SchemaMismatchException|schema validation (?:error|failed)|missing required (?:field|column|propert(?:y|ies))s?)\b'),
    ('RECORDTOOLARGE', r'\bRecordTooLargeException\b'),
    ('RATELIMITED', r'\b(?:rate limit exceeded|TooManyRequestsException|RateLimitExceeded|ThrottlingException)\b'),
    ('PROVIDERQUOTAEXCEEDED', r'\b(?:quota (?:limit )?exceeded|exceeded (?:your |the )?quota|QuotaExceeded|ServiceQuotaExceededException)\b'),
    ('CERTEXPIRED', r'\b(?:CertificateExpiredException|certificate has expired)\b'),
    ('NXDOMAIN', r'\bNXDOMAIN\b'),
    ('UNIQUEVIOLATION', r'\b(?:duplicate key (?:value )?violates unique constraint|unique constraint .{0,100} violated)\b'),
    ('NOTNULLVIOLATION', r'\b(?:violates not[- ]null constraint|cannot insert null into)\b'),
    ('FOREIGNKEYVIOLATION', r'\b(?:violates foreign key constraint|foreign key constraint fails)\b'),
    ('DEPENDENCYRESOLUTIONFAILURE', r'\b(?:ModuleNotFoundError|ClassNotFoundException|NoClassDefFoundError|no module named|cannot find (?:module|package)|could not resolve (?:a |the )?(?:dependency|package|artifact))\b'),
    ('MISSINGEXECUTABLE', r'\b(?:command not found|executable file not found|no such executable)\b'),
    ('STORAGEWRITEFULL', r'\b(?:no space left on device|ENOSPC)\b'),
    ('RUNTIMEINCOMPATIBILITY', r'\b(?:NoSuchMethodError|NoSuchMethodException|NoSuchFieldError|UnsupportedClassVersionError|unsupported class file major version|compiled by a more recent version|binary incompatibility)\b'),
)
_TEXT = tuple((key, re.compile(regex, re.I)) for key, regex in _TEXT)
_NEGATIVE = re.compile(
    r'\b(?:no|never|not|without|unless|potential|might|possible|if|expected|warning|warn|ignored|'
    r'previous(?:ly)?|earlier|old|historical|likely|speculation|suspect|hypothesis|predict|recovered|recovery|'
    r'retrospective|later|post[- ]?mortem|root cause|would|may|could be|appears?|resolved|test fixture)\b', re.I)
_SYNTAX = re.compile(
    r'^(?:error|fatal|exception|caused by|failed|HTTP|SQLSTATE)\b|'
    r'\b(?:failed|raised|returned|reported|threw|aborted|rejected|denied|blocked|encountered|received|terminated|stopped with|due to)\b', re.I)
_RETROSPECTIVE = re.compile(r'\b(?:post[- ]?mortem|retrospective|ground[-_ ]?truth|grading key)\b', re.I)
_SQL_TEXT = re.compile(r'\bSQLSTATE\s*(?:\[|[:=])?\s*([A-Z0-9]{5})\b', re.I)
_HTTP_TEXT = re.compile(r'\bHTTP(?:/\d(?:\.\d)?)?(?: status(?: code)?)?[ :=]+([45]\d\d)\b', re.I)
_ATTEMPT = ('attempt_id', 'trace_id')
_OPERATION = ('operation_id', 'span_id')
_BUDGETS = {'SHAREDSTORAGEFULL', 'RESOURCEBUDGETEXCEEDED', 'UPSTREAMINPUTVOLUMEEXCEEDED'}
_NONTERMINAL = {'WARN', 'WARNING', 'INFO', 'DEBUG', 'RUNNING', 'PENDING', 'STARTED', 'SKIPPED', 'CANCELLED'}
# Match an operation, an object, then a concrete outcome. A lock timeout
# parameter by itself and a plain successful file write are not diagnostics.
_LOCK_WAIT = re.compile(r'\b(?:lock (?:wait |acquisition )?timeouts?|timed out (?:while )?(?:waiting for|acquiring|obtaining) (?:a |the )?(?:[\w-]+ ){0,2}lock|could not (?:acquire|obtain) (?:a |the )?(?:[\w-]+ ){0,2}lock)\b', re.I)
_DB_CONTEXT = re.compile(r'\b(?:databases?|db|sql|migration|table|transaction|postgres(?:ql)?|mysql|sqlserver|ddl|queries|query|statement|row|constraint|relation)\b', re.I)
_RUNTIME_LOOKUP = re.compile(r'\b(?:method|constructor|entry point|symbol|interface)\b[^!?;]{0,155}?\b(?:does not exist|(?:was |is )?(?:not found|missing|unavailable)|cannot be resolved)\b', re.I)
_RUNTIME_CONTEXT = re.compile(r'\b(?:runtime|binary|jvm|java|clr|linker|reflection|[\w.$]*(?:Error|Exception))\b', re.I)
_OBSOLETE = re.compile(r'\b(?:parameter|setting|property|default|increased|configured|decreased|adjusted|raised to|retry succeeded|recovery|recovered|ignored|unrelated|ruled out|intended|should|avoided|testing whether)\b', re.I)
_LITERAL_FAILURE = re.compile(r'\b(?:no such file or directory|no route to host|the specified (?:key|bucket) does not exist|(?:relation|column) [\w."`]+ does not exist|schemas? do not match|signature does not match|does not have (?:the )?(?:required )?(?:permissions?|privileges?) to|no module named|no such executable|(?:command|executable file) not found|no space left on device|not authori[sz]ed to|violates not[- ]null constraint|could not obtain lock on|lock not available)\b', re.I)
_REPEATED = re.compile(r'\b(?:found|detected|reported|flagged|rejected|identified)\s+(?:[1-9][0-9,]*\s+)?(?:duplicate|repeated|non[- ]?unique)\s+(?P<object>[a-z]{2,24}s)\b', re.I)
_VALIDATOR = re.compile(r'\b(?:check|verify|validate|validation|assert|test|constraint|enforce)\b', re.I)
_DISTINCT = re.compile(r'\b(?:uniqueness|distinct|unique|duplicate|duplicates)\b', re.I)


def _operation_matches(event, text):
    operation = re.sub(r'[-_.:/]+', ' ', _safe(event.get('operation'), 120)).lower()
    evidence = operation + ' ' + text
    if (_DB_CONTEXT.search(evidence) and not _OBSOLETE.search(text) and
            (deadlock:=re.search(r'\b(?:reported|detected|encountered|raised|terminated (?:due to|by)|aborted (?:due to|by)) (?:a |an )?(?:database |transaction )?deadlock\b',text,re.I))):
        yield 'LOCKDEADLOCK',deadlock
    if (_DB_CONTEXT.search(evidence) and _SYNTAX.search(text) and not _OBSOLETE.search(text)
            and (wait := _LOCK_WAIT.search(text))):
        yield 'LOCKNOTAVAILABLE', wait
    if (_RUNTIME_CONTEXT.search(text + ' ' + _safe(event.get('exception_type'), 100))
            and (lookup := _RUNTIME_LOOKUP.search(text))):
        yield 'RUNTIMEINCOMPATIBILITY', lookup
    # A failed uniqueness validator can report its observed violation. An
    # unrelated downstream count cannot explain why duplicates were written.
    if _VALIDATOR.search(operation) and _DISTINCT.search(operation):
        for match in _REPEATED.finditer(text):
            entity = match['object'].lower()
            if entity in {'rows','keys','records','identifiers','values','ids','entries','events'} or (
                    entity[:-1] in operation.split() or entity in operation.split()):
                yield 'DUPLICATE:' + entity, match


def _symbol(value):
    code = re.sub(r'[_ -]', '', path._enum(value))
    return _ALIASES.get(code, code)


def _fields(event):
    """Read bounded native fields, never arbitrary nested content or titles."""
    for field in ('error_code', 'exception_type', 'exception.type', 'sqlstate', 'sql_state', 'grpc_status',
                  'rpc.grpc.status_code', 'http.response.status_code', 'http.status_code', 'http_status', 'reason'):
        if field in event:
            yield field, event[field]
    if re.fullmatch(r'[245]\d\d', path._enum(event.get('status'))):
        yield 'http_status', event['status']
    for container, name in (('Error', 'Code'), ('error', 'status'), ('error', 'code'), ('errorResult', 'reason')):
        inner = event.get(container)
        if isinstance(inner, dict) and name in inner:
            # A numeric 'code' is ambiguous across transports. An explicit
            # HTTP status has a separate channel above.
            if container=='error' and name=='code' and path._enum(inner[name]).isdigit():
                continue
            yield f'{container}.{name}', inner[name]
    status = event.get('status')
    if isinstance(status, dict) and path._enum(status.get('state')) == 'DONE':
        error = status.get('errorResult')
        if isinstance(error, dict) and 'reason' in error:
            yield 'status.errorResult.reason', error['reason']
    attributes = event.get('attributes')
    if isinstance(attributes, dict):
        for field in ('rpc.grpc.status_code', 'http.response.status_code', 'http.status_code', 'exception.type', 'sqlstate'):
            if field in attributes:
                yield field, attributes[field]


def _terminal(record):
    """Reconcile native terminal statuses with the envelope before indexing."""
    event = record.event
    states = {path._state(event)}
    status = event.get('status')
    if isinstance(status, dict):
        state = path._enum(status.get('state'))
        if state == 'DONE':
            states.add('failed' if status.get('errorResult') is not None else 'success')
        elif state in {'PENDING', 'RUNNING'}:
            states.add('conflict')
    for field, value in _fields(event):
        if field.startswith('http'):
            states.add(path._state(dict(status=value)))
        elif field in ('grpc_status', 'rpc.grpc.status_code'):
            if path._enum(value) in {'0', 'OK'}:
                states.add('success')
            elif path._enum(value) in _GRPC:
                states.add('failed')
    if 'failed' in states and any(path._enum(event.get(key)) in _NONTERMINAL for key in ('kind', 'status', 'level')):
        states.add('conflict')
    states.discard('')
    if len(states) > 1 or 'conflict' in states:
        # Retain contradictory reports so a matching success cannot disappear.
        return replace(record, event=dict(event, status='FAILED', kind='SUCCESS'))
    if states and not path._state(event):
        # Preserve the native status object and its errorResult.
        return replace(record, event=dict(event, kind=next(iter(states)).upper()))
    return record


def _notes(record):
    values = [record.event.get(field) for field in ('message', 'detail', 'reason')] + [record.message]
    return list(dict.fromkeys(value.strip() for value in values if isinstance(value, str) and value.strip()))


# Event arguments describe the object and how its contract failed. Require
# one scoped terminal before interpreting any of these observations.
_UNITS = {
    'time': {'s':1, 'sec':1, 'second':1, 'seconds':1, 'ms':.001, 'millisecond':.001,
             'milliseconds':.001, 'min':60, 'minutes':60, 'minute':60, 'hour':3600, 'hours':3600},
    'bytes': {'bytes':1, 'b':1, 'kb':1000, 'mb':1000000, 'gb':1000000000,
              'kib':1024, 'mib':1048576, 'gib':1073741824},
    'count': {'count':1, 'items':1, 'records':1, 'rows':1},
}
_NONFACT = re.compile(r'\b(?:unless|if|never|hypothetical|likely|might|suspected|unrelated|resolved|'
                      r'example|previous(?:ly)?|historical|warning|ignored|fixture|reportedly|maybe|'
                      r'simulation|earlier|recovered|postmortem|investigate whether|should|retry succeeded)\b', re.I)
_TYPE_ATOM = re.compile(r'[a-zA-Z_][a-zA-Z0-9_]{0,45}(?:\.[\w]{1,46}){0,9}$')
_PRIMITIVE = {'string':'str','integer':'int','boolean':'bool','dictionary':'dict'}
_SIGNAL = {'SIGTERM':'SIGTERM','SIGKILL':'SIGKILL','SIGINT':'SIGINT','15':'SIGTERM','9':'SIGKILL','2':'SIGINT'}


def _quantity(value, unit):
    if not path._finite(value) or not isinstance(unit, str):
        return None
    if not unit:
        return 'unspecified', value
    unit = unit.strip().lower()
    for dimension, scales in _UNITS.items():
        if unit in scales:
            return dimension, Decimal(str(value)) * Decimal(str(scales[unit]))
    return None


def _types(value):
    if not isinstance(value, str) or not (0 < len(value) <= 180) or not _safe(value, 180):
        return set()
    names = re.split(r'\s+or\s+|\s*[,|]\s*', value.strip())
    if not all(_TYPE_ATOM.fullmatch(n) for n in names):
        return set()
    kinds = {n.rsplit('.', 1)[-1].lower() for n in names}
    return {_PRIMITIVE.get(k, k) for k in kinds}


def _operation_parts(event):
    """Parse only the operation label, never the incident identifier."""
    operation = _safe(event.get('operation'), 128)
    return set(re.findall('[a-z]+', re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', operation).lower()))


def _file_role(event):
    """A path location alone cannot distinguish a dependency from input data."""
    roles = {_symbol(event.get(k)) for k in ('resource_role','file_role','path_role','resource_type')}
    local = roles & {'CONFIG','CONFIGURATION','DEPENDENCY','LIBRARY','EXECUTABLE','CERTIFICATE','CONFIGFILE'}
    data = roles & {'INPUTDATA','INPUTFILE','DATASET','DATAPARTITION','DATAFILE','SOURCEFILE'}
    if local and data:
        return 'conflict'
    if local or roles & {'OUTPUT','OUTPUTFILE','CACHE','TEMPORARY','CHECKPOINT'}:
        return 'other'
    parts = _operation_parts(event)
    if parts & {'config','configuration','library','certificate','executable','checkpoint','write','save'}:
        return 'other'
    if data:
        return 'input'
    # A read/scan + partitioned data path or an explicit dataset identifier
    # and format. Avoid inferring a dataset from any incidental .csv mention.
    if parts & {'scan','read','load'}:
        if parts & {'rdd','dataset','partition','dataframe'} and 'file' in parts:
            return 'input'
        if _identity(event.get('dataset_id')) and _symbol(event.get('input_format')) in {
                'PARQUET','AVRO','ORC','CSV','JSONL','ARROW','FEATHER'}:
            return 'input'
        for key in ('path','file_path','detail','message'):
            raw = event.get(key)
            if not isinstance(raw,str) or len(raw)>1200 or any(
                    rx.search(raw) for rx in (_NONFACT,CONTEXT,HEDGE,_RETROSPECTIVE)):
                continue
            body = _safe(raw,1200)
            if (key in ('detail','message') and
                    not re.search(r'\b(?:FileNotFound(?:Error|Exception)|NoSuchFileException|no such file or directory)\b',body,re.I)):
                continue
            if re.search(r'/[\w.-]+=[\w.-]+/(?:[\w.=-]+/)*[\w.-]+\.(?:parquet|orc|avro|arrow|feather|csv|jsonl)\b',body,re.I):
                return 'input'
    return 'other'


def _typed_facts(event, notes):
    """Apply native contracts only inside the matching protocol or runtime."""
    types = {path._enum(v) for k,v in _fields(event) if k in ('exception.type','exception_type')}
    if len(types)>1:
        return
    qualified = next(iter(types),'')
    exception = qualified.rsplit('.',1)[-1]
    # A provider may encode worker loss in the structured reason instead
    # of exception.type. Do not infer a worker from message text alone.
    if not types:
        exception = path._enum(event.get('reason')).rsplit('.',1)[-1]
    parts = _operation_parts(event)
    for raw in notes:
        if len(raw)>650 or any(rx.search(raw) for rx in (_NONFACT,CONTEXT,HEDGE,_RETROSPECTIVE)):
            continue
        # Replace a bare credential type in an exact prerequisite clause.
        # Never use a value, path or arbitrary masked text to infer a cause.
        normalized = re.sub(r'^(a |the )?(?:private key|access token|password)(?= (?:is required|must be (?:provided|specified|configured)) for )',
                            r'credential file',raw,flags=re.I)
        message = _safe(normalized,650)
        if not message:
            continue
        # Only standalone terminal diagnostics from the named producer.
        # Fixed summaries do not expose parameter values or credential paths.
        body = re.sub(r'^(?:[\w$]+\.)*[\w$]+(?:Error|Exception):\s*','',message,flags=re.I)
        if (exception in {'VALUEERROR','ARGUMENTEXCEPTION','INVALIDARGUMENTEXCEPTION','CONFIGURATIONERROR','LOGINEXCEPTION'}
                and re.fullmatch(r'(?:a |the )?(?:keytab|client certificate|private key|credential file|access token|password)(?: path| file)? (?:is required|must be (?:provided|specified|configured)) for (?:[\w-]+ ){0,3}(?:login|authentication|sign-in)\.?',body,re.I)):
            yield ('access','authentication_failed','A credential required for authentication was missing. No remote denial is established.',
                   'Login failed its credential prerequisite.')
        if (exception in {'RUNTIMEERROR','DEVICEERROR','DEVICEUNAVAILABLEERROR','INITIALIZATIONEXCEPTION'}
                and parts & {'cuda','gpu','hip','rocm','accelerator','device','tpu','xpu'}
                and parts & {'init','initialize','select','enumerate','allocate','open'}
                and re.fullmatch(r'no (?:(?:usable|visible|compatible|cuda|hip|rocm|metal|opencl|nvidia|amd) ){0,2}(?:gpus?|tpus?|xpus?|accelerators?|accelerator devices?) (?:are |is |were |was )?(?:available|found|detected|visible)\.?',body,re.I)):
            yield ('config','accelerator_unavailable','The runtime found no usable accelerator. Device allocation and driver state remain unknown.',
                   'Accelerator selection failed during device setup.')
        if (exception.endswith(('NOTFOUNDEXCEPTION','NOTFOUNDERROR','LOOKUPERROR'))
                and parts & {'get','fetch','lookup','load','resolve','read'}
                and parts & {'connection','connections','conn'}
                and (conn:=_identity(event.get('conn_id') or event.get('connection_id')))
                and re.fullmatch(r'(?:the )?(?:conn_id|connection(?:_id| id)?) [\x27"]?(?-i:'+re.escape(conn)+r')[\x27"]? (?:is |was )?(?:not defined|undefined|not found|missing)\.?',body,re.I)):
            yield ('config','connection_not_defined','The selected connection was unavailable to this lookup. Check the connection scope.',
                   'The missing connection identifier agrees with the lookup request.')
        if (exception in {'CONFIGEXCEPTION','CONFIGURATIONERROR','CONFIGURATIONEXCEPTION','CONFIGERROR'}
                and 'context' in parts and parts & {'get','set','select','switch','load','read'}
                and isinstance(event.get('field'),str) and _symbol(event['field']) in {'CURRENTCONTEXT','CONTEXTS'}
                and re.fullmatch(r'(?:invalid kube-?config(?: file)?[.:] )?(?:missing|expected|required) (?:key |field )?[\x27"]?(?-i:'+re.escape(event['field'])+r')[\x27"]? in kube-?config(?: file)?\.?',body,re.I)):
            yield ('config','missing_kubeconfig_context','The Kubernetes configuration lacks the context field requested by the loader. Cluster health is undetermined.',
                   'A configuration exception names the missing context field selected by this operation.')
    if qualified in {'JAVA.IO.OPTIONALDATAEXCEPTION','JAVA.IO.STREAMCORRUPTEDEXCEPTION',
                     'JAVA.IO.INVALIDCLASSEXCEPTION'}:
        # A cancellation can quote a sibling's runtime exception.
        if path._enum(event.get('reason')) in {'TASKKILLED','ABORTED','CANCELLED','CANCELED'}:
            return
        yield ('code','object_stream_decode_failure',
               'The runtime rejected the serialized object stream. The producer and trigger remain unverified.',
               'Java object stream exception ' + exception + '.')
    protocol = path._enum(event.get('protocol'))
    if protocol in {'SMTP','SMTPS'} or (not protocol and exception.startswith('SMTP')):
        replies = {path._enum(event[k]) for k in ('smtp_code','error_code') if k in event}
        enhanced = path._enum(event.get('enhanced_status'))
        # 530 can also be a transport security requirement.
        required = any(len(s)<=1200 and _safe(s,1200) and not any(
            rx.search(s) for rx in (_NONFACT,CONTEXT,HEDGE,_NEGATIVE,_RETROSPECTIVE))
            and re.search(r'\bauthentication (?:is |was )?required\b',s,re.I) for s in notes)
        if (replies=={'535'} and enhanced=='5.7.8') or (
                replies=={'530'} and enhanced=='5.7.0' and required):
            yield ('access','authentication_failed','The mail server required successful authentication.',
                   f'SMTP {next(iter(replies))} with enhanced status {enhanced} and authentication rejection.')
    worker = event.get('executor_id',event.get('executor'))
    if (exception in {'EXECUTORLOSTFAILURE','EXECUTORLOSTEXCEPTION','WORKERLOSTEXCEPTION'}
            and ((type(worker) is int and worker>=0) or _identity(worker))
            and path._enum(event.get('executor_state')) not in {'RUNNING','HEALTHY','SUCCESS'}):
        elapsed = [_quantity(event[k],unit) for k,unit in (
            ('elapsed_ms','ms'),('elapsed_seconds','s'),('elapsed',event.get('elapsed_unit',event.get('unit'))))
            if k in event]
        if (elapsed and len(set(elapsed))==1 and elapsed[0] and elapsed[0][0]=='time'
                and elapsed[0][1]>0):
            state = path._enum(event.get('heartbeat_state'))
            timeout = any(len(s)<=1200 and _safe(s,1200) and not any(
                rx.search(s) for rx in (_NONFACT,CONTEXT,HEDGE,_NEGATIVE,_RETROSPECTIVE))
                and re.search(r'\bheartbeat (?:has |had )?(?:timed out|timeout|expired)\b',s,re.I) for s in notes)
            if state in {'TIMED_OUT','EXPIRED','TIMEOUT'} or (not state and timeout):
                yield ('pipeline','node_heartbeat_timeout',
                       'The executor was lost following a heartbeat timeout. The underlying cause is unverified.',
                       f'Executor loss with heartbeat timeout after {elapsed[0][1]:,} seconds.')


def _arguments(event, notes):
    """Emit independent, bounded evidence for a failed operation.

    A mandatory pair may carry distinct units. Unrelated values and explicit
    successes, warnings or predictions never create a mismatch diagnosis.
    """
    yield from _typed_facts(event,notes)
    words = lambda key: re.sub(r'[-_.:/]+', ' ', _safe(event.get(key), 128)).lower()
    operation, field = words('operation'), words('field')
    exception = path._enum(event.get('exception_type')).rsplit('.', 1)[-1]
    executor=path._enum(event.get('executor_state'))
    scheduler=path._enum(event.get('task_state'))
    if executor in {'FAILED','KILLED','ERROR'} and scheduler in {'QUEUED','RUNNING','PENDING','SUCCESS'}:
        yield ('pipeline','executor_state_mismatch','The executor and scheduler reported incompatible states for one task. The initiating defect is unknown.',
               f'Executor state {executor} while the task state was {scheduler}.')
    expected = event.get('expected_type', event.get('expected'))
    actual = event.get('actual_type', event.get('actual'))
    accepted, supplied = _types(expected), _types(actual)
    type_error = exception in {'TYPEERROR','CLASSCASTEXCEPTION','ARGUMENTTYPEERROR','TYPEMISMATCHEXCEPTION'}
    if (type_error and field and accepted and len(supplied)==1 and not accepted & {'any','object','unknown'}
            and not supplied & {'any','unknown'} and not supplied & accepted):
        yield ('code','argument_type_mismatch','The call rejected the supplied argument type.',
               f"Type error. The supplied type matched none of the {len(accepted)} accepted types.")

    left = _quantity(expected, event.get('expected_unit', event.get('unit','')))
    right = _quantity(actual, event.get('actual_unit', event.get('unit','')))
    mismatch = left and right and left[0] == right[0] and left[1] != right[1]
    signal = _SIGNAL.get(path._enum(event.get('signal', event.get('termination_signal'))))
    elapsed = _quantity(event.get('elapsed_seconds',event.get('elapsed')), 's' if 'elapsed_seconds' in event
                        else event.get('elapsed_unit',event.get('unit')))
    for raw in notes:
        if len(raw)>1200 or UNSAFE.search(raw):
            continue
        # Expose no raw long numeric identifiers or untrusted strings. Numbers
        # used for comparison come from the structured fields above.
        text = _safe(re.sub(r'\b\d{9,}\b', '[number]',raw),1200).lower()
        if not text or _RETROSPECTIVE.search(text):
            continue
        if signal and re.search(r'\b(?:received|receipt of|terminated by|killed by|caught|exited on) (?:signal )?'
                                + signal.lower()+r'\b',text):
            if not re.search(r'\b(?:not|no|never|expected|if|prior|previous|simulated|ignored|test|recovered)\b',text):
                yield ('pipeline','process_terminated','The failed process received a termination signal. Its trigger is unverified.',
                       f'Recorded signal {signal} and matching receipt.')
        if _NONFACT.search(text) or CONTEXT.search(text) or HEDGE.search(text):
            continue
        # The Python runtime's exact call-error form distinguishes a rejected
        # keyword from the much broader TypeError category.
        if exception == 'TYPEERROR' and re.fullmatch(
                r"""typeerror:\s+[a-z_][a-z0-9_.]{0,160}\(\)\s+got an unexpected keyword argument\s+(['"])[a-z_][a-z0-9_]{0,63}\1\.?""",
                text.strip()):
            yield ('code', 'unexpected_keyword_argument',
                   'The Python call rejected a named argument. The reason the caller and interface disagree is unverified.',
                   _safe(raw, 300))
        match = lambda expression: re.search(expression,text)
        subject = lambda expression: re.search(expression,' '.join((operation,field,text)))
        comparison = re.sub(r'\b(?:does|did) not match\b', 'mismatch', text)
        if (mismatch and match(r'\b(?:mismatch|differed|changed|does not match|did not match|unequal|unexpected)\b')
                and not re.search(r'\b(?:not|never|without|no|unchanged|identical)\b', comparison)):
            # Determine the compared object and property separately.
            artifact = subject(r'\b(?:archive|artifact|file|blob|resource|bundle|package)s?\b')
            record = subject(r'\b(?:record|frame|header|payload|packet|message|block)s?\b')
            prop = None
            if subject(r'\b(?:mtime|timestamp|modification time|last modified)\b') and left[0] in ('unspecified','time'):
                prop = 'timestamp'
            elif subject(r'\b(?:length|size)\b') and left[0] in ('unspecified','bytes','count'):
                prop = 'length_mask' if subject(r'\bmask\b') else 'length'
            elif subject(r'\b(?:crc|checksum)\b') and left[0]=='unspecified':
                prop = 'checksum'
            if prop and bool(artifact) != bool(record):
                noun = 'artifact' if artifact else 'record'
                yield ('config' if artifact else 'quality', f'{noun}_{prop}_mismatch',
                       f"The {noun} {prop.replace('_',' ')} differed from the expected value. Its origin is unverified.",
                       f"Unequal expected and observed {prop.replace('_',' ')} values after unit comparison.")
        if match(r'\b(?:never|not|no|expected|without)\b') and not match(r'\bwithout (?:a |any )?heartbeats?\b'):
            continue
        if (re.search(r'\b(?:registry|register|map|dictionary|bindings?|plugins?)\b',operation)
                and match(r'\b(?:registrations?|registry|register(?:ed|ing)?|bindings?|plugins?|handlers?)\b')
                and match(r'\b(?:same|duplicate|conflicting|repeated)\b[^.!?]{0,65}\bkeys?\b|\bkey\b.{0,50}\balready registered\b')):
            yield ('code','duplicate_registration_key','The registry rejected conflicting registrations for one key.',
                   'The failed registration reported a key collision.')
        if (path._finite(actual) and actual==0 and subject(r'\b(?:map|mapped|mapping)\b')
                and match(r'\b(?:cannot|failed to|unable to) (?:expand|index|resolve)\b')
                and match(r'\b(?:empty|zero[- ]length|(?:length|size)(?: of)? 0)\b')):
            yield ('code','zero_length_map_expansion','The mapper could not resolve a member of an empty input.',
                   'The mapping operation reported zero items and failed expansion or indexing.')
        if (re.search(r'\b(?:refresh|renew|obtain|exchange|issue)\b',operation)
                and re.search(r'\b(?:credentials?|tokens?|tickets?)\b',operation)
                and match(r'\b(?:failed|failure|problem|error|unable|denied)\b')
                and match(r'\b(?:refresh|renew|obtain|issu|exchang)\w*\b.{0,50}\b(?:credentials?|token|ticket)\b|'
                          r'\b(?:credentials?|token|ticket)\b.{0,32}\b(?:refresh|renewal|exchange|issuance)\b')):
            yield ('access','authentication_failed','The client could not obtain or renew its authentication material.',
                   'The credential operation reported a failed issuance or refresh.')
        if (elapsed and elapsed[0]=='time' and elapsed[1]>0 and subject(r'\b(?:nodes?|node\w*manager\w*|workers?|hosts?)\b')
                and match(r'\b(?:without|missing|missed|absent|lost) (?:a |any )?heartbeats?\b|\bheartbeat (?:timeout|expired)\b')
                and match(r'\b(?:lost|expired|evicted|unreachable|timed out)\b')
                and not match(r'\b(?:no|not|never)\b')):
            yield ('pipeline','node_heartbeat_timeout','The scheduler lost contact with a worker after missing heartbeats.',
                   f'Heartbeat gap of {elapsed[1]:,} seconds with a lost or expired worker.')
        if (match(r'\b(?:database|storage|lake|sql|merge)\b') and match(r'\bmultiple (?:source |input )?(?:records|rows) matched (?:one|a single|the same) target (?:row|record)\b') and match(r'\b(?:failed|rejected|aborted)\b')):
            yield ('quality','non_unique_merge_match','Multiple source rows matched one target. The underlying duplicate key is unverified.',
                   'The merge rejected a many-to-one match.')
        if match(r'\b(?:task|process|job|worker|execution)(?: (?:id |pid )?[\w-]+)? (?:timed out|exceeded (?:its |the )?(?:execution |time )?(?:deadline|limit))\b'):
            if not subject(r'\b(?:connection|socket|request|lock|http|query|heartbeat)\b'):
                yield ('pipeline','task_timeout','The operation reached its execution timeout. The reason it ran long remains unverified.',
                       'The task or process reported a deadline failure.')


def _codes(record):
    """Require agreement. A transport envelope can be less specific than its provider error."""
    found, http, evidence = set(), set(), []
    event = record.event
    fields = list(_fields(event))
    notes = _notes(record)
    error_symbols = [_symbol(re.split(r'\.|::|/', path._enum(raw))[-1])
                     for field,raw in fields if field not in ('sqlstate','sql_state') and not field.startswith('http')]
    fence = fencing.evidence(event, notes, error_symbols)
    if fence:
        found.add(fencing.MECHANISM)
        evidence.append(fence)
    engine = next((_symbol(event[k]) for k in ('db.system.name','db.system','db_system','dialect') if k in event), '')
    engine = {'MARIADB':'MYSQL','MSSQL':'SQLSERVER'}.get(engine, engine)
    missing = event.get('missing')
    if (path._enum(event.get('keyword')) == 'REQUIRED' and isinstance(missing, list) and 0 < len(missing) <= 128
            and all(isinstance(key, str) and 0 < len(key) <= 128 for key in missing)
            and event.get('field', missing[0]) in missing):
        found.add('SCHEMAMISMATCH')
        evidence.append(f"Validation keyword required · {len(missing)} missing properties")
    for field, raw in fields:
        value = path._enum(raw)
        if field.startswith('http'):
            http.add(value)
            code = _HTTP.get(value)
        elif field in ('sqlstate', 'sql_state'):
            code = _SQL.get(value)
            if not code:
                return None, 'Collect the database diagnostic associated with the reported SQLSTATE.'
        elif field in ('rpc.grpc.status_code', 'grpc_status'):
            code = _GRPC.get(value)
        else:
            code = _symbol(re.split(r'\.|::|/', value)[-1] if field in ('exception.type', 'exception_type') else value)
            if field == 'error_code' and value.isdigit():
                # Numeric codes have separate namespaces. 1205 is different in
                # MySQL and SQL Server. Unqualified numbers need explicit text.
                code = _VENDOR_SQL.get(engine, {}).get(value.lstrip('0'))
                if not engine and value in _SQL_DIAGNOSTIC:
                    # The complete message may be masked for containing an
                    # account name. Retain only a vetted error category.
                    symbol, phrase = _SQL_DIAGNOSTIC[value]
                    if any(len(s) <= 1200 and not any(rx.search(s) for rx in (UNSAFE,HEDGE,CONTEXT,_NEGATIVE))
                           and re.search(phrase,s,re.I) for s in _notes(record)):
                        code = symbol
                        evidence.append('Database diagnostic ' + symbol.lower())
                if not code:
                    continue
            if code == 'RECORDTOOLARGEEXCEPTION':
                code = 'RECORDTOOLARGE'
            if fencing.related_code(code):
                if not fence:
                    return None, 'Collect the presented and active generations from the same failed write receipt.'
                code = fencing.MECHANISM
            if code in ('SYNTAXERROR', 'DIVISIONBYZERO') and field in ('exception.type', 'exception_type'):
                return None, 'Collect the runtime diagnostic or the database SQLSTATE for this exception.'
            if code not in _CODES and code not in _BUDGETS:
                # A native ordered rejection can establish fencing through
                # an opaque wrapper. Recognized causes still compete below.
                if fence or field in ('reason', 'exception_type', 'exception.type') or code in ('RESOURCEEXHAUSTED', 'INTERNAL', 'UNKNOWN'):
                    continue
                return None, 'Collect the original error response and its code definition for the failed operation.'
        if code:
            if not field.startswith('http'):
                found.add(code)
            cue = _safe(raw, 100)
            if not cue and field in ('exception.type', 'exception_type'):
                cue = _safe(value.rsplit('.', 1)[-1], 70)
            if cue:
                evidence.append(f'{field} {cue}')

    for raw in notes:
        if len(raw) > 1200:
            continue
        text = _safe(raw, 1200)
        # Negation inside a standard diagnostic has a different meaning
        # from "no errors occurred". Preserve the original text for citation.
        check = _LITERAL_FAILURE.sub('operation failure', text)
        check = _RUNTIME_LOOKUP.sub(lambda hit: re.sub(r'\b(?:does not exist|not found)\b', 'unavailable',
                                                         hit[0], flags=re.I), check)
        check = _LOCK_WAIT.sub(lambda hit: re.sub(r'\bcould not\b', 'failed to', hit[0], flags=re.I), check)
        check = _AUTH_ABSENT.sub('credential failure', check)
        # A fixed system diagnostic contains 'or', which is otherwise
        # evidence that an operator is listing alternative explanations.
        hedge_text=re.sub(r'\bno such file or directory\b','missing path',text,flags=re.I)
        if not text or HEDGE.search(hedge_text) or CONTEXT.search(text) or _NEGATIVE.search(check):
            continue
        matches = [(key, hit) for key, pattern in _TEXT if (hit := pattern.search(text))
                   and (_SYNTAX.search(text) or hit.start() == 0)]
        matches.extend(_operation_matches(event, text))
        if auth := _AUTH_ABSENT.search(text):
            matches.append(('UNAUTHENTICATED', auth))
        if (over := _BUDGET_FAILURE.search(text)) and path._measured_overrun(
                event, 'resource_usage', ('bytes', 'slots', 'instances')):
            matches.append(('RESOURCEBUDGETEXCEEDED', over))
        matches.extend((_SQL[hit[1].upper()], hit) for hit in _SQL_TEXT.finditer(text)
                       if hit[1].upper() in _SQL)
        responses = [hit for hit in _HTTP_TEXT.finditer(text) if hit[1] in _HTTP]
        if matches or responses:
            # Keep the exact matched phrase even near the end of a long line.
            match = matches[0][1] if matches else responses[0]
            evidence.append(text[max(0, match.start()-90):match.end()+90])
            found.update(key for key, _ in matches)
            http.update(hit[1] for hit in responses)

        if re.search(r'\b(?:exceed(?:ed|s|ing)|exhaust(?:ed|s|ing))\b[^.!?]{0,70}\bquota\b|\bquota (?:was |is )?(?:exhausted|exceeded)\b',text,re.I):
            found.add('PROVIDERQUOTAEXCEEDED')
            evidence.append('The operation reported an exceeded provider quota.')
    arguments = {}
    for family, mechanism, summary, detail in _arguments(event, notes):
        key = next((code for code, result in _CODES.items() if result[:2] == (family, mechanism)), None)
        if not key:
            key = 'ARGUMENT:' + mechanism
            arguments[key] = family, mechanism, summary
        found.add(key)
        evidence.append(detail)
    # A rate limit can identify the interface enforcing a documented quota.
    if found=={'RATELIMITED','PROVIDERQUOTAEXCEEDED'}:
        found.remove('RATELIMITED')
    # HTTP 403 also wraps quota and rate-limit errors on some service APIs.
    # An explicit, distinct diagnosis takes precedence only in this case.
    if len(http) > 1:
        return None, 'Reconcile conflicting HTTP statuses for this operation.'
    for value in http:
        if value == '403' and found and found <= {'PROVIDERQUOTAEXCEEDED', 'RATELIMITED'}:
            continue
        if value == '429' and found == {'PROVIDERQUOTAEXCEEDED'}:
            continue
        if value in _HTTP:
            found.add(_HTTP[value])
    if 'LOCKDEADLOCK' in found:
        found.discard('SERIALIZATIONFAILURE')  # A MySQL deadlock can additionally carry SQLSTATE 40001.
    if len(found) != 1 or not evidence:
        if found:
            return None, 'Reconcile conflicting or unreadable error diagnostics for this operation.'
        return None, 'Collect the terminal native error code or database, broker or provider response for this operation.'
    key = found.pop()
    if key=='FILENOTFOUND':
        role = _file_role(event)
        if role=='conflict':
            return None, 'Reconcile conflicting file roles for the failed operation.'
        result = _CODES[key]
        if role=='input':
            result = ('pipeline','missing_input_file','A required input file was unavailable. Its previous existence and the reason remain unverified.')
            evidence.insert(0,'Input file role established by the resource metadata or dataset read context.')
    elif key in arguments:
        result = arguments[key]
    elif key.startswith('DUPLICATE:'):
        entity = key.split(':', 1)[1]
        result = ('quality', 'duplicate_' + entity,
                  f'The uniqueness check rejected duplicate {entity}. The source of duplication is unverified.')
    elif key in _BUDGETS:
        # Preserve the 2.0 requirement for a measured limit at the responsible resource.
        sample = replace(record, event=dict(event, error_code=key))
        result = path._root_fault(sample)
        if result is None:
            return None, 'Collect the measured usage, units and enforced limit at the failing resource.'
        measure = event['measurement']
        # Do not make large byte counts look like contact information to the redactor.
        evidence.insert(0, f"{measure['kind']} {measure['value']:,} {measure['unit']} against limit {measure['limit']:,}")
    else:
        result = _CODES[key]
    return result, ' · '.join(dict.fromkeys(evidence))[:340]


def _in_window(row, case, scope, start, cutoff):
    """Allow run-only review when the case selects it. Attribution has a stricter test."""
    if row.purpose not in ('trace', 'failure', 'change') or row.comparison_run is not None:
        return False
    if (_RETROSPECTIVE.search(row.source) or
            any(_RETROSPECTIVE.search(path._enum(row.event.get(key))) for key in ('kind', 'provenance'))):
        return False
    if row.case_id is not None and row.case_id != case.get('id'):
        return False
    if not (start <= (row.onset or row.recorded) <= row.recorded <= row.observed <= cutoff):
        return False
    event = row.event
    if event.get('component', row.component) != row.component or event.get('run_id', row.run) != row.run:
        return False
    if any(event.get(key) != scope[key] for key in _ATTEMPT if key in scope):
        return False
    try:
        if any(instant(event[field]) != when for field, when in zip(path._TIME_FIELDS,
               (row.recorded, row.observed, row.onset)) if field in event):
            return False
    except ValueError:
        return False
    return bool(scope.keys() & set(_ATTEMPT)) or path._legacy_otel(row) or (
        row.case_id is not None and row.case_id == case.get('id'))


def _ids(row):
    result = {}
    for key in path._IDENTIFIERS:
        if key in row.event:
            value = _identity(row.event[key], hex_id=key != 'operation_id')
            if not value:
                return None
            result[key] = value
    return result


def _context(rows, terminal, edges):
    # These observations are sorted for review. None are causal references.
    ranked = []
    for row in rows:
        if row is not terminal:
            if row.component == terminal.component or not path._depth_link(terminal, row, edges):
                continue
        if path._state(row.event) != 'failed' or path._is_change(row):
            continue
        raw = next((note for note in _notes(row) if _safe(note, 280)), '')
        fields = [f'{key} {value}' for key, raw_value in _fields(row.event) if (value := _safe(raw_value, 70))]
        if raw or fields:
            text = ' · '.join(fields + ([_safe(raw, 280)] if raw else []))[:420]
            witness = path._witness(row, 'observation', text)
            ranked.append((not fields, row is terminal, row.recorded, row.id, witness))
    ranked.sort(key=lambda item: item[:-1])
    return [item[-1] for item in ranked[:3]]


def assess(case, catalog, collect=None):
    """Return either one bound source claim or scoped diagnostics for a human."""
    def stop(reason, records=()):
        return dict(candidates=[], reasons=[reason], observed_diagnostics=list(records))

    try:
        cutoff = instant(case['at'])
        scope, start = path._scope(case, cutoff)
        target = node(case['component'])
        run = node(case['run_id'])
        edges = path._edge_bounds(case)
    except (KeyError, ValueError):
        return stop('Check the alert, attempt identity and operation start and end times.')
    if not isinstance(catalog, Catalog):
        catalog = Catalog(catalog)
    run_records = catalog.by_run.get(run, ())
    if len(run_records) > CASE_LIMIT:
        return stop('Select one bounded run snapshot.')
    rows = [_terminal(row) for row in run_records if _in_window(row, case, scope, start, cutoff)]
    terminals = [row for row in rows if path._fits_target(row, target, scope) and path._state(row.event)]
    if len(terminals) != 1 or path._state(terminals[0].event) != 'failed':
        return stop('Select one failed terminal for the affected attempt. Check for a successful retry or conflicting outcomes.')
    terminal = terminals[0]
    identity = _ids(terminal)
    if identity is None:
        return stop('Correct the malformed terminal attempt or operation identifier.')
    legacy = path._legacy_otel(terminal)
    selected = any(k in scope for k in _OPERATION) or (
        terminal.purpose == 'failure' and terminal.case_id and terminal.case_id == case.get('id'))
    # A unique, exact-case target can supply bound IDs when the alert has only
    # run and component. No identity is synthesized from message text.
    if not legacy:
        scope.update(identity)
        rows = [row for row in rows if all(row.event.get(k) == scope.get(k) for k in _ATTEMPT)]
    else:
        rows = [row for row in rows if path._legacy_otel(row)]
    context = _context(rows, terminal, edges)
    if not legacy and not any(k in scope for k in _ATTEMPT):
        return stop('Export a shared attempt or trace identifier and the failed operation ID for this run.', context)
    index = path._terminal_index(rows)
    chain = [terminal]
    while len(chain) <= path._MAX_HOPS:
        current = chain[-1]
        if _ids(current) is None or path._ambiguity(current, index):
            return stop('Reconcile invalid or repeated terminal operation IDs in the same attempt.', context)
        pointers = path._pointer_refs(current)
        if pointers is None:
            return stop('Provide one supported explicit blocking operation or span pointer.', context)
        if not pointers:
            break
        matches = [index.get(pointer, ()) for pointer in pointers]
        if any(len(group) != 1 for group in matches) or any(group[0] is not matches[0][0] for group in matches):
            return stop('Export the unique operation or span referenced by the blocking pointer.', context)
        previous = matches[0][0]
        if (any(previous is row for row in chain) or path._state(previous.event) != 'failed'
                or not path._depth_link(current, previous, edges)):
            return stop('Check causal order, attempt identities, active dependency and failure state at each blocking hop.', context)
        chain.append(previous)
    if len(chain) > path._MAX_HOPS:
        return stop('Narrow the blocking path to a bounded investigation.', context)
    root = chain[-1]
    if path._enum(root.event.get('status')) == 'BLOCKED' or path._enum(root.event.get('kind')) == 'BLOCKED':
        return stop('Export the blocking operation or span referenced by the blocked terminal.', context)
    if len(chain) == 1 and (legacy or not selected or not any(k in scope for k in _OPERATION)):
        return stop('Export the failed operation or span ID with its native terminal error and any explicit blocking pointer.', context)
    fault, detail = _codes(root)
    contradictory = not fault and isinstance(detail,str) and detail.startswith('Reconcile')
    if (collect is not None and not contradictory and not legacy and not path._is_change(root)
            and (len(chain)>1 or all(w['component']==_display_id(target) for w in context))):
        from .semantic22 import pipeline_reading
        reading = pipeline_reading(root, chain, scope, run, start, cutoff)
        if reading:
            collect.append(reading)
    if fault is None:
        # Preserve a *validated location independent of classification*.
        # The record itself supplies the description, never an inferred
        # category or an account of what happened inside the component.
        # A disconnected upstream record, unverified change or a direct
        # failure with an ambiguous upstream lead is not promoted.
        if (not path._is_change(root) and not legacy and
                (len(chain)>1 or all(w['component']==_display_id(target) for w in context))):
            raw=next((_safe(note,240) for note in _notes(root) if _safe(note,240)), '')
            codes=[f'{name} {_safe(value,60)}' for name,value in _fields(root.event)
                   if _safe(value,60)]
            label=_safe(root.event.get('operation'),85)
            if (raw or codes) and (label or codes):
                excerpt=' · '.join(part for part in [label,*codes[:2],raw] if part)
                role='failed_blocker' if len(chain)>1 else 'failed_target'
                located=path._witness(root,role,excerpt[:400])
                if located['detail']!='Structured execution evidence.':
                    context=[located]+[w for w in context if w['record_id']!=located['record_id']][:2]
        if len(chain) == 1 and any(w['component'] != _display_id(target) for w in context):
            detail = 'Export the terminal error or a blocking pointer linking the upstream diagnostic to this operation.'
        return stop(detail, context)
    proof = path._intervention(run_records, case, root, terminal, cutoff)
    if proof is None:
        return stop('Verify an isolated successful reversal of this change on the same operation and input.', context)
    family, mechanism, summary = fault
    witnesses = [path._witness(root, 'initiating', f'{detail} · {summary}')]
    for row in reversed(chain[:-1]):
        witnesses.append(path._witness(row, 'blocked', 'This operation was blocked by the preceding operation.'))
    witnesses.extend(path._witness(row, 'comparison', 'An isolated reversal succeeded on the same operation and input.')
                     for row in proof)
    candidate = dict(family=family, mechanism=mechanism, component=_display_id(root.component), summary=summary,
                     mode='pipeline_direct' if len(chain) == 1 else 'pipeline_blocking_path', witnesses=witnesses,
                     scope={**{key: _display_id(value) for key, value in scope.items()}, 'run_id': _display_id(run),
                            'started_at': iso(start), 'cutoff': iso(cutoff)})
    return dict(candidates=[candidate], reasons=[], observed_diagnostics=[])
