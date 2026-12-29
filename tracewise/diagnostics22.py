"""Normalize producer envelopes and classify the failure in a diagnostic frame.

No job, project, component, source URL, build number or grading key is used.
A frame is built after scope, time and failed-outcome attribution. Exception
type, operation context and the error's object are independent inputs.
"""
from dataclasses import replace
import re
from . import ci20 as old

def rx(pattern):
    return re.compile(pattern,re.I)

# Brackets around an ISO time are log decoration. Preserve physical lines.
STAMP = re.compile(r'(?m)^([ \t]*)\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))\][ \t]+')
SEVERITY = rx(r'^(?:\[(?:error|fatal)\]|(?:error|fatal)\s*:|##\[error\]|::error(?: [^:]{0,180})?::|npm (?:err!|error))\s*')
DECORATION = rx(r'^(?:\[(?:[0-9:\-., TZ]+|thread-[\w.-]+|main)\]\s*|\d\d:\d\d:\d\d(?:[.,]\d+)?\s+)(?=\[(?:info|warn(?:ing)?|error|fatal)\]|(?:warn(?:ing)?|error|fatal):)')
LOG_LEVEL = rx(r'^(?:\[(?:debug|trace|warn(?:ing)?)\]|warn(?:ing)?\s*[: ]|note:|(?:\w+\s+)?warning\s+\w+\d+:)')
NONCAUSE = rx(r'^(?:commit message:|retrying\b|skipping\b|example:|expected(?: output| error)?:|(?:[>$+]|echo|printf)\s+|(?:\[info\]\s*)?(?:passed|succeeded)\b)|\b(?:non[- ]fatal|error (?:was )?ignored|will retry|retrying in|continuing despite)\b')
MAVEN_FAILURE=rx(r'^(?:\[ERROR\]\s+)?failed to execute goal\b.{1,700}?\bon project\s+\S+?:\s*')
TEST_RESULT=rx(r'(?:^=== FAIL:|^FAIL(?:URE)?[ :]|^\[ERROR\]\s+(?:Tests run:.+(?:Failures|Errors):\s*[1-9]|.+<<< (?:FAILURE|ERROR))|^--- FAIL:|^FAILURES!!!|^FAILED \((?:failures|errors)=|^Failures \([1-9]|^test result: FAILED\b|^[\w.$]+\s+>\s+.+ FAILED$)')
TEST_DIFF=rx(r'^(?:test\s+.+\.\.\.\s+(?:mismatch|differs)|.*?\b(?:snapshot|golden file|expected output)\b.{0,60}(?:did not match|mismatch|differs))')
ASSERT=rx(r'(?:^|[:. ])(?:Assertion(?:Failed)?Error|ComparisonFailure|AssertionFailedException|AssertionErrorWithStackTrace|assertion failed|ComparisonFailure)\b|(?:expected:?.{1,170}\bbut (?:was|got|found|is):?|expected .{1,150} to (?:equal|match))')
EXCEPTION=re.compile(r'^(?:Caused by:\s*|Exception in thread "[^"]{1,100}"\s+)?(?:[\w$]+\.)*(?P<kind>[\w$]+(?:Exception|Error|Failure))\b')
SOURCE=rx(r'(?:\.[a-z0-9_+]{1,9}:\s*(?:\d+(?::\d+)?\s*:\s*(?:fatal )?error(?:\s+[A-Z]+\d+)?\s*:|\[\d+,\s*\d+\]\s*\S)|\.(?:cs|vb|cpp|ts|fs)\(\d+(?:,\d+)?\):\s*(?:fatal )?error\b|^(?:error|fatal error)\s*(?:CS|TS|C|E)\d+:\s*|^e: .+\.(?:kt|kts):\d+:\d+|^error:\s*(?:invalid source release|release version .+ not supported|cannot find symbol))')
COMPILE_CONTEXT=rx(r'\b(?:compil(?:e|ing|ation)|javac|clang|gcc|kotlinc|maven-compiler-plugin|linker|ld\.lld)\b')
COMPILE_PROBLEM=rx(r'\b(?:cannot find symbol|incompatible types|unresolved reference|undefined reference to|cannot be applied to given types|package .{1,100} does not exist|symbol not found|linker command failed)\b')
RESOURCE=rx(r'\b(?:outofmemoryerror|java heap space|out of memory|allocation failed.{0,40}heap limit|gc overhead limit exceeded|oomkilled)\b')
MISSING=rx(r"\b(?:(?:could not|couldn['’]t|cannot|can['’]t|unable to|failed to)\s+(?:find|resolve|locate|load|read|obtain|look up|retrieve|activate|select|access)|(?:does|do|did) not exist|missing|unavailable|not (?:be )?found|not available|not defined|not configured|no such|unknown|unresolved|no matching|not present|not installed|was absent)\b")
AUTH_OBJECT=rx(r'\b(?:credentials?|authentication token|credentialId|identity token|login details|private key|api key|password)\b')
REVISION=rx(r'\b(?:revision(?:s)?|remote (?:branch|ref)|branch|refspec|refs/(?:heads|remotes|tags)/\S+|commit (?:id|hash))\b')
PROFILE=rx(r'\b(?:build |maven |requested )?profiles?\b')
DEPENDENCY=rx(r'\b(?:artifact[s]?|dependenc(?:y|ies)|plugins?|modules?|packages?|distribution|parent POM|library|import POM|version range|BOM|POM for|build extension)\b|[\w.+\-]+(?::[\w.+\-]+){2,}')
RESOLVE=rx(r'\b(?:could not be resolved|failed to (?:collect|resolve|read artifact descriptor)|(?:non-resolvable|unresolvable)|cannot resolve|resolution failed|no versions? (?:are )?available|cannot access .+ in offline mode|resolution is not reattempted|ETARGET|ERESOLVE|E404|ENOVERSIONS|EINTEGRITY|ModuleNotFoundError|ClassNotFoundException|NoClassDefFoundError)\b')
TRANSFER=rx(r'\b(?:download|transfer|fetch|upload|repository|artifact|connect to|connection|socket|request|remote|http|url|proxy|host|endpoint|server)\b')
NET=rx(r'\b(?:UnknownHostException|ENOTFOUND|EAI_AGAIN|name or service not known|could not resolve host|temporary failure in name resolution|no route to host|network is unreachable|name resolution failed)\b')
TIMEOUT=rx(r'\b(?:ConnectTimeoutException|SocketTimeoutException|ETIMEDOUT|(?:connect(?:ion)?|read|request|socket) timed out|(?:connection|read|socket|request) timeout)\b')
TLS=rx(r'\b(?:SSLHandshakeException|PKIX path building failed|certificate verify failed|unable to find valid certification path|certificate has expired|unable to get local issuer certificate)\b')
SUMMARY=rx(r'^(?:warnings?:? \d+|failed to (?:execute goal|solve|build|run|introspect build steps)|build (?:failed|failure)|execution failed for task|process completed|script returned|error fetching remote repo|command failed|there (?:are|were) test failures|(?:->\s*)?\[Help \d+\]|for more information|(?:to see|re-run|after correcting|please refer|please read|the full stack trace)|(?:the )?(?:following|these) (?:artifacts|modules|errors)|compilation (?:error|failure)\s*:?\s*$|tests run:|see (?:also|the|file)|failed tests:|an error occurred (?:while|during)|the build could not read)')
SUGGESTION=rx(r'\s+(?:please (?:remove|run|check|see|retry|use|read)|re-run (?:this|the|maven)|verify the repository|try (?:running|again))\b')
EVIDENCE=rx(r'\b(?:could(?:n.t| not)|cannot|unable|invalid|missing|mismatch|must|insufficient|wrong|expected|unexpected|invalidated|refused|not |timeout|corrupt|denied|unsupported|exceeded|incompatible|violat\w+|malformed|unrecognized|unknown|requires?|unresolved|out of|too many|no such|failed|bad |empty|excluded|expired|granted|disallowed|unavailable|exception|conflict)\b')
TEST_BODY=rx(r'^(?:.*<<< (?:FAILURE|ERROR)!|[a-zA-Z_$][\w.$]+[(:].{1,120} » \S+|.*(?:AssertionFailedError|AssertionError|ComparisonFailure)\b)')

_CONTEXT=rx(
    r'\[(?:INFO|WARN(?:ING)?|DEBUG|TRACE)\](?:\s|$)|'
    r'^(?:expected (?!condition failed)|hint:|example[: ]|try (?:checking|running)|consider |checking whether |check (?:if|whether) |could be )|'
    r'\b(?:PASSED(?=\s|$)|XFAIL|skipped(?!:\s*\d)|processing continued|operation continued|false positive|'
    r'no (?:signs? of |evidence of |further )?(?:permission|access|connection|authentication|segmentation|core dump|errors?|memory|HTTP)|'
    r'(?:did|does|was|is|were) not (?:fail|run out|receive|encounter|return|report|throw)|'
    r'(?:retry|rerun|second attempt|subsequent attempt|replay) (?:was )?(?:passed|successful|succeeded)|'
    r'(?:recovered|resolved) (?:on|after|by) (?:the )?retry|'
    r'(?:historical|prior|previous|earlier) (?:attempt|run|job|build) (?:reported|failed|had|returned|encountered)|'
    r'(?:timeout|error|check) (?:is |was )?(?:disabled|not configured|not enabled)|'
    r'(?:test fixture|mock response|simulated error|sample output|example output)|'
    r'optional (?:module|plugin|feature|library|package|dependency))\b')
_MISSING_CREDENTIAL=rx(
    r"\b(?:missing|invalid|no|cannot (?:get|find|read|resolve)|unable to (?:obtain|access|find|read|retrieve)|"
    r"could(?:n.t| not) (?:find|locate|load|obtain|read|retrieve|resolve)|failed to (?:obtain|access|load|get|retrieve)) "
    r"(?:(?:any|the|required|valid|cloud|server|login|configured|repository|service|user|stored|registry|deployment|aws) ){0,3}"
    r"(?:credentials?|api key|authentication token|identity token|private key|password)\b(?!\s+(?:rotation|handling|tests?|plugin|manager|provider))|"
    r"\b(?:credentials?|authentication token|api key) (?:is |are |was |were )?(?:unavailable|not (?:found|configured|available)|missing|invalid|absent)\b")
def contextual(row):
    text=row.text
    if text.startswith('[INFO]'):
        return True
    return bool(row.expected or _CONTEXT.search(text) or old.WARNING.match(text)
        or old.PASS_LINE.match(text) or old.BUILD_PROBE.search(text)
        or old.STATUS_WRAPPER.match(text) or LOG_LEVEL.search(text) or NONCAUSE.search(text)
        or re.search(r'\.\.\.\s+(?:ok|pass(?:ed)?|skipped|ignored)\s*$',text,re.I))

RETRY=rx(r'^(?:ERROR: |\[INFO\] )?(?:retrying (?:build|with|checkout|launch|task)|re-?running (?:task|build|command|checkout)|restarting with)\b')
SHELL=rx(r"(?:^|:\s+)(?:line \d+:\s+|\d+:\s+)?[\w./+\[\]-]+:\s*(?:command not found|not found)$|\b(?:command not found|is not recognized as an internal or external command)\b")
FILESYSTEM=rx(r"^(?:mkdir|ln|cp|mv|install|touch|tar|unzip|chmod|chown|rm|rmdir|mount|ls|stat|cat|sed|awk|sh|bash|zsh|/[\w./\[\]-]+/\w+):\s+")
RUNTIME_LINK=rx(r'\b(?:NoSuchMethodError|NoSuchFieldError|NoSuchAlgorithmException|NoSuchProviderException|AbstractMethodError|IncompatibleClassChangeError|UnsupportedClassVersionError|UnsatisfiedLinkError)\b|API incompatibility was encountered')
SUMMARY_TEST=rx(r'^(?:\[(?:junit\w*|testng|ERROR)\]\s*)?Tests run:\s*\d+,\s*(?:Failures?:\s*[1-9]\d*|Failures?:\s*\d+,\s*Errors?:\s*[1-9]\d*)\b')
# Keep the severity of the inner tool. A build logger often wraps the entire
# child stream as INFO. Only an explicit stream tag permits unwrapping.
STREAM=rx(r'^(?:\[(?:INFO|ERROR)\]\s*)?(?:>?\s*(?:std(?:out|err)|child (?:output|error))\s*:)\s*')
SHELL_MISSING=rx(r'(?:exec(?:ve)?|executable|command|process).{0,200}(?:no such file or directory|file not found in \$?PATH|not found on PATH)')
SSL_HOST=rx(r'\b(?:hostname mismatch|certificate (?:subject )?name .{0,100}does not match|no (?:alternative |subject )*(?:certificate subject |alternative )?name matches|no subject alternative .{0,40}matching|certificate is not valid for|doesn.t match (?:the )?host)\b')
TRANSPORT_RESPONSE=rx(r'\b(?:HTTP(?:/\d(?:\.\d)?)?(?: Error)?|(?:response |status )?code|response status|returned|server returned error)\s*[:= (]?\s*([45]\d\d)\b|\b([45]\d\d) (?:Bad Request|Not Found|Gone|Request Timeout|Conflict|Internal Server Error|Bad Gateway|Gateway Timeout|Service Unavailable)\b')
LINKAGE=rx(r'\b(?:InaccessibleObjectException|IllegalAccessError|IllegalAccessException|ClassFormatError|UnsupportedClassVersionError|LinkageError|NoSuchMethodException|Unsupported major.minor version|module [\w.]+ does not ["\x27]?(?:open|export)s?\b|requires (?:JDK|Java) (?:version )?\d+|unsupported (?:jdk|class|java|bytecode) version)\b')
TEST_TIMEOUT=rx(r'\b(?:TestTimedOutException|TestTimeoutException|timeout in the fork|timed out (?:waiting|after)|(?:test|condition|fixture|daemon|server|process|container|driver|application|cluster) .{0,85}(?:did not|failed to) .{1,100}(?:timeout|time limit|deadline|within \d+ (?:ms|seconds|minutes))|test (?:run|case)?\s*timed out)\b')
HEALTH=rx(r'^(?:dependency failed to start:\s*)?(?:container|dependency|service)\s+\S+\s+(?:is unhealthy|failed (?:its )?health ?check|did not become healthy)\b')
GIT_REJECTED=rx(r'^!\s+\[(?:remote )?rejected\].+->\s*\S+|^error:\s+failed to push some refs\b')
BUILD_MANIFEST=rx(r'\b(?:no (?:POM|build file|project file|project descriptor|makefile|package\.json) (?:in|found|exists)|(?:project (?:file|descriptor)|POM|build file|package\.json|makefile) .{0,90}(?:does not exist|could not be found|not found|is missing))\b')
GRADLE=rx(r'^>\s*(?:Task |(?:Could not|Failed to|Unable to|Cannot) (?:resolve|load|read|download|fetch|transform|find)\b)')
def lines(record, cutoff):
    # Convert recognized producer records before the outer reader filters
    # echoed shell prompts. Arbitrary '>' lines are still excluded.
    text=STAMP.sub(r'\1\2 ',record.text) if '[' in record.text else record.text
    text=re.sub(r'(?mi)^shell: (?=line \d+: [\w.+-]{1,70}: command not found[ \t]*$)','/bin/sh: ',text)
    text=re.sub(r'(?m)^>\s+Task (:[^\n\r]{1,320}?) FAILED[ \t]*$',r'[Task] \1 FAILED',text)
    normalized=replace(record,text=text)
    for row in old._log(normalized, cutoff):
        text=STREAM.sub('',DECORATION.sub('',row.text))
        if re.match(r'^(?:Could not|Failed to|Unable to|Cannot) (?:resolve|load|read|download|fetch|transform|find) (?:module|artifact|dependenc|class ?path|configuration|plugin)',text,re.I):
            text='[ERROR] '+text
        text=re.sub(r'^(?:stderr:\s*|\[(?:javac|java|exec|ERROR:stderr)\]\s*)(?=(?:fatal:|error:|[\w.$]+(?:Error|Exception):|/))','',text,flags=re.I)
        text=re.sub(r'^.{1,96}?\.{2,}(?=FATAL:|ERROR:)', '',text)
        if len(text)>8192:
            # Do not turn an unbounded line into a new diagnostic by truncation.
            continue
        yield row if text==row.text else replace(row,text=text)

def field(text):
    """Discard the executable part of a build-tool summary, retaining its reason."""
    # Shell paths may contain user names or host-like Jenkins workspace
    # suffixes. Project only the line number, executable and failure.
    if m:=re.search(r': (line \d+: [\w.+-]{1,70}: command not found)\s*$',text,re.I):
        text='Shell: '+m[1]
    # A shell can print its own temporary filename (often a long
    # numeric ID). Keep the failing script position and safe basename.
    if m:=re.fullmatch(r'[^:\r\n]{1,225}:\s*(?:line )?(\d{1,6}):\s*(?:[\w./+-]+/)?([\w.+-]{1,70}): (?:command )?not found',text):
        text='Shell: line '+m[1]+': '+m[2]+': command not found'
    text=MAVEN_FAILURE.sub('[ERROR] ',text)
    if re.search(r'\b(?:no POM|project (?:file|descriptor)|build file)\b',text,re.I):
        text=re.sub(r'\bto execute\b','to run',text,flags=re.I)
    # File system paths and artifact digests may contain redaction candidates.
    # A redacted location alone cannot erase an otherwise complete diagnostic.
    if re.match(r'^\[ERROR\]\s+Could not (?:load|read) module metadata from ',text,re.I):
        text=text.split(' from ',1)[0]+' from [location]'
    msg=old._safe_display(SUGGESTION.split(text,1)[0])
    if not msg or '[masked]' in msg or '[untrusted' in msg:
        return '', ''
    return msg,SEVERITY.sub('',msg).strip()

def classify(row,test_failed,neighbors):
    text=row.text
    if contextual(row):
        return None,None
    msg,body=field(text)
    if not body:
        if old.FORMAT_FIX.search(text):
            return old._diagnostic(row,test_failed,neighbors),('The formatter reported files that need reformatting.',5)
        return None,None
    # Retain a concrete parser rejection with verified operands instead
    # of allowing a generic failed-suite count to imply a code defect.
    from .limits211 import parser_depth
    if measured:=parser_depth(msg):
        return measured,(msg,9)
    serious=bool(SEVERITY.match(msg))
    if SUMMARY_TEST.match(msg):
        return ('code','test_failure','The test runner recorded failures. The failing assertion or exception is unavailable.',msg,1),(msg,3)
    exc=EXCEPTION.match(body)
    nested=body.startswith('Caused by:') and bool(exc)
    source=bool(SOURCE.search(body))
    problem=not SUMMARY.search(body) and bool(EVIDENCE.search(body) or EXCEPTION.match(body))
    # Context always comes from the same operation and the admissible prefix.
    before=' '.join(x.text[:380] for x in neighbors if x.number<row.number)[-2200:]
    test_failed=test_failed or bool(TEST_RESULT.match(text)) or bool(TEST_BODY.match(body) and serious)
    if ASSERT.search(body) and re.search(r'\bexpected\b.{0,160}\b(?:but|got|actual|was)\b',body,re.I):
        if test_failed:
            return ('code','assertion_mismatch','The test reported a different result than expected.',msg,5),(msg,7)
        return None,(msg,3)
    if AUTH_OBJECT.search(body) and MISSING.search(body) and not _MISSING_CREDENTIAL.search(body):
        return None,(msg,2) if serious else None
    candidate=old._diagnostic(replace(row,text=msg),test_failed,neighbors)
    if not candidate and old.NETWORK.search(text) and old.HTTP_STATUS.search(msg):
        candidate=old._diagnostic(row,test_failed,neighbors)
    # Object + failed action avoids treating mere mentions of API keys,
    # dependencies, compiler settings, etc. as causes.
    def detected(family,kind,description,weight):
        return (family,kind,description,msg,weight), (msg,weight+2)
    explicit=serious or nested or bool(exc) or source or bool(FILESYSTEM.match(msg))
    if (explicit or body.startswith('Unsupported ')) and re.search(r'\b(?:unsupported|incompatible) (?:node(?:\.?js)?|npm|python|ruby|php|android|gradle|maven|kotlin|scala|javac?|jdk|rust|gcc|clang|go) (?:runtime )?version\b',body,re.I):
        return detected('config','runtime_incompatibility','The tool rejected the installed runtime or build tool version.',7)
    if explicit and re.search(r'\b(?:invalid (?:file ?name|file path|path syntax)|path contains (?:an )?invalid character|volume label syntax is incorrect|invalidpathexception|illegal char(?:acter)? .{0,60} at index)\b',body,re.I):
        return detected('config','invalid_file_path','The filesystem rejected the syntax of the path used by this operation.',7)
    if re.search(r'^fatal:\s*(?:reference is not a tree|bad revision|unknown revision|not a valid object name|couldn.t find remote ref)\b',msg,re.I):
        return detected('config','branch_revision_unavailable','The checkout could not resolve the requested revision to a usable source tree.',7)
    if serious and re.search(r'\b(?:dependency (?:convergence|convergence check) (?:error|failed)|(?:DependencyConvergence|BannedDependencies|RequireUpperBoundDeps|DependencyManagement) failed|dependencies (?:were )?banned)\b',body,re.I):
        return detected('config','dependency_policy_violation','The dependency graph failed an enforced build policy check.',7)
    if serious and re.search(r'\b(?:files? (?:had|have|has|with) (?:code )?format(?:ting)? violations?|files? (?:are|is) not properly formatted|format(?:ting)? (?:check|validation) failed|code style violations? (?:found|detected))\b',body,re.I):
        return detected('code','format_check_failed','The formatter rejected files in this build.',6)
    if re.match(r'^(?:\[\d\d:\d\d:\d\d\] )?local [\w.-]+ (?:is )?not found in \S',body,re.I):
        return detected('config','dependency_resolution_failure','The build tool could not locate the required local package.',5)
    if re.match(r'^(?:Cannot locate tasks?|Could not find project|Project with path|A problem occurred configuring project)',body,re.I) and re.search(r'\bproject .{1,120}(?:not found|could not be found|does not exist)\b',body,re.I):
        return detected('config','gradle_project_missing','The task selector could not find its project in the build graph.',6)
    if serious and (limit:=re.search(r'\bcomplexity (?:is|of) ([0-9]{1,9})\s*\((?:max(?:imum)?(?: allowed)? is|limit[: ]+) ([0-9]{1,9})\)',body,re.I)):
        if int(limit[1])>int(limit[2]):
            return detected('code','complexity_limit_exceeded','The static analyzer measured complexity above its configured limit.',7)
    if re.match(r'^CONFLICT \((?:content|add/add|rename/rename|modify/delete)\):',body,re.I) and any(
            0<x.number-row.number<=12 and re.match(r'^(?:Automatic merge failed|Merge failed)',x.text,re.I) for x in neighbors):
        return detected('config','pull_request_not_mergeable','The attempted merge stopped on a recorded conflict. Resolution requires review.',7)
    if exc and re.search(r'FileNotFoundException',body) and any(
            re.search(r'\b(?:GHRef\.read|GHRepository\.getRef|GitReference\.fetch)\(',x.text)
            for x in neighbors if x.number>row.number):
        return detected('config','branch_revision_unavailable','The repository API returned a missing resource during a revision lookup.',7)
    if serious and rx(r'^(?:[a-z-]+ )?(?:excludes?|includes?|settings|manifest|configuration|properties|build|project) file (?:was )?(?:not found|not readable|missing)\b').match(body):
        return detected('config','missing_project_file','The build could not open a required project support file.',6)
    if re.match(r'^ReferenceError: (?:FinalizationRegistry|WeakRef|AbortController|TextEncoder|structuredClone|globalThis|BigInt|Promise|Symbol) is not defined\b',body) and any(
            re.search(r'\b(?:nodejs|node:internal|internal/modules/|node-v\d+)',x.text,re.I) for x in neighbors):
        return detected('config','runtime_incompatibility','The current JavaScript runtime does not expose a built-in required by the tool.',6)
    # A terminal producer code can be a complete error with no log level.
    # Only recognize entire headers in this path, never prose mentions.
    if re.match(r'^(?:Unsupported (?:class file major|bytecode|major\.minor) version\s+\d+(?:\.\d+)?[. ]*$|BUG! exception in phase .{1,160}\bUnsupported class file major version\s+\d+)',body,re.I):
        return detected('config','runtime_incompatibility','The build tool cannot load the bytecode version used by its input.',7)
    if explicit and rx(r'\b(?:unable to (?:read|load) (?:config )?(?:blob |tree )?object|pack has \d+ unresolved deltas|invalid object \w+ for|missing blob object|bad (?:tree|object) [0-9a-f]{7,})\b').search(body):
        return detected('config','git_checkout_object_unreadable','The source tool could not read or reconstruct a required object.',6)
    # Avoid diagnosing network failure from a generic wall-clock deadline.
    # Require a failed transfer declaration in the same task, in addition.
    if serious and rx(r'^(?:timeout after|operation timed out after) \d+(?:\.\d+)? (?:ms|seconds?|minutes?|hours?)\b').match(body):
        if any(abs(x.number-row.number)<=5 and rx(r'\b(?:error (?:cloning|fetching) remote repo|failed to (?:fetch|clone) (?:remote|repository)|GitException: .{0,70}git (?:fetch|clone)\b)').search(x.text) for x in neighbors):
            return detected('api','git_fetch_timeout','The checkout exceeded the transfer deadline. The reason for the delay is unknown.',7)
    if serious and rx(r'\b(?:dependenc(?:y|ies)|package[s]?|artifact[s]?)\b').search(body):
        if (rx(r'\b(?:vulnerabilit\w*|security polic\w*|advisories|banned dependenc\w*)\b').search(body) and
            rx(r'\b(?:exceed\w*|threshold|greater than|at least|violat\w*|forbidden|banned|prohibited)\b').search(body)):
            return detected('config','dependency_policy_violation','The build reported a dependency exceeding a policy limit.',6)
        if rx(r'\b(?:no (?:matching )?(?:bundle|module|package) (?:is )?export\w*|missing requirement|cannot be imported|unresolved requirement|(?:cannot|could not) (?:satisfy|resolve) (?:import|requirement))\b').search(body):
            return detected('config','dependency_resolution_failure','An imported package or required interface has no compatible supplier.',6)
    if serious and rx(r'\b(?:unresolved dependency|no (?:matching|compatible) variant|unable to resolve (?:module|dependency)|failed to resolve (?:artifact|package|module)|could not find a version that satisfies the requirement)\b').search(body):
        return detected('config','dependency_resolution_failure','The resolver found no compatible dependency.',5)
    if (explicit and TEST_TIMEOUT.search(body) and (test_failed or re.search(r'junit|test|fork|assertion|condition',body+' '+before,re.I))):
        return detected('code','test_condition_timeout','The test or its initialization missed a reported deadline.',6)
    if test_failed and serious and re.match(r'^(?:not equal|values? differ|should be true|expected .+ to be .+)',body,re.I):
        return detected('code','assertion_mismatch','A failed test rejected the returned value.',5)
    if explicit and BUILD_MANIFEST.search(body):
        return detected('config','missing_project_file','The build tool could not find the required project descriptor.',6)
    if explicit and re.search(r'\brequirements file\b',body,re.I) and re.search(r'not found|no such file|does not exist',body,re.I):
        return detected('config','missing_requirements_file','The package installer could not open the selected dependency manifest.',6)
    if explicit and LINKAGE.search(body):
        return detected('config','runtime_incompatibility','The runtime rejected a required interface, module access or version.',6)
    if re.search(r'\bssl\b|certificate|TLS|handshake',msg,re.I) and SSL_HOST.search(body):
        return detected('api','tls_hostname_mismatch','The remote endpoint presented a certificate that did not match the requested host.',7)
    if GIT_REJECTED.search(body):
        if body.startswith('!'):
            return detected('config','git_push_rejected','The remote rejected the proposed update of the recorded ref.',6)
        return None,(msg,2)
    if HEALTH.match(body):
        return detected('api','unhealthy_dependency','A required service did not pass its health check. Its internal fault is unknown.',5)
    if not body.lower().startswith('executable file not found') and SHELL_MISSING.search(body) and re.search(r'failed|unable|exec:|executable',body,re.I):
        return detected('config','command_not_found','The process launcher could not locate the required executable.',6)
    if SHELL.search(body) and (re.search(r': (?:line )?\d+:',body) or FILESYSTEM.match(body) or serious):
        return detected('config','command_not_found','The shell could not locate the named command.',6)
    if explicit and re.search(r'\b(?:file exists|already exists|FileAlreadyExistsException|EEXIST)\b',body,re.I):
        return detected('config','path_already_exists','A filesystem operation required a new path but found an existing entry.',6)
    if explicit and re.search(r'\b(?:no such file or directory|NoSuchFileException|FileNotFoundException|ENOENT)\b',body,re.I):
        return detected('config','file_not_found','The operation could not open a required file or directory.',5)
    if explicit and (RUNTIME_LINK.search(body) or re.search(r'» (?:NoSuchAlgorithm|NoSuchProvider|NoSuchMethod|AbstractMethod)\b',body)):
        return detected('config','runtime_incompatibility','The runtime was unable to load a required binary, method or provider capability.',7)
    if candidate and candidate[1]=='compiler_diagnostic' and old.TEST_MISMATCH.search(body):
        candidate=None
    if test_failed and (TEST_DIFF.search(body) or old.TEST_MISMATCH.search(body)):
        return detected('code','assertion_mismatch','The test runner reported a mismatch between required and observed output.',7)
    if explicit and RESOURCE.search(body):
        return detected('config','memory_exhaustion','The failing process reported memory exhaustion. The reason for the allocation is unverified.',7)
    if explicit and rx(r'\b(?:ENOSPC|no space left on device|disk quota exceeded|not enough space on the disk)\b').search(body):
        return detected('config','disk_space_exhausted','The failed write exceeded available storage or its quota.',7)
    if explicit and rx(r'\b(?:corrupt(?:ed)? (?:installation|cache|distribution)|(?:installation|toolchain|cache) .{0,80}(?:is corrupt|checksum mismatch|is missing or modified))\b').search(body):
        return detected('config','toolchain_cache_corrupt','The tool reported an integrity failure in its installation or local cache.',7)
    if explicit and MISSING.search(body) and not old.GIT_OBJECT_UNREADABLE.match(msg):
        if _MISSING_CREDENTIAL.search(body):
            return detected('access','authentication_failed','The client could not obtain a required credential for the operation.',6)
        if REVISION.search(body) and not DEPENDENCY.search(body):
            return detected('config','branch_revision_unavailable','The checkout could not resolve the requested source revision.',6)
        if PROFILE.search(body) and re.search(r'\b(?:activat\w*|requested|maven)\b',body,re.I):
            return detected('config','maven_profiles_missing','The selected build profiles could not be resolved.',6)
    if explicit and rx(r'\b(?:invalid target release|invalid source release|release version \S+ not supported|unsupported class file major version|unsupported major\.minor version|has been compiled by a more recent version|bad class file:.+wrong version|requires? Java \d+ or higher|source option \d+ is no longer supported|unsupported Java version|incompatible JVM)\b').search(body):
        return detected('config','runtime_incompatibility','The selected toolchain cannot process the requested language or bytecode version.',7)
    if response:=TRANSPORT_RESPONSE.search(body):
        code=response[1] or response[2]
        if code in ('400','404','408','409','410','500','501','502','503','504') and (old.NETWORK.search(text) or re.search(r'\bHTTP',msg,re.I)) and (explicit or re.search(r'\b(?:error|failed|not found|bad gateway|service unavailable)\b',msg,re.I)):
            return detected('api','http_upstream_failure',f'The request returned HTTP {code}. The server-side reason remains unverified.',5)
    if explicit and TLS.search(body):
        return detected('access','tls_certificate_failure','The secure connection failed during certificate or handshake verification.',7)
    if explicit and NET.search(body):
        return detected('api','upstream_host_unreachable','The client reported a name resolution or routing failure for the upstream host.',7)
    if explicit and TIMEOUT.search(body) and (TRANSFER.search(body) or 'TimeoutException' in body):
        return detected('api','upstream_timeout','The outbound connection or read exceeded its time limit.',6)
    if candidate and candidate[1]=='native_crash':
        return detected(*candidate[:3],8)
    if candidate and candidate[1] not in ('compiler_diagnostic','dependency_resolution_failure','assertion_mismatch'):
        return candidate,(candidate[3],candidate[4]+2)
    if exc and rx(r'\b(?:ConcurrentModificationException|IllegalStateException|NullPointerException|IllegalArgumentException|IndexOutOfBoundsException)\b').search(body) and rx(r'\b(?:collect(?:ing)? dependenc\w+|dependency collection)\b').search(before):
        return detected('code','dependency_collection_exception','Dependency collection stopped with a runtime exception. The underlying defect is unknown.',6)
    if source or (explicit and COMPILE_PROBLEM.search(body) and COMPILE_CONTEXT.search(before+' '+body)):
        return detected('code','compiler_diagnostic','The compiler reported a source or symbol error in this failed operation.',3)
    if test_failed and ASSERT.search(body) and re.search(r'\\[uxU][a-f0-9]{2,8}',body,re.I):
        return None,(msg,4)  # Differing escapes alone cannot localize encoding versus code.
    if test_failed and not re.search(r'\b(?:script|process|command) (?:returned|exited)',body,re.I) and ASSERT.search(body) and not old.ASSERTION_WRAPPER.search(body) and (explicit or old.ASSERTION.match(body)):
        return detected('code','assertion_mismatch','The failed test reported an assertion mismatch.',4)
    if explicit and (rx(r'\b(?:command not found|is not recognized as an internal or external command|executable file not found|not found in (?:the )?path|no such executable)\b').search(body) or
                     rx(r'\bcannot run program\b.{1,150}\bno such file').search(body)):
        return detected('config','missing_executable','A required executable could not be started because it was missing.',6)
    if explicit and not old.GIT_OBJECT_UNREADABLE.match(msg) and (DEPENDENCY.search(body) and (MISSING.search(body) or RESOLVE.search(body))
                     or rx(r'\b(?:ERESOLVE|ETARGET|ENOVERSIONS|ModuleNotFoundError|NoClassDefFoundError|ClassNotFoundException)\b').search(body)):
        # A wrapper listing its module is weaker than the individual missing coordinate.
        wrapper=bool(MAVEN_FAILURE.match(text) or re.search(r'\b(?:for project|could not be resolved|for configuration|following artifacts)\b',body,re.I))
        if re.match(r'^Could not (?:find|resolve) artifact [\w.-]+:[\w.-]+:',body,re.I):
            wrapper=False
        return detected('config','dependency_resolution_failure','The build could not resolve a required package, dependency or plugin.',2 if wrapper else 5)
    if candidate and candidate[1]=='assertion_mismatch' and re.search(r'\b(?:script|process|command) (?:returned|exited)',body,re.I):
        return None,None
    if candidate:
        return candidate,(candidate[3],candidate[4]+2)
    # A runner's per-test failure header binds the following unhandled
    # exception. Prefer it to a suite count, without guessing a deeper cause.
    if exc and test_failed and any(0<row.number-x.number<=3 and
            re.search(r'<<< (?:ERROR|FAILURE)!|^--- FAIL:|^=== FAIL:',x.text) for x in neighbors):
        return detected('code','test_failure','The runner reported an exception in a failed test. The defect behind it is unverified.',3)
    # Unknown failures can still be located. Never ask a model to authorize
    # the cause from a raw line. Suppress suggestions and generic wrappers.
    if not exc and not serious and (not SUMMARY.search(body) and not old.DIAGNOSTIC_HINT.match(body) and
        (re.match(r'^(?:[\w.]+:\s+|! \[.+\])',msg) and problem or
         re.search(r'\b(?:error|fatal|panic|exception|failure)\b',msg,re.I) and problem and not old.STATUS_WRAPPER.match(msg))):
        return None,(msg,2)
    if not SUMMARY.search(body) and not old.DIAGNOSTIC_HINT.match(body) and (
        exc or (serious and problem and len(body)>7) or old.DIAGNOSTIC_FILE.match(body) or
        (test_failed and TEST_BODY.match(body))):
        return None,(msg,5 if nested else 4 if exc else 3 if source else 2)
    return None,old._observation(row,None)
