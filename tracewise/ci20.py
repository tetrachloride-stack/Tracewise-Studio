"""Extract a bounded CI diagnostic linked to an observed failed operation."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from io import StringIO
from itertools import islice
import re

from .ci16 import ANSI, HOME_DIR, MARKER, PEM_BEGIN, PEM_END, PRIVATE_ENV, TIMESTAMP
from .data import clean, instant, iso
from .inquiry import UNSAFE
from .semantics15 import safe_clause


# Some archives render an ESC as ^[. Strip styling before recognizing statuses.
PRINTABLE_ANSI = re.compile(r'\^\[\[[0-?]*[ -/]*[A-Za-z]')
PRINTABLE_REDACTION_EDGE = re.compile(r'\^\[\[(?=\[value\])')
COMMAND_GROUP = re.compile(r'^##\[group\]\s*Run\b', re.I)
GROUP = re.compile(r'^##\[group\]', re.I)
END_GROUP = re.compile(r'^##\[endgroup\]', re.I)
JENKINS_OPEN = re.compile(r'^\[Pipeline\]\s*\{(?:\s*\((?P<name>.+?)\))?\s*$')
JENKINS_CLOSE = re.compile(r'^\[Pipeline\]\s*\}\s*$')
JENKINS_PARALLEL = re.compile(r'^\[Pipeline\]\s*parallel\s*$')
JENKINS_TERMINAL = re.compile(r'^Finished:\s+FAILURE\s*$', re.I)
JENKINS_STEP_FAILED = re.compile(r'^Build step \x27[^\x27]+\x27 marked build as failure\s*$', re.I)
TOOL_TERMINAL = re.compile(r'^(?:\[INFO\]\s*)?BUILD\s+(?:FAILED|FAILURE)(?:\s+in\s+\S.*)?$', re.I)
MAVEN_REPORT = re.compile(r'^\[INFO\]\s+BUILD FAILURE\s*$', re.I)
MAVEN_REPORT_LINE = re.compile(r'^(?:Caused by:\s+|\[ERROR\]\s+)', re.I)
GRADLE_DETAILS = re.compile(r'^\*\s+What went wrong:\s*$', re.I)
GRADLE_SECTION = re.compile(r'^\*\s+\S')
TEST_FAILURE_BLOCK = re.compile(r'^(?:\[\w+:\w+\]\s+Target:\s+(?P<target>.+?)\s+FAILED|'
                               r'(?P<class>[\w.\[\]$]+)\s+>\s+(?P<method>.+?)\s+FAILED)\s*$', re.I)
EXPECTED_START = re.compile(r'^[- =]*EXPECTED(?: OUTPUT)?[- =]*$', re.I)
EXPECTED_END = re.compile(r'^[- =]*(?:ACTUAL(?: OUTPUT)?|OUTPUT DIFF)[- =]*$', re.I)
ECHO = re.compile(r'^(?:\[command\]|printf\s|echo\s|\s*(?:\^|[-+]){4,}$)', re.I)
PASS_LINE = re.compile(
    r'^(?:(?:\[gw\d+\]|\[\s*\d+%\])\s*)*(?:PASSED|SKIPPED|XFAIL|XFAILED|XWAIT)\b'
    r'|^\s*test\s+\S+\s+\.\.\.\s+(?:ok|passed|ignored)\b'
    r'|^(?:PASS|ok)\s+(?:\S*/\S+|\S+\.\w+)(?:\s|$)', re.I)
NATIVE_TERMINAL = re.compile(
    r'^(?:##\[error\]|::error::|error:\s*)?\s*(?:process completed with exit code|job failed:\s*exit (?:code|status)|'
    r'script returned exit code|command failed with exit code)\s+[1-9]\d*\s*\.?$', re.I)
TEST_TERMINAL = re.compile(
    r'^(?:(?:\[gw\d+\]|\[\s*\d+%\])\s*)*FAILED\s+(?P<pytest>\S+(?:::|/|\.py)\S*)'
    r'|^test\s+(?P<test>.+?)\s+\.\.\.\s+(?:FAILED|FAIL)\s*$', re.I)
BUILDKIT_LINE = re.compile(r'^#(?P<operation>\d+)\s+(?P<detail>.*)$')
BUILDKIT_FAILURE = re.compile(r'^ERROR:\s+.*(?:did not complete successfully|exit code:\s*[1-9]\d*)', re.I)
STATUS_WRAPPER = re.compile(r'^(?:error:\s*)?(?:failed to solve:|command(?:\s.*)?\s+(?:returned|exited)\b|'
                            r'(?:\w+\.)?CalledProcessError:)', re.I)
WARNING = re.compile(r'^(?:\[warn(?:ing)?\]|warn(?:ing)?:|##\[warning\]|::warning(?:\s|::))', re.I)
SAFE_DISPLAY = re.compile(r'\b(?:curl|delete)\b', re.I)
NETWORK = re.compile(r'\b(?:download|fetch|wget|curl|url|https?|request|endpoint|server|gateway|'
                     r'proxy|registry|connection|response|retries)\b', re.I)
NETWORK_OUTCOME = re.compile(r'\b(?:error|failed|failure|refused|denied|unauthorized|forbidden|retry|'
                             r'retries|rate limit(?:ed)?|exceeded|could not|bad gateway|'
                             r'service unavailable|gateway timeout|too many|unable|server returned)\b'
                             r'|^HTTP(?:/\d(?:\.\d)?)?\s+[45]\d\d\b', re.I)
HTTP_STATUS = re.compile(r'\b(?:HTTP(?:/\d(?:\.\d)?)?|status(?:\s+code)?|error|returned|received)\s*(?:[:=(]|\s)\s*'
                         r'(?P<code>401|403|429|502|503|504)\b'
                         r'|\b(?P<response>401|403|429|502|503|504)\s+(?:error responses|Forbidden|Unauthorized|'
                         r'Too Many Requests|Bad Gateway|Service Unavailable|Gateway Timeout)\b', re.I)
AUTH = re.compile(r'\b(?:authentication failed|invalid (?:credentials|API key|access token)|'
                  r'unauthorized request|could not authenticate)\b', re.I)
DENIED = re.compile(r'\b(?:permission denied|operation not permitted|access denied|resource not accessible by integration)\b', re.I)
CONNECTION_REFUSED = re.compile(r'\b(?:Connection refused|ECONNREFUSED)\b', re.I)
CONNECTION_CONTEXT = re.compile(r'\b(?:connectexception|httphostconnectexception|metadata transfer|could not transfer|'
                                r'connectionerror|failed to connect|connect to|network request|socket)\b', re.I)
CONNECTION_DIRECT = re.compile(r'^Caused by:\s+[\w.$]+\.(?:ConnectException|HttpHostConnectException|'
                               r'MetadataTransferException|ConnectionError):', re.I)
RUNTIME_CRASH = re.compile(r'\b(?:fatal python error:\s*segmentation fault|segmentation fault(?:\s*\(core dumped\))?|'
                           r'process (?:received|terminated by)\s+(?:signal\s+)?SIG(?:SEGV|ABRT)|core dumped)\b', re.I)
TEST_MISMATCH = re.compile(r'\b(?:DocTestFailure|doctest (?:failed|failure)|diagnostic output mismatch|'
                           r'CHECK(?:-NEXT|-SAME)?:\s+expected string not found|test assertion mismatch)\b', re.I)
ASSERTION = re.compile(r'^(?:E\s+)?(?:AssertionError\s*:\s*\S|assertion failed(?::\s*\S|\s*$))', re.I)
STRUCTURED_ASSERTION = re.compile(r'^(?:(?:\[\w+:\w+\]|\[ERROR\])\s+)?(?:'
                                  r'(?:[\w.$]+\.)?AssertionFailedError\s*:\s*\S|'
                                  r'Message:\s*Expected\s+(?:property|value|output)\b.+\bbut (?:was|got)\b)', re.I)
ASSERTION_WRAPPER = re.compile(r'\b(?:exit(?:ed)? (?:with )?(?:status|code)|returned non.zero|nonzero exit)\b', re.I)
FORMAT_FAILURE = re.compile(r'\b(?:formatting (?:violations?|errors?) (?:found|in)|'
                            r'code style issues found|would reformat\s+\S|'
                            r'formatter (?:check )?failed|check(?:style|format)\b.*\bFAILED\b)', re.I)
FORMAT_FIX = re.compile(r'^please run\s+[a-z0-9_. -]{1,100}\b(?:format(?:ter)?|prettier)[a-z0-9_. -]*\b'
                        r'.{0,150}\bfiles listed below\b', re.I)
TYPED_COMPILER = re.compile(r'\b(?:error\s+TS\d{3,5}\s*:|error\[E\d{3,5}\]\s*:|'
                            r'fatal error:\s+[^\s]+: no such file|compilation error:\s+\S|'
                            r'\w+\.(?:c|cpp|cc|h|cs|java|kt|swift|ts|tsx|rs|go):\d+:\d+:\s*error\s*:\s*\S)', re.I)
DEPENDENCY_MISSING = re.compile(r'\b(?:could not (?:find|resolve) (?:a matching version|dependency|package|distribution)|'
                               r'no matching distribution found|unable to resolve dependency tree|'
                               r'dependency resolution failed|dependency lockfile (?:is )?out of date)\b', re.I)
DEPENDENCY_COORDINATE = re.compile(r'^(?:\[ERROR\]\s*)?Could not (?:find|resolve) (?:artifact\s+)?'
                                   r'[\w.+-]+(?::[\w.+-]+){2,}(?:\s|[.:,)]|$)', re.I)
DEPENDENCY_ENCODING = re.compile(r'\b(?:dependency|library|runtime)\b.{1,70}\b(?:update|upgrade|version)\b.{1,90}'
                                r'\b(?:invalid encoding|encoding mismatch|misencoded|incompatible encoding)\b', re.I)
RUNTIME_INCOMPATIBLE = re.compile(r'\b(?:Java|Node(?:\.js)?|Python|Ruby|PHP|Go)\s+v?\d+(?:\.\d+)*\s+'
                                  r'(?:is not supported|is unsupported|is incompatible)\b.{0,180}'
                                  r'\b(?:requires?|required|upgrade to|minimum)\b', re.I)
MISSING_ENV = re.compile(r'(?:\b(?:parameter|environment variable)\s+[\x27"]?[A-Z_][A-Z0-9_]{1,}\b.{0,30}'
                         r'\b(?:is required|not set|unset|missing)\b|'
                         r'(?:^|:\s+)[A-Z_][A-Z0-9_]{1,}:\s*(?:parameter (?:is )?not set|unbound variable)\b)')
WORKSPACE_CHANGED = re.compile(r'\bcontents of (?:the|an) immutable workspace\b.{0,150}\bhave been modified\b', re.I)
BYTECODE_MISMATCH = re.compile(r'\bUnsupportedClassVersionError\s*:.{1,350}\b(?:newer|more recent) version\b'
                               r'.{1,160}\bclass file version\b', re.I)
GIT_OBJECT_UNREADABLE = re.compile(r'^(?:error|fatal):\s+(?:unable to read (?:sha\d+ file|object)|'
                                   r'object file .+? is empty|could not read (?:object|tree))\b', re.I)
GIT_RESET_FAILURE = re.compile(r'^fatal:\s+(?:could not reset index file to revision|could not reset to)\b', re.I)
UNMERGEABLE = re.compile(r'\b(?:pull request|merge request)\b.{0,100}\bnot mergeable\b', re.I)
WAIT_CONDITION = re.compile(r'\bexpected condition failed\s*:\s*\S', re.I)
WAIT_TIMEOUT = re.compile(r'\b(?:TimeoutException|Timeout\s+Expected condition failed|tried for \d+(?:\.\d+)? seconds)\b', re.I)
ARTIFACT_DOWNLOAD = re.compile(r'\b(?:could not download|unable to fetch|failed to download)\s+\S+\.(?:jar|zip|pom|tgz|whl|gz)\b', re.I)
ARTIFACT_TRANSPORT = re.compile(r'\b(?:cannot connect|connection refused|ECONNREFUSED|connection timed out|'
                                r'no route to host|unknown host)\b', re.I)
LAUNCHER_EXCEPTION = re.compile(r'^Caused by:\s+(?:java\.lang\.)?UnsupportedOperationException\b', re.I)
MAVEN_LAUNCHER = re.compile(r'^at\s+.*\b(?:Maven\d*(?:Launcher|Main)|classworlds\.launcher\.Launcher)\.\w+\b', re.I)
POM_PARSE_FAILURE = re.compile(r'^(?:\[ERROR\]\s*|ERROR:\s*)?Failed to parse POMs?\b', re.I)
BUILD_PROBE = re.compile(r'\b(?:conftest\b|compile[- ]only probe|compiler (?:feature |flag )?test|'
                         r'feature[- ]test probe|(?:checking|testing) whether (?:the )?(?:compiler|linker)\b)', re.I)
DIAGNOSTIC_PREFIX = re.compile(r'^(?:\[(?:ERROR|FATAL)\]|(?:error|fatal):)\s*(?P<detail>.+)$', re.I)
DIAGNOSTIC_EXCEPTION = re.compile(r'^(?:Caused by:\s+)?(?P<type>(?:[\w$]+\.)*[\w$]+(?:Exception|Error)):\s*(?P<detail>\S.*)$')
DIAGNOSTIC_FILE = re.compile(r'^\S+:\d+(?::\d+)?:\s*(?:error|fatal):?\s+(?P<detail>\S.*)$', re.I)
DIAGNOSTIC_HINT = re.compile(r'^(?:warning\b|note:|hint:|retrying\b)', re.I)
GENERIC_OUTCOME = re.compile(r'^(?:failed to (?:execute goal|solve|build|run|introspect build steps)|'
                             r'build (?:failed|failure)|execution failed for task|after .* failed|'
                             r'there (?:are|were) test failures|compilation failure|there was an error|'
                             r'process completed|script returned|error fetching remote repo|'
                             r'command failed|stage .+ skipped|step .+ failed|->\s*\[help \d+\]|'
                             r'for more information|to see the full stack trace)\b', re.I)
WRAPPED_EXCEPTION = re.compile(r'(?:^|\.)(?:InvocationTargetException|ExecutionException|CompletionException|'
                               r'MojoExecutionException|BuildException|CalledProcessError)$')
DIAGNOSTIC_SIGNAL = re.compile(r'\b(?:could not|cannot|unable|invalid|mismatch|must|missing|incompatible|'
                               r'violation|unexpected|unavailable|refused|not found|timeout|corrupt|denied|exceeds|'
                               r'duplicate|not supported|not initialized|requires?|malformed|exceeded|failed to open|'
                               r'does not exist|out of (?:memory|space))\b', re.I)

_ARCHIVE_INTERVAL = timedelta(minutes=8)
_ARCHIVE_LINES = 180
_ARCHIVE_REPORT_LINES = 256
_NATIVE_WINDOWS = 200
_MAX_LOG_ROWS = 100_000
_NEIGHBOR_ROWS = 18
_OBSERVATION_LIMIT = 3
_OBSERVATION_CONTEXT_LINES = 48


@dataclass(frozen=True)
class LogLine:
    number: int
    at: datetime
    timestamp_reported: bool
    text: str
    task: str = ''
    stage: str = ''
    expected: bool = False
    stage_name: str = ''


@dataclass(frozen=True)
class Step:
    name: str
    start: datetime
    end: datetime
    failed: bool


def _safe_display(text):
    cleaned = clean(HOME_DIR.sub('[home]', text), 512)
    cleaned = SAFE_DISPLAY.sub('[operation]', cleaned)
    cleaned = safe_clause(cleaned)
    return cleaned if cleaned and '[untrusted' not in cleaned and not UNSAFE.search(cleaned) else ''


def _log(record, cutoff):
    """Preserve original line numbers while stripping echoed provider commands."""
    stage = ''
    echo_depth = 0
    hide_secret = False
    expected = False
    jenkins = []
    gradle_details = False
    for number, raw in enumerate(StringIO(record.text, newline=None), 1):
        text = PRINTABLE_REDACTION_EDGE.sub('', PRINTABLE_ANSI.sub('', ANSI.sub('', raw))).strip()
        if hide_secret:
            hide_secret = not bool(PEM_END.search(text))
            continue
        if PEM_BEGIN.search(text):
            hide_secret = not bool(PEM_END.search(text))
            continue
        stamp = TIMESTAMP.match(text)
        try:
            at = instant(stamp['at']) if stamp else record.observed
        except ValueError:
            continue
        if at > cutoff or at > record.observed:
            continue
        if stamp:
            text = text[stamp.end():].strip()
        if COMMAND_GROUP.match(text):
            stage = f'command-{number}'
            echo_depth = 1
            expected = False
            continue
        if echo_depth:
            if GROUP.match(text):
                echo_depth += 1
            elif END_GROUP.match(text):
                echo_depth -= 1
            continue
        if begin := JENKINS_OPEN.match(text):
            jenkins.append((f'jenkins-{number}', _safe_display(begin['name'])) if begin['name'] else ('', ''))
            expected = False
            continue
        if JENKINS_CLOSE.match(text):
            if jenkins:
                jenkins.pop()
            expected = False
            continue
        if EXPECTED_START.match(text):
            expected = True
            continue
        if EXPECTED_END.match(text):
            expected = False
            continue
        if GRADLE_DETAILS.match(text):
            gradle_details = True
            continue
        if GRADLE_SECTION.match(text):
            gradle_details = False
        if gradle_details and text.startswith('> '):
            text = text[2:].strip()
        if not text or MARKER.match(text) or PRIVATE_ENV.match(text) or ECHO.match(text):
            continue
        branch, branch_name = next((item for item in reversed(jenkins) if item[0]), ('', ''))
        match = BUILDKIT_LINE.match(text)
        yield LogLine(number, at, bool(stamp), match['detail'] if match else text,
                      f"build-task-{match['operation']}" if match else '', branch or stage, expected, branch_name)


def _steps(value, cutoff):
    if not isinstance(value, list) or not value or len(value) > _NATIVE_WINDOWS:
        return ()
    steps = []
    for row in value:
        if not isinstance(row, dict) or not isinstance(row.get('name'), str):
            return ()
        status = row.get('conclusion')
        if status in (None, 'skipped') and not row.get('started_at') and not row.get('completed_at'):
            continue
        try:
            start, end = instant(row.get('started_at')), instant(row.get('completed_at'))
        except ValueError:
            return ()
        if start > end:
            return ()
        if start <= cutoff:
            steps.append(Step(_safe_display(row['name']) or 'Workflow step', start, end,
                              status in ('failure', 'timed_out') and end <= cutoff))
    return tuple(steps)


def _native_jenkins(records, cutoff):
    outcomes = []
    for record in records:
        native = record.event.get('native_jenkins')
        if record.purpose not in ('trace', 'failure') or not isinstance(native, dict) or native.get('provider') != 'jenkins':
            continue
        try:
            end = instant(native.get('completed_at'))
        except ValueError:
            continue
        if end > min(cutoff, record.observed) or end != record.recorded:
            continue
        outcomes.append(native)
    if not outcomes:
        return None, ()
    job = outcomes[0]
    if any(other != job for other in outcomes[1:]):
        return 'conflict', ()
    if job.get('result') not in ('FAILURE', 'FAILED'):
        return 'not_failed', ()
    stages = job.get('stages')
    if not isinstance(stages, list) or not stages or len(stages) > _NATIVE_WINDOWS:
        return 'failed', ()
    prepared = [dict(name=row.get('name'), started_at=row.get('started_at'), completed_at=row.get('completed_at'),
                     conclusion='failure' if row.get('status') in ('FAILED','FAILURE') else
                                'skipped' if row.get('status') == 'NOT_EXECUTED' else 'success')
                for row in stages if isinstance(row, dict)]
    return 'failed', _steps(prepared, cutoff) if len(prepared) == len(stages) else ()


def _terminal(row):
    if PASS_LINE.match(row.text):
        return None
    if BUILDKIT_FAILURE.match(row.text) and row.task:
        return 'task', row.task
    if failure := TEST_TERMINAL.match(row.text):
        return 'test', failure['pytest'] or failure['test']
    if failure := TEST_FAILURE_BLOCK.match(row.text):
        return 'test-block', failure['target'] or f"{failure['class']}:{failure['method']}"
    if NATIVE_TERMINAL.match(row.text):
        return 'job', row.stage
    if JENKINS_TERMINAL.match(row.text):
        return 'jenkins', row.stage
    if TOOL_TERMINAL.match(row.text) or JENKINS_STEP_FAILED.match(row.text):
        return 'tool', row.stage
    return None


def _diagnostic(row, test_failed, neighbors=()):
    text = row.text
    if row.expected or PASS_LINE.match(text) or WARNING.match(text) or STATUS_WRAPPER.match(text) or BUILD_PROBE.search(text):
        return None
    # Classification uses a safe display version. A masked line cannot anchor a cause.
    safe = _safe_display(text)
    if not safe or '[masked]' in safe:
        return None
    if GIT_RESET_FAILURE.match(safe) and any(GIT_OBJECT_UNREADABLE.match(other.text) for other in neighbors
                                             if other.number < row.number):
        return 'config', 'git_checkout_object_unreadable', 'Git could not reset the checkout after reporting unreadable objects.', safe, 5
    if UNMERGEABLE.search(safe):
        return 'config', 'pull_request_not_mergeable', 'The source provider rejected the pull request as not mergeable.', safe, 5
    if WAIT_CONDITION.search(safe) and (WAIT_TIMEOUT.search(safe) or any(WAIT_TIMEOUT.search(other.text) for other in neighbors)):
        return 'code', 'test_condition_timeout', 'The test failed when its expected condition did not hold within the wait limit.', safe, 5
    if ARTIFACT_DOWNLOAD.search(safe) and ARTIFACT_TRANSPORT.search(safe):
        return 'api', 'dependency_resolution_failure', 'The build could not download a dependency because the repository connection failed.', safe, 5
    if LAUNCHER_EXCEPTION.match(safe) and any(MAVEN_LAUNCHER.match(other.text) for other in neighbors) and \
            any(POM_PARSE_FAILURE.match(other.text) for other in neighbors):
        return ('config', 'maven_bootstrap_unsupported_operation', 'The Maven launcher raised an unsupported operation during project bootstrap.',
                safe, 5)
    status = HTTP_STATUS.search(safe)
    if status and NETWORK.search(text) and NETWORK_OUTCOME.search(safe):
        code = status['code'] or status['response']
        if code in ('401', '403'):
            return ('access', 'authentication_failed' if code == '401' else 'permission_denied',
                    f'The failed operation received HTTP {code}.', safe, 4)
        if code == '429':
            return 'api', 'upstream_rate_limited', 'The failed operation received an HTTP 429 rate-limit response.', safe, 4
        return 'api', 'http_upstream_failure', f'The failed operation received an HTTP {code} upstream error.', safe, 4
    if AUTH.search(safe):
        return 'access', 'authentication_failed', 'The failed operation reported an authentication failure.', safe, 4
    if DENIED.search(safe):
        return 'access', 'permission_denied', 'The failed operation reported an access denial.', safe, 4
    if CONNECTION_REFUSED.search(safe) and CONNECTION_CONTEXT.search(safe):
        return ('api', 'upstream_connection_refused', 'The failed operation reported a refused connection to its upstream endpoint.',
                safe, 5 if CONNECTION_DIRECT.match(safe) else 4)
    if RUNTIME_CRASH.search(safe):
        return 'code', 'native_crash', 'The runtime reported a native crash in the failed operation.', safe, 4
    if DEPENDENCY_ENCODING.search(safe):
        return 'config', 'dependency_encoding_failure', 'The failed operation reported an encoding incompatibility with a dependency version.', safe, 4
    if DEPENDENCY_MISSING.search(safe) or DEPENDENCY_COORDINATE.search(safe):
        return 'config', 'dependency_resolution_failure', 'The failed operation reported an unresolved dependency.', safe, 4
    if BYTECODE_MISMATCH.search(safe):
        return 'config', 'runtime_incompatibility', 'The runtime cannot load code compiled for the reported newer bytecode version.', safe, 6
    if RUNTIME_INCOMPATIBLE.search(safe):
        return 'config', 'runtime_incompatibility', 'The failed operation reported an unsupported runtime version.', safe, 4
    if MISSING_ENV.search(safe):
        return 'config', 'missing_environment_variable', 'The failed operation reported a missing environment variable.', safe, 4
    if WORKSPACE_CHANGED.search(safe):
        return 'config', 'gradle_workspace_changed', 'The build tool reported changes to an immutable workspace.', safe, 4
    if FORMAT_FAILURE.search(safe):
        return 'code', 'format_check_failed', 'The formatter or style check rejected input.', safe, 4
    if FORMAT_FIX.search(safe):
        # The formatter's standard message contains a suggested shell action.
        # Cite the output line with an observation rather than forwarding it.
        return 'code', 'format_check_failed', 'The formatter or style check rejected input.', 'The formatter reported files that need reformatting.', 3
    if TEST_MISMATCH.search(safe) or test_failed and STRUCTURED_ASSERTION.match(safe):
        return 'code', 'assertion_mismatch', 'A test rejected output that differed from its expectation.', safe, 4
    if test_failed and ASSERTION.search(safe) and not ASSERTION_WRAPPER.search(safe):
        return 'code', 'assertion_mismatch', 'The failed test reported an assertion mismatch.', safe, 2
    if TYPED_COMPILER.search(safe):
        return 'code', 'compiler_diagnostic', 'The failed compilation emitted a specific diagnostic.', safe, 3
    return None


def _observation(row, diagnostic):
    if diagnostic:
        return diagnostic[3], diagnostic[4]+2
    if (row.expected or PASS_LINE.match(row.text) or WARNING.match(row.text) or BUILD_PROBE.search(row.text)
            or _terminal(row) or STATUS_WRAPPER.match(row.text)):
        return None
    if not (DIAGNOSTIC_PREFIX.match(row.text) or DIAGNOSTIC_EXCEPTION.match(row.text) or DIAGNOSTIC_FILE.match(row.text)):
        return None
    safe = _safe_display(row.text)
    if not safe or '[masked]' in safe:
        return None
    match = DIAGNOSTIC_EXCEPTION.match(safe) or DIAGNOSTIC_FILE.match(safe) or DIAGNOSTIC_PREFIX.match(safe)
    if not match:
        return None
    detail = match['detail']
    exception = match.groupdict().get('type')
    if (exception and WRAPPED_EXCEPTION.search(exception) or GENERIC_OUTCOME.search(detail) or DIAGNOSTIC_HINT.search(detail)
            or not DIAGNOSTIC_SIGNAL.search(detail) or not re.search(r'\w{3,}\s+\w{3,}',detail)):
        return None
    return safe, 3 if exception or DIAGNOSTIC_FILE.match(safe) else 2


def _archive_scope(row, terminal, starts):
    boundary, scope = terminal[1]
    end = terminal[0]
    if boundary == 'test-block':
        return (row.stage == end.stage and 0 < row.number - end.number <= 12 and
                bool(STRUCTURED_ASSERTION.match(row.text)))
    if boundary == 'tool' and MAVEN_REPORT.match(end.text) and row.number > end.number:
        # Maven prints the exception chain after the BUILD FAILURE header.
        return (row.stage == end.stage and row.number - end.number <= _ARCHIVE_REPORT_LINES and
                bool(MAVEN_REPORT_LINE.match(row.text)))
    if row.number > end.number or row.at > end.at:
        return False
    if boundary == 'task':
        return row.task == scope
    # A job outcome emitted outside Jenkins stages does not identify which
    # stage failed. Its fallback scope is decided after evaluating conflicts.
    unscoped_jenkins = row.stage.startswith('jenkins-') and not end.stage
    if row.task or (row.stage != end.stage and not unscoped_jenkins) or row.number <= starts.get(end.stage, 0):
        return False
    # Untimed logs can only use physical proximity. Timed logs may contain
    # thousands of lines from the same operation within a few seconds.
    if row.timestamp_reported and end.timestamp_reported:
        return end.at - row.at <= _ARCHIVE_INTERVAL
    return end.number - row.number <= _ARCHIVE_LINES


def _witness(case, record, digest, row, detail, step=None):
    item = dict(component=case['component'], at=iso(row.at), source=_safe_display(record.source) or 'CI log capture',
                detail=detail, line=row.number, record_id=record.id, sha256=digest,
                timestamp_reported=row.timestamp_reported)
    if step:
        item['step'] = step.name
    if row.task:
        item['task'] = row.task
    return item


def _capture(case, record, cutoff, native_steps):
    if 'ci_step_windows' in case:
        steps = _steps(case['ci_step_windows'], cutoff)
        if not any(step.failed for step in steps):
            return [], 'The supplied job export has no completed failed step by the alert cutoff.', []
    else:
        steps = native_steps
        if steps and not any(step.failed for step in steps):
            return [], 'The native job metadata contains no named and completed failed stage.', []
    rows = list(islice(_log(record, cutoff), _MAX_LOG_ROWS + 1))
    if len(rows) > _MAX_LOG_ROWS:
        return [], 'The captured log exceeds the bounded CI diagnosis row limit.', []
    terminals = [(row, result) for row in rows if (result := _terminal(row))]
    by_kind = {kind: [(row, terminal) for row, terminal in terminals if terminal[0] == kind]
               for kind in ('task', 'test', 'test-block', 'job', 'jenkins', 'tool')}
    if not steps and not terminals:
        return [], 'The capture has no explicit failed operation or terminal process outcome.', []
    # A concrete failed build task or test is a narrower scope than a whole job exit.
    precise = by_kind['task'] or by_kind['test-block'] or by_kind['test']
    archived = precise or by_kind['job'] or by_kind['jenkins'] or by_kind['tool']
    tool_context = by_kind['tool'] if not precise else []
    if not steps and len({key for _, key in archived}) > 1:
        return [], 'The capture contains multiple failed operations without an unambiguous initiating step.', []
    if not steps and len(by_kind['job']) > 1 and not precise:
        return [], 'The archive has multiple terminal exits and no narrower failed operation identity.', []
    if not steps and not precise and any(JENKINS_PARALLEL.match(row.text) for row in rows):
        return [], 'Parallel stages require a terminal outcome tied to a specific operation.', []

    eligible = []
    observed = []
    starts = {row.stage: int(row.stage.split('-', 1)[1]) for row in rows if row.stage}
    occurrences = {}
    for row in rows:
        if row.stage_name:
            occurrences.setdefault(row.stage_name, set()).add(row.stage)
    for position, row in enumerate(rows):
        if steps:
            if 'ci_step_windows' not in case:
                owners = [step for step in steps if row.stage_name == step.name and
                          len(occurrences.get(step.name, ())) == 1 and
                          (not row.timestamp_reported or step.start <= row.at <= step.end)]
            else:
                owners = [step for step in steps if row.timestamp_reported and step.start <= row.at <= step.end]
            if len(owners) != 1 or not owners[0].failed:
                continue
            step = owners[0]
            anchor = next((anchor for anchor, _ in terminals
                           if row.number <= anchor.number and row.at <= anchor.at <= step.end and
                           (not row.task or row.task == anchor.task)), None)
            if row.task and not anchor:
                continue
            has_test = any((test.timestamp_reported and step.start <= test.at <= step.end or
                            bool(row.stage) and row.stage == test.stage)
                           for test, _ in by_kind['test']+by_kind['test-block'])
        else:
            possible = [anchor for anchor in archived+tool_context if _archive_scope(row, anchor, starts)]
            if not possible:
                continue
            anchor, _ = min(possible, key=lambda item: (abs(item[0].number-row.number),item[0].number))
            step = None
            has_test = bool(by_kind['test'] or by_kind['test-block'])
        neighbors = ()
        if GIT_RESET_FAILURE.match(row.text) or WAIT_CONDITION.search(row.text) or LAUNCHER_EXCEPTION.match(row.text):
            neighbors = tuple(other for other in rows[max(0, position-_NEIGHBOR_ROWS):position+_NEIGHBOR_ROWS+1]
                              if other.stage == row.stage and other.task == row.task and
                              abs(other.number-row.number) <= _NEIGHBOR_ROWS and not other.expected and
                              not PASS_LINE.match(other.text))
        diagnostic = _diagnostic(row, has_test, neighbors)
        if diagnostic:
            eligible.append((row, diagnostic, step, anchor))
        if result := _observation(row, diagnostic):
            observed.append((row, result[0], result[1], step, anchor))
    if not observed:
        return [], 'The failed step evidence contains no specific safe diagnostic with matching outcome context.', []
    if len({step or row.stage or row.task for row, _, _, step, _ in observed}) != 1:
        return [], 'More than one archived or native operation has evidence without an ordering witness.', []

    digest = sha256(record.text.encode()).hexdigest()
    diagnostics = []
    seen = set()
    main = min(eligible, key=lambda item: (-item[1][-1], item[0].at, item[0].number))[0] if eligible else None
    def observation_score(item):
        row, _, weight, _, anchor = item
        return -weight, abs(row.number-anchor.number) if main is None and anchor else 0, row.at, row.number
    for row, detail, weight, step, _ in sorted(observed, key=observation_score):
        if main and weight < 4 and abs(row.number-main.number) > _OBSERVATION_CONTEXT_LINES:
            continue
        if detail not in seen:
            diagnostics.append(_witness(case, record, digest, row, detail, step))
            seen.add(detail)
        if len(diagnostics) == _OBSERVATION_LIMIT:
            break
    if not eligible:
        return [], 'The failed operation has concrete diagnostics without a supported mechanism classification.', diagnostics
    # A compiler error or bare test assertion may be an effect of a more specific
    # access, network, or process outcome. Equally grounded mechanisms conflict.
    best = max(value[1][-1] for value in eligible)
    strong = [value for value in eligible if value[1][-1] == best]
    if len({(value[1][1], value[2]) for value in strong}) > 1:
        return [], 'Competing diagnostics in one failed operation support different mechanisms.', diagnostics
    row, diagnostic, step, anchor = min(strong, key=lambda value: (value[0].at, value[0].number))
    family, mechanism, summary, detail, _ = diagnostic
    witnesses = [_witness(case, record, digest, row, detail, step)]
    if anchor and anchor.number != row.number:
        detail = ('The captured build task ended in failure.' if anchor.task else
                  'The captured execution reported a failing test or nonzero process outcome.')
        witnesses.append(_witness(case, record, digest, anchor, detail, step))
    return [dict(family=family, mechanism=mechanism, component=case['component'], summary=summary,
                 mode='ci_failed_step', witnesses=witnesses,
                 boundary=('provider_step_window' if 'ci_step_windows' in case else 'provider_stage_status')
                 if step else 'archived_terminal')], None, diagnostics


def assess(case, catalog):
    """Read matching snapshots and report a diagnostic only when outcome-bound."""
    cutoff = instant(case['at'])
    captures = {}
    scoped = []
    for record in catalog.by_run.get(case['run_id'], ()):
        if record.case_id not in (None, case.get('id')) or record.component != case['component'] or record.observed > cutoff:
            continue
        scoped.append(record)
        if record.purpose == 'ci_log':
            captures.setdefault(record.text, record)
    if not captures:
        return dict(candidates=[], reasons=['No captured log matches this CI job and alert cutoff.'], observed_diagnostics=[])
    if len(captures) != 1:
        return dict(candidates=[], reasons=['Multiple distinct CI log captures match the same job scope.'], observed_diagnostics=[])
    native_result, native_steps = _native_jenkins(scoped, cutoff)
    if native_result in ('conflict', 'not_failed'):
        return dict(candidates=[], reasons=['The native job export does not establish a single failed build.'], observed_diagnostics=[])
    candidates, reason, diagnostics = _capture(case, next(iter(captures.values())), cutoff, native_steps)
    return dict(candidates=candidates, reasons=[] if reason is None else [reason], observed_diagnostics=diagnostics)
