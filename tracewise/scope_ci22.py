"""Outcome-bound diagnostics with producer envelope and failure-block support."""
from hashlib import sha256
from itertools import islice
import re
from .data import instant
from .ci20 import (
    _terminal as _legacy_terminal, _steps, _native_jenkins, _witness, _archive_scope, _MAX_LOG_ROWS, _NEIGHBOR_ROWS,
    _OBSERVATION_LIMIT, _OBSERVATION_CONTEXT_LINES, JENKINS_PARALLEL, PASS_LINE,
    WARNING, BUILD_PROBE, TEST_MISMATCH, MAVEN_REPORT, NATIVE_TERMINAL)
from .diagnostics22 import classify,lines,contextual,RETRY,SUMMARY_TEST,TEST_RESULT,TEST_DIFF,NONCAUSE,LOG_LEVEL

def _terminal(row):
    if row.text.startswith('[Task] :') and row.text.endswith(' FAILED'):
        return 'tool',row.stage
    return _legacy_terminal(row)

def _scope(row, anchor, starts, job_ends):
    end,(kind,_)=anchor
    if end.text.startswith('[Task] :') and row.stage==end.stage and 0<end.number-row.number<=2048:
        return bool(re.search(r'Exception|AssertionError|^Caused by:|(?:^|\s)(?:error|fatal):',row.text,re.I))
    # Many runners emit the failure name first, then its actual vs expected
    # diagnostic, then the exit. Never continue through an intervening exit.
    end,(kind,_) = anchor
    if kind=='test' and end.number < row.number <= end.number+1024:
        return (row.task==end.task and row.stage==end.stage and
                not any(end.number < j <= row.number for j in job_ends) and
                bool(TEST_MISMATCH.search(row.text) or TEST_DIFF.search(row.text)))
    return _archive_scope(row,anchor,starts)

def _valid_neighbor(other,row):
    return (other.stage == row.stage and other.task == row.task
            and abs(other.number-row.number)<=_NEIGHBOR_ROWS
            and not contextual(other) and not PASS_LINE.match(other.text)
            and not WARNING.match(other.text) and not BUILD_PROBE.search(other.text)
            and not NONCAUSE.search(other.text) and not LOG_LEVEL.search(other.text))

_FAILED_TOOL=re.compile(r'^\[(?:INFO|ERROR)\]\s+BUILD FAILURE\s*$',re.I)
_FATAL_TRANSFER=re.compile(r'^(?:ERROR: )?(?:Error (?:cloning|fetching) remote repo|Failed to (?:fetch|clone) (?:remote|repository))\b',re.I)
_SUCCESS=re.compile(r'^(?:\[(?:INFO|ERROR)\]\s*)?BUILD SUCCESS(?:FUL)?(?:\s|$)',re.I)

_WARN_HEAD=re.compile(r'^(?:[0-9:.,TZ +\-]{0,34}\s*)?(?:\[[^\]]{1,100}\]\s*)?(?:WARN(?:ING)?\b|\[WARN(?:ING)?\])',re.I)
_THROWABLE=re.compile(r'(?:[\w$]+\.)*[\w$]*(?:Error|Exception)(?:\s|:|$)')
_TRACE_CHILD=re.compile(r'^(?:at\s+[\w$./]+|Caused by:\s*|Suppressed:\s*|\.{3}\s+\d+ more$)')
_RUN_START=re.compile(r'^\[INFO\]\s+Running\s+([\w.$]+)$')
_RUN_END=re.compile(r'^\[(INFO|ERROR|WARNING)\]\s+Tests run:\s*([1-9]\d{0,8}),\s*Failures:\s*(\d{1,9}),\s*Errors:\s*(\d{1,9})\b'
                    r'(?:,\s*Skipped:\s*(\d{1,9}))?([^\r\n]{0,190}?)-- in ([\w.$]+)$')
_TEST_DETAIL=re.compile(r'^\[ERROR\]\s+.+<<< (?:FAILURE|ERROR)!')
_ATTEMPT=re.compile(r'^\[(ERROR|WARNING|INFO)\]\s+Run ([1-9]\d?):\s+(.+)$')

def _warning_rows(rows):
    """A warning owns at most one root throwable and its nested children."""
    warning={}
    for row in rows:
        key=row.stage,row.task
        if row.expected:
            warning.pop(key,None)
            continue
        # Only producer timestamps can end a chain by elapsed time. Give
        # line-by-line emission of the same stack one clock tick of slack.
        if key in warning and row.timestamp_reported and warning[key][1] is not None:
            if (row.at-warning[key][1]).total_seconds()>1:
                warning.pop(key)
        if match:=_WARN_HEAD.match(row.text):
            # An inline stack header already consumes the root slot.
            inline=row.text[match.end():].lstrip(' :-')
            seen=bool(_THROWABLE.match(inline) or re.search(
                r'\b(?:deprecated|will be removed|scheduled for removal)\b',inline,re.I))
        elif key in warning and (_TRACE_CHILD.match(row.text) or
                                 (not warning[key][0] and _THROWABLE.match(row.text))):
            seen=True
        else:
            warning.pop(key,None)
            continue
        warning[key]=(seen,row.at if row.timestamp_reported else None)
        yield row.number


_FLAKE_TOTAL=re.compile(r'^\[(?:INFO|WARNING)\]\s+Tests run: [1-9]\d*, Failures: 0, Errors: 0, Skipped: \d+, Flakes: ([1-9]\d{0,6})$')
_FLAKE_NAME=re.compile(r'^\[WARNING\]\s+([\w.$]+(?:\([^()]*\))?(?:\[\d+\])?)$')
_DETAIL_NAME=re.compile(r'^\[ERROR\]\s+([\w.$]+(?:\([^()]*\))?(?:\[\d+\])?)\s+.*<<< (?:FAILURE|ERROR)!')

def _recovered_reports(rows,skip):
    """Bind delayed runner retries by full test identity including parameter index."""
    pending={}
    for i,r in enumerate(rows):
        key=r.stage,r.task
        if r.expected or _terminal(r) or RETRY.match(r.text) or _SUCCESS.match(r.text):
            pending.pop(key,None)
            continue
        if (m:=_RUN_END.match(r.text)) and m[1]=='ERROR':
            invalid,details,numbers=pending.setdefault(key,[False,{},[]])
            numbers.append(r.number)
            count=int(m[3])+int(m[4])
            j=i+1
            while j<len(rows) and (rows[j].stage,rows[j].task)==key and not rows[j].expected:
                d=_DETAIL_NAME.match(rows[j].text)
                if not d or not d[1].startswith(m[7]+'.') or d[1] in details:
                    break
                details[d[1]]=False
                count-=1
                numbers.append(rows[j].number)
                j+=1
                if j<len(rows) and (rows[j].stage,rows[j].task)==key and not rows[j].expected and _THROWABLE.match(rows[j].text):
                    numbers.append(rows[j].number)
                    j+=1
                    while j<len(rows) and (rows[j].stage,rows[j].task)==key and not rows[j].expected and _TRACE_CHILD.match(rows[j].text):
                        numbers.append(rows[j].number)
                        j+=1
            if count!=0:
                pending[key][0]=True
        elif key in pending:
            invalid,details,numbers=pending[key]
            if r.text=='[WARNING] Flakes:':
                j=i+1
                while j+2<len(rows) and (name:=_FLAKE_NAME.match(rows[j].text)):
                    if (name[1] not in details or details[name[1]] or
                        any((x.stage,x.task)!=key or x.expected for x in rows[j:j+3]) or
                        rows[j+1].number not in skip or not re.match(r'^\[ERROR\]\s+Run 1:',rows[j+1].text)
                        or not re.fullmatch(r'\[INFO\]\s+Run 2:\s+PASS',rows[j+2].text)):
                        pending[key][0]=True
                        break
                    details[name[1]]=True
                    j+=3
                    if j<len(rows) and rows[j].text=="[INFO]":
                        j+=1
            elif m:=_FLAKE_TOTAL.match(r.text):
                if not invalid and len(details)==int(m[1]) and all(details.values()):
                    skip.update(numbers)
                pending.pop(key)
            elif 'Tests run:' in r.text and '-- in ' not in r.text:
                pending.pop(key)


def _passing_tests(rows):
    """Exclude passing fixtures and successful retries scoped to the same runner.

    A repeated class must complete the full original test count with no
    skips. Never discard a partial retry, or diagnostics outside the test.
    """
    skip=set(_warning_rows(rows))
    active={}
    failed={}
    attempts=[]
    for i,row in enumerate(rows):
        key=row.stage,row.task
        if row.expected or _terminal(row) or RETRY.match(row.text) or _SUCCESS.match(row.text):
            active.pop(key,None)
            failed.pop(key,None)
            attempts=[]
            continue
        # An ordered, uninterrupted runner list may show several failed
        # attempts followed by one PASS. A standalone PASS proves nothing.
        item=_ATTEMPT.match(row.text)
        if item and item[1] in ('ERROR','WARNING') and item[2]=='1':
            attempts=[row]
        elif (item and attempts and (attempts[0].stage,attempts[0].task)==key
              and row.number==attempts[-1].number+1 and int(item[2])==len(attempts)+1):
            if item[1]=='INFO' and item[3]=='PASS':
                skip.update(r.number for r in attempts)
                attempts=[]
            elif item[1] in ('ERROR','WARNING'):
                attempts.append(row)
            else:
                attempts=[]
        else:
            attempts=[]
        if match:=_RUN_START.match(row.text):
            if key in active or (key in failed and failed[key][0]!=match[1]):
                failed.pop(key,None)
            active[key]=(match[1],i)
            continue
        if match:=_RUN_END.match(row.text):
            state=active.pop(key,None)
            prior=failed.pop(key,None)
            if not state or state[0]!=match[7]:
                continue
            name,start=state
            count=int(match[2])
            if int(match[3]) or int(match[4]):
                if match[1]=='ERROR':
                    history=prior[2] if prior and prior[:2]==(name,count) else []
                    history.append(row.number)
                    failed[key]=(name,count,history,'summary')
            elif match[1]!='ERROR' and '<<<' not in match[6]:
                skip.update(r.number for r in rows[start+1:i] if (r.stage,r.task)==key)
                if (prior and prior[:2]==(name,count) and match[5]=='0'
                    and 'Skipped:' not in match[6]):
                    skip.update(prior[2])
            continue
        if SUMMARY_TEST.match(row.text) or row.text.startswith('[INFO] Results:'):
            active.pop(key,None)
            failed.pop(key,None)
        elif key in failed and key not in active:
            # Only explicit test records and their contiguous stack belong
            # to the failed attempt. Unrelated errors break the association.
            name,count,history,phase=failed[key]
            if _TEST_DETAIL.match(row.text) and (row.text[7:].lstrip().startswith(name+'.')
                                                 or '('+name+')' in row.text):
                phase='detail'
            elif ((phase=='detail' and _THROWABLE.match(row.text)) or
                  (phase in ('detail','stack') and _TRACE_CHILD.match(row.text))):
                phase='stack'
            elif row.text in ('[INFO]','[ERROR]'):
                failed[key]=(name,count,history,'summary')
                continue
            else:
                failed.pop(key)
                continue
            history.append(row.number)
            failed[key]=(name,count,history,phase)
    _recovered_reports(rows,skip)
    return skip


def _parallel_agreement(case,record,rows,begin,end):
    """An interleaved stream cannot identify a worker.

    Accept a job-level explanation only when separate complete failure
    reports repeat one specific mechanism. Never infer a branch identity.
    Missing, contradictory, retried or mixed-success blocks veto the claim.
    """
    active=[r for r in rows if begin<r.number<=end and not r.expected]
    marks=[i for i,r in enumerate(active) if _FAILED_TOOL.match(r.text)]
    branch_mode=not marks
    # Branch failure notices can serve as a terminal when no sub-build
    # started, for example if every worker failed during checkout.
    if branch_mode:
        marks=[i for i,r in enumerate(active) if re.match(r'^Failed in branch \S',r.text)]
    if not 2<=len(marks)<=32 or any(_SUCCESS.match(r.text) or RETRY.match(r.text)
                                    or r.task for r in active):
        return None
    blocks=[]
    # Multiple complete, failing test summaries can be interleaved. Require
    # a distinct failed-test detail for each observed run and a separate
    # test error count. A passing fixture is never a test failure witness.
    test_faults=[]
    totals=[r for r in active if SUMMARY_TEST.match(r.text) and '<<<' not in r.text]
    if len(totals)>=len(marks) and not branch_mode:
        for i,r in enumerate(active):
            if not re.match(r'^\[ERROR\].+<<< ERROR!',r.text):
                continue
            for x in active[i+1:i+3]:
                if (0<x.number-r.number<=2 and r.stage==x.stage and not contextual(x) and
                    re.match(r'^(?:[\w$]+\.)+[\w$]+Exception:',x.text)):
                    claim,_=classify(x,True,(r,))
                    if claim and claim[1]=='test_failure':
                        test_faults.append((claim,x))
                    break
        if len(test_faults)>=len(marks) and all(
                re.search(r'\bFailures:\s*0,\s*Errors:\s*[1-9]',t.text) for t in totals):
            digest=sha256(record.text.encode()).hexdigest()
            evidence=[_witness(case,record,digest,x,c[3]) for c,x in test_faults[:2]]
            return dict(family='code',mechanism='test_failure',component=case['component'],
                        mode='ci_failed_step',boundary='repeated_failure_reports',witnesses=evidence,
                        summary='Several failed test reports recorded uncaught exceptions. Worker attribution remains open.')
    used_end=0
    for j,(start,stop) in enumerate(zip([-1]+marks[:-1],marks)):
        high=active[stop]
        diagnostics=[]
        # A runner's explicit failed test table is narrower than the
        # stream of all test output. Exceptions printed by a passing
        # fixture in another worker are not runner result records.
        run=[r for r in active[start+1:stop] if r.number>used_end]
        # Maven may emit the decisive plugin report *after* its failure
        # header. End at the troubleshooting hint, next job or next header.
        if not branch_mode:
            bound=marks[j+1] if j+1<len(marks) else len(active)
            trailer=[]
            for extra in active[stop+1:min(bound,stop+65)]:
                if re.search(r'^(?:\[ERROR\] (?:To see|Re-run|For more information|\[Help)|\[Pipeline\]|Finished:)',extra.text,re.I):
                    break
                if extra.text.startswith('[ERROR]'):
                    trailer.append(extra)
            if any('Failed to execute goal' in x.text for x in trailer):
                run=run+trailer
                used_end=trailer[-1].number
        header=next((i for i,r in enumerate(run)
                     if re.match(r'^\[ERROR\]\s+(?:Failures|Errors):\s*$',r.text)),None)
        if header is not None and any(SUMMARY_TEST.match(x.text) for x in run[header:]):
            run=[r for i,r in enumerate(run) if i>=header or r.text.startswith('[ERROR]')]
        for r in run:
            if contextual(r) or not re.match(r'^(?:\[ERROR\]|fatal:|Caused by:|(?:[\w$]+\.)+[\w$]+(?:Error|Exception):)',r.text):
                continue
            if r.at>high.at and r.number<high.number:
                continue
            test=bool(re.search(r'(?:Test|test|junit|Assert)',r.text))
            claim,_=classify(r,test,())
            if claim and claim[-1]>=4:
                diagnostics.append((claim,r,high))
        if not diagnostics or len({item[0][:2] for item in diagnostics})!=1:
            return None
        blocks.append(max(diagnostics,key=lambda x:x[0][-1]))
    if len({item[0][:2] for item in blocks})!=1:
        return None
    digest=sha256(record.text.encode()).hexdigest()
    (family,mechanism,summary,_,_),_,_=blocks[0]
    evidence=[_witness(case,record,digest,row,claim[3]) for claim,row,_ in blocks[:2]]
    return dict(family=family,mechanism=mechanism,component=case['component'],
                mode='ci_failed_step',boundary='repeated_failure_reports',witnesses=evidence,
                summary=summary+' Repeated failed build reports agree. The worker and order remain unresolved.')


def _local_exits(rows):
    """Index two-phase tool failures that may precede a long cleanup stream.

    The second message must also report a failure in the same operation.
    This does not extend general lookback or turn a lone early error into
    a cause. Successful retries are still screened by the caller.
    """
    result={}
    for i,anchor in enumerate(rows):
        if anchor.expected or contextual(anchor):
            continue
        if _FATAL_TRANSFER.search(anchor.text):
            for candidate in rows[max(0,i-5):i]:
                if (candidate.stage==anchor.stage and candidate.task==anchor.task and candidate.at<=anchor.at
                     and re.match(r'^ERROR: (?:Timeout|Operation timed out) after ',candidate.text,re.I)):
                    result[candidate.number]=anchor
    return result


def _capture(case, record, cutoff, native_steps, collect=None):
    if 'ci_step_windows' in case:
        steps = _steps(case['ci_step_windows'], cutoff)
        if not any(step.failed for step in steps):
            return [], 'The supplied job export has no completed failed step by the alert cutoff.', []
    else:
        steps = native_steps
        if steps and not any(step.failed for step in steps):
            return [], 'The native job metadata contains no named and completed failed stage.', []
    rows = list(islice(lines(record, cutoff), _MAX_LOG_ROWS + 1))
    if len(rows) > _MAX_LOG_ROWS:
        return [], 'The captured log exceeds the bounded CI diagnosis row limit.', []
    passed=_passing_tests(rows)
    rows=[row for row in rows if row.number not in passed]
    terminals = [(row, result) for row in rows if not row.expected and (result := _terminal(row))]
    suites=[r for r in rows if not contextual(r) and SUMMARY_TEST.match(r.text)]
    if len(suites)==1 and any(row.number>suites[0].number and kind[0] in ('tool','job','jenkins') for row,kind in terminals):
        # A test producer can report a unique failed suite long before the job exits.
        by_suite=suites[0]
    else:
        by_suite=None
    # Associate uncaught exception rows with the runner's per-test
    # envelopes. Extend the region only within one failing task or stage.
    test_details={}
    linked_suite=by_suite or (suites[-1] if 1<len(suites)<=120 and
                    len({(r.stage,r.task) for r in suites})==1 and
                    any(r.number>suites[-1].number and k[0] in ('job','jenkins','tool') for r,k in terminals) else None)
    if linked_suite:
        for i,r in enumerate(rows):
            if (not contextual(r) and r.stage==linked_suite.stage and r.task==linked_suite.task and
                re.match(r'^\[ERROR\] .+<<< (?:ERROR|FAILURE)!',r.text)):
                for nxt in rows[i+1:i+4]:
                    if (nxt.task==r.task and nxt.stage==r.stage and
                        re.match(r'^(?:[\w$]+\.)+[\w$]+(?:Error|Exception):',nxt.text) and
                        abs(r.number-linked_suite.number)<4096):
                        test_details[nxt.number]=r
    if len(terminals)>512:
        return [], 'Too many independent failure markers to link an operation safely.', []
    job_ends={row.number for row,kind in terminals if kind[0]=='job'}
    successes=[r for r in rows if not r.expected and re.match(r'^(?:\[INFO\]\s*)?BUILD SUCCESS(?:FUL)?(?:\s|$)',r.text,re.I)]
    if any(not r.expected and re.fullmatch(r'Finished:\s*SUCCESS',r.text,re.I) for r in rows):
        return [], 'A final successful job conflicts with the failure cue.', []
    by_kind = {kind: [(row, terminal) for row, terminal in terminals if terminal[0] == kind]
               for kind in ('task', 'test', 'test-block', 'job', 'jenkins', 'tool')}
    if not steps and not terminals:
        return [], 'The capture has no explicit failed operation or terminal process outcome.', []
    # A concrete failed build task or test is a narrower scope than a whole job exit.
    precise = by_kind['task'] or by_kind['test-block'] or by_kind['test']
    archived = precise or by_kind['job'] or by_kind['jenkins'] or by_kind['tool']
    tool_context = by_kind['tool'] if not precise else []
    # Interleaved, untimed parallel consoles do not safely identify a
    # failing branch even when REST includes stage durations.
    forks=[r.number for r in rows if JENKINS_PARALLEL.match(r.text) and not r.expected]
    parallel=bool(archived and not precise and any(JENKINS_PARALLEL.match(row.text) for row in rows)
                  and (not steps or ('ci_step_windows' not in case and
                                     any(not r.timestamp_reported and r.stage_name for r in rows))))
    # A fan-out later in the job cannot retroactively invalidate a
    # uniquely failed, earlier native stage. A single matrix branch with
    # a bounded, named stage is effectively serial.
    before_fork=None
    if parallel and steps and forks and 'ci_step_windows' not in case:
        branches={r.stage for r in rows if r.stage_name.startswith('Branch:')}
        joins=[r.number for r in rows if r.text=='[Pipeline] // parallel']
        if (len(forks)==len(joins)==len(branches)==1 and
                any(r.timestamp_reported and r.stage_name and forks[0]<r.number<joins[0] for r in rows)):
            parallel=False
        elif any(r.number<forks[0] and _FAILED_TOOL.match(r.text) and r.stage_name and
                 any(step.name==r.stage_name and step.failed for step in steps) for r in rows):
            before_fork=forks[0]
            parallel=False
    if parallel:
        # Interleaved logs cannot assign a branch. Surface bounded evidence
        # for the operator, without promoting it to a named mechanism.
        receipts=[]
        digest=sha256(record.text.encode()).hexdigest()
        end=max(r.number for r,_ in archived)
        if 'ci_step_windows' not in case and forks and len(forks)==1 and steps and any(step.failed for step in steps):
            common=_parallel_agreement(case,record,rows,forks[0],end)
            if common:
                return [common],None,[]
        for position,row in enumerate(rows):
            if row.number>end or contextual(row) or not re.search(r'(?i)(?:error|exception|fatal|mismatch|failed|could not|not found)',row.text):
                continue
            diagnostic,result=classify(row,False,())
            if result:
                receipts.append((result[1],row,result[0]))
        observed=[]
        seen=set()
        for _,row,msg in sorted(receipts,key=lambda x:(-x[0],x[1].number)):
            if msg in seen:
                continue
            seen.add(msg)
            observed.append(_witness(case,record,digest,row,msg))
            if len(observed)>=3:
                break
        return [],'Parallel execution needs a branch-specific job or stage result to identify the initiating failure.',observed
    if not steps and len({key for _, key in archived}) > 1:
        return [], 'The capture contains multiple failed operations without an unambiguous initiating step.', []
    if not steps and len(by_kind['job']) > 1 and not precise:
        return [], 'The archive has multiple terminal exits and no narrower failed operation identity.', []


    local_exits=_local_exits(rows) if not precise and not steps else {}
    # A plugin process is independent from the build command it launches.
    # A successful sub-build cannot clear a failed agent handshake. Require
    # both ends of the failure and one unique launch, not a generic EOF.
    launcher={}
    if not steps and not precise and not forks and len(by_kind['jenkins'])==1:
        failed_launch=[(i,r) for i,r in enumerate(rows) if not r.stage and not r.task and not contextual(r)
                       and re.match(r'^Exception in thread "main" (?:java\.lang\.)?(?:UnsupportedClassVersionError|NoSuchMethodError|NoClassDefFoundError):',r.text)]
        handshakes=[(j,r) for j,r in enumerate(rows) if not r.stage and not r.task and not contextual(r)
                    and re.match(r'^(?:java\.io\.)?EOFException: .*(?:stream|channel)',r.text,re.I)]
        if len(failed_launch)==len(handshakes)==1:
            i,row=failed_launch[0]
            j,end=handshakes[0]
            tail=[x.text for x in rows[j+1:j+17] if not x.expected]
            if (i<j and row.at<=end.at and end.number<by_kind['jenkins'][0][0].number
                and any(re.match(r'^at (?:jenkins|hudson)\..*\.agent\..*\.main\(',x.text) for x in rows[i+1:i+36] if not x.expected)
                and any(re.match(r'^at (?:hudson|jenkins)\.remoting\..*\.negotiate\(',t) for t in tail)
                and any('MavenProcessFactory.newProcess(' in t for t in tail)
                and not any(RETRY.match(x.text) or 'agent connected' in x.text.lower() for x in rows[i:j])):
                launcher[row.number]=end
                local_exits[row.number]=end
    eligible = []
    observed = []
    readings = []
    starts = {row.stage: int(row.stage.split('-', 1)[1]) for row in rows if row.stage}
    occurrences = {}
    for row in rows:
        if row.stage_name:
            occurrences.setdefault(row.stage_name, set()).add(row.stage)
    if len(successes)>512:
        return [], 'Too many completed sub-builds to separate safely.', []
    retries={(r.stage,r.task):r.number for r in rows if not r.expected and RETRY.match(r.text)}
    for position, row in enumerate(rows):
        if before_fork and row.number>=before_fork:
            continue
        if row.number<=retries.get((row.stage,row.task),0):
            continue
        if contextual(row) or (job_ends and row.number>max(job_ends) and not steps):
            continue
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
            possible = [anchor for anchor in archived+tool_context if _scope(row, anchor, starts, job_ends)]
            if row.number in local_exits and any(a.number>local_exits[row.number].number for a,_ in archived):
                possible=[(local_exits[row.number],('tool',row.stage))]
            if not possible and row.number in test_details:
                possible=[a for a in archived+tool_context if row.number<a[0].number and row.stage==a[0].stage]
            if not possible and row is by_suite:
                possible=[a for a in archived+tool_context if row.number<a[0].number and row.stage==a[0].stage]
            if not possible:
                continue
            anchor, _ = min(possible, key=lambda item: (abs(item[0].number-row.number),item[0].number))
            step = None
            has_test = bool(by_kind['test'] or by_kind['test-block'])
        if row.number not in launcher and any((ok.stage==row.stage or not ok.stage) and row.task==ok.task
               and (ok.number>row.number or (anchor and anchor.number < ok.number < row.number))
               and (step is None or (ok.timestamp_reported and step.start<=ok.at<=step.end)) for ok in successes):
            continue
        neighbors=()
        # Bound any cross-line reasoning to the same job, task and window.
        if re.search(r'Exception|^CONFLICT |expected condition|^fatal:|^\[ERROR\]|[Ff]ail|[Ee]rror|[Aa]ssert|^ERROR:',row.text):
            neighbors=tuple(other for other in rows[max(0,position-_NEIGHBOR_ROWS):position+_NEIGHBOR_ROWS+1]
                             if _valid_neighbor(other,row) and other.number>retries.get((row.stage,row.task),0) and (not step or
                                ((other.timestamp_reported and step.start<=other.at<=step.end) or
                                 ('ci_step_windows' not in case and not other.timestamp_reported))))
        has_test=has_test or row.number in test_details or any(TEST_RESULT.match(x.text) for x in neighbors)
        diagnostic,result=classify(row,has_test,neighbors)
        if collect is not None and (result or re.search(
                r'^(?:\[ERROR\]|ERROR:|fatal:|Caused by:)|(?:Exception|Error):',row.text)):
            readings.append((row, step, anchor, result, diagnostic))
        if diagnostic:
            eligible.append((row, diagnostic, step, anchor))
        if result:
            observed.append((row, result[0], result[1], step, anchor))
    # A direct exception in a failed test is the runner's proper source.
    # Drop unassociated output from other test bodies when the only
    # selected evidence comes from within a named failed test.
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
    if collect is not None:
        # Only compare rows bound to the one validated failed operation.
        # A provider's final error report can outrank an earlier side effect.
        from .semantic22 import console_readings
        collect.extend(console_readings(case, record, digest, readings, rows))
    if not eligible:
        return [], 'The failed operation has concrete diagnostics without a supported mechanism classification.', diagnostics
    # A compiler error or bare test assertion may be an effect of a more specific
    # access, network, or process outcome. Equally grounded mechanisms conflict.
    # For a suite with several distinct observed test failures, report
    # the common failure class. Selecting one assertion as the cause of
    # unrelated errors would misrepresent the runner's own breakdown.
    details=[v for v in eligible if v[0].number in test_details]
    kinds={'test_failure','assertion_mismatch','test_condition_timeout'}
    # A test's missing generated input does not independently prove that
    # the build was misconfigured. Keep the runner-level diagnosis and
    # preserve the inner exception for inspection.
    if any(v[1][1]=='test_failure' for v in details):
        eligible=[v for v in eligible if not (v[1][1]=='file_not_found'
                 and any(0<v[0].number-d[0].number<=120 and d[2]==v[2]
                         and d[0].stage==v[0].stage and d[0].task==v[0].task for d in details)
                 and re.search(r'\.(?:class|java|o|so|dll|exe|pyc|obj)\b',v[0].text,re.I))]
    if (len(details)>=2 and set(v[1][1] for v in eligible)<=kinds and
            len(set(v[1][1] for v in details))>1 and
            any(v[1][1]=='test_failure' for v in details)):
        from collections import Counter
        freq=Counter(v[1][3] for v in details)
        row, diagnostic, step, anchor=min(details,key=lambda v:(-freq[v[1][3]],v[0].number))
        _,_,_,msg,_=diagnostic
        summary='The runner reported several kinds of test failure. The cited example represents one recurring error.' if freq[msg]>1 else 'The runner reported multiple test failures. The cited example describes one of them.'
        eligible=[(row,('code','test_failure',summary,msg,3),step,anchor)]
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
        if row.number in launcher:
            detail='The CI agent channel terminated during startup negotiation.'
        if row.number in local_exits and row.number not in launcher:
            detail='The checkout tool reported a transfer failure.'
        witnesses.append(_witness(case, record, digest, anchor, detail, step))
    return [dict(family=family, mechanism=mechanism, component=case['component'], summary=summary,
                 mode='ci_failed_step', witnesses=witnesses,
                 boundary=('provider_step_window' if 'ci_step_windows' in case else 'provider_stage_status')
                 if step else 'archived_terminal')], None, diagnostics


def consistent(record,case):
    """Reject contradictory nested scopes before they can enter either reader."""
    event=record.event
    if record.case_id not in (None,case.get('id')) or record.run!=case['run_id']:
        return False
    if event.get('run_id',record.run)!=record.run or event.get('component',record.component)!=record.component:
        return False
    if any(k in case and k in event and str(case[k])!=str(event[k])
           for k in ('attempt_id','job_id','trace_id','request_id')):
        return False
    try:
        if any(instant(event[k])!=value for k,value in
               (('at',record.recorded),('observed_at',record.observed),('onset_at',record.onset)) if k in event):
            return False
        if 'native_jenkins' in event:
            meta=event['native_jenkins']
            if not isinstance(meta,dict) or meta.get('provider')!='jenkins' or instant(meta.get('completed_at'))!=record.recorded:
                return False
            if meta.get('result') not in ('FAILURE','FAILED','SUCCESS','ABORTED','UNSTABLE'):
                return False
            if ('job_id' in case and 'job_id' in meta and str(meta['job_id'])!=str(case['job_id'])):
                return False
            if str(event.get('status','')).upper() in ('SUCCESS','FAILED','FAILURE') and (
                    (event['status'].upper()=='SUCCESS') != (meta['result']=='SUCCESS')):
                return False
    except (ValueError,TypeError):
        return False
    return True


def assess(case, catalog, collect=None):
    """Read matching snapshots and report a diagnostic only when outcome-bound."""
    cutoff = instant(case['at'])
    captures = {}
    scoped = []
    for record in catalog.by_run.get(case['run_id'], ()):
        if record.case_id not in (None, case.get('id')) or record.component != case['component'] or record.observed > cutoff:
            continue
        scoped.append(record)
        if not consistent(record,case):
            return dict(candidates=[], reasons=['Native identity and catalog identity differ.'],observed_diagnostics=[])
        if record.purpose == 'ci_log':
            captures.setdefault(record.text, record)
    if not captures:
        return dict(candidates=[], reasons=['No captured log matches this CI job and alert cutoff.'], observed_diagnostics=[])
    if len(captures) != 1:
        return dict(candidates=[], reasons=['Multiple distinct CI log captures match the same job scope.'], observed_diagnostics=[])
    native_result, native_steps = _native_jenkins(scoped, cutoff)
    if native_result in ('conflict', 'not_failed'):
        return dict(candidates=[], reasons=['The native job export does not establish a single failed build.'], observed_diagnostics=[])
    if native_result=='failed' and any('native_jenkins' in rec.event and rec.event['native_jenkins'].get('stages')
                 for rec in scoped if isinstance(rec.event.get('native_jenkins'),dict)) and not native_steps:
        return dict(candidates=[], reasons=['Native stages were present but could not be validated.'],observed_diagnostics=[])
    candidates, reason, diagnostics = _capture(case, next(iter(captures.values())), cutoff, native_steps, collect)
    return dict(candidates=candidates, reasons=[] if reason is None else [reason], observed_diagnostics=diagnostics)
