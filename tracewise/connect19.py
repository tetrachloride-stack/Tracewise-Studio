"""Build read-only catalog entries from operator-selected native receipt exports."""
from hashlib import sha256
from pathlib import Path

from .ci16 import load_ci_log
from .data import LIMIT, load, instant, require
from .otel import from_trace

def read_json(path):
    with Path(path).open('rb') as f:
        data=f.read(LIMIT+1)
    return load(data)

def _base(case, key, purpose, stamp, source, *, component=None):
    digest=sha256((case['id']+'\0'+source+'\0'+str(key)).encode()).hexdigest()[:14]
    return dict(id='receipt-'+digest,case_id=case['id'],run_id=case['run_id'],
                component=component or case['component'],at=stamp,purpose=purpose,source=source)

def github_entries(case, job, *, log_path=None):
    """Project a captured workflow-job response and optional capture.

    The explicit job ID in the alert binds the user's chosen export. The
    API's step statuses are observations at the step completion times.
    """
    require(isinstance(job,dict),'Supply one GitHub job object')
    job_id=str(job.get('id'))
    require(job_id.isdecimal() and str(case.get('job_id'))==job_id,'Job export does not match alert')
    cutoff=instant(case['at'])
    source='GitHub Actions job '+job_id
    results=[]
    steps=job.get('steps') or []
    require(isinstance(steps,list) and len(steps)<=200,'Unsupported job steps')
    conclusions={'success':'SUCCESS','failure':'FAILED','timed_out':'TIMEOUT','cancelled':'ABORTED'}
    for i, step in enumerate(steps):
        stamp=step.get('completed_at')
        status=conclusions.get(step.get('conclusion'))
        if not stamp or not status or instant(stamp)>cutoff:
            continue
        # Successful sibling steps never clear a failed or unknown job.
        if status=='SUCCESS':
            continue
        message='GitHub Actions recorded this step conclusion.'
        action=step.get('name',f'Step {i+1}')
        row=_base(case, f'step-{i+1}', 'failure', stamp, source)
        event=dict(status=status, operation=action, message=message)
        row.update(event=event, message=message)
        results.append(row)
    stamp=job.get('completed_at')
    status=conclusions.get(job.get('conclusion'))
    if stamp and status and instant(stamp)<=cutoff:
        message='The job reported a terminal '+status.lower()+' outcome.'
        row=_base(case,'terminal','failure',stamp,source)
        row.update(event=dict(status=status,operation='ci-job',message=message),message=message)
        results.append(row)
    if log_path is not None:
        require(stamp and instant(stamp)<=cutoff,'Use a job log capture completed by the cutoff')
        row=_base(case,'capture','ci_log',stamp,source)
        row['text']=load_ci_log(log_path)
        results.append(row)
    return results

def otlp_entries(case, document):
    """Project a bounded OTLP export using the existing explicit trace contract."""
    trace=from_trace(document)
    require(trace['run_id']==case['run_id'] and trace['component']==case['component'],
            'Alert must name the selected trace run and service alias')
    end=instant(case['at'])
    declared={(e['from'],e['to']) for e in case.get('lineage',[])}
    witnessed={(e['from'],e['to']) for e in trace['lineage']}
    require(witnessed<=declared,'Supply the trace service dependency scope in the alert')
    rows=[]
    for index,event in enumerate(trace['events']+trace['operations']):
        if instant(event['at'])>end:
            continue
        row=_base(case,index,'trace',event['at'],'OpenTelemetry span export',
                  component=event['component'])
        message=event.get('detail') or 'The selected operation reported a failed span.'
        row.update(event=event,message=message)
        rows.append(row)
    return rows
