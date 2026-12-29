"""Keep the existing RCA policy and add visible scoped evidence reads."""
from copy import deepcopy
from .agent15 import investigate as diagnose
from .bridge import Sources
from .data import clean, instant, require
from .guard15 import check

PURPOSES=('failure','trace','change','control','ci_log')
PURPOSE_TITLE={
    'failure':'Find the first failed operation',
    'trace':'Read the matching upstream operation',
    'change':'Compare the effective configuration or deployment',
    'control':'Find the same operation in a healthy run',
    'ci_log':'Inspect earlier lines in the CI capture',
}
PURPOSE_REQUEST={
    'failure':'Get the first terminal error or typed operation result for this attempt.',
    'trace':'Get the upstream execution record with the same request or attempt ID.',
    'change':'Get the effective configuration diff and its deployment time for this scope.',
    'control':'Get a comparable successful execution with the same operation and environment.',
    'ci_log':'Get the earlier captured CI log lines around the first failed step.',
}

def useful_rows(report):
    actual=[row for row in report['evidence'] if row['source']=='Execution record']
    impact=set(report['impact_refs'])
    cited=set(report['citations'])
    actual.sort(key=lambda row:(row['id'] not in impact, row['id'] not in cited, row['at'],row['id']))
    fallback=[row for row in report['evidence'] if row['source']=='Observe']
    return (actual+fallback)[:12]

def next_request(report,receipt,reviewer):
    if report['verdict']=='false_alarm' or report['cause_status']=='confirmed':
        return None
    if report['family']!='unknown':
        return None
    available=useful_rows(report)
    if not available:
        return None
    choice=reviewer.next_read(available) if reviewer and hasattr(reviewer,'next_read') else None
    if choice and choice['purpose'] is None:
        return None
    if choice:
        purpose=choice['purpose']
        refs=choice['refs']
        method='local Qwen'
        tokens=choice['total_tokens']
    else:
        purpose=(receipt or {}).get('next_query') or 'failure'
        refs=[available[0]['id']]
        method='fixed follow-up'
        tokens=0
    require(purpose in PURPOSES and refs and
            set(refs)<={row['id'] for row in available},'Invalid evidence request')
    return dict(purpose=purpose,title=PURPOSE_TITLE[purpose],what=PURPOSE_REQUEST[purpose],
                refs=refs,method=method,tokens=tokens)


def attach_receipt(report, receipt):
    observations=list(report['evidence'])
    cited=set(report['citations'])
    for number,row in enumerate(receipt['records'],1):
        refs=[event['id'] for event in observations if row['citation'] in event['detail']]
        if not refs:
            key=f'SR{number}'
            context=row['channel']=='context'
            detail=f"{row['source']} · {row['component']} · {row['citation']}"
            if row.get('line') is not None:
                detail+=f" · line {row['line']}"
            if context and row.get('message'):
                detail+=' · '+row['message']
            report['evidence'].append(dict(id=key,at=row['observed_at'],
                source='Healthy comparison' if context else 'Source receipt',detail=clean(detail)))
            refs=[key]
        row['report_refs']=refs
        row['cited_in_diagnosis']=bool(cited.intersection(refs))
    report['evidence'].sort(key=lambda row:instant(row['at']))
    for query in receipt['queries']:
        refs=list(dict.fromkeys(ref for row in receipt['records'] if row['purpose']==query['purpose']
                                for ref in row['report_refs']))
        if refs:
            report['trace'].insert(-1,dict(action=PURPOSE_TITLE[query['purpose']],
                reason=f"Read {query['retrieved']} record(s) from the selected exports.",refs=refs))
    report['usage']['tool_calls']+=len(receipt['queries'])


def investigate(case,sources=Sources(),lean='auto',*,catalog=(),retrieval=True,
                reviewer=None,withdraw=True,ask_next=True):
    """A paired experiment can disable the evidence reads without changing RCA."""
    from .retrieval19 import retrieve
    if retrieval:
        ready, receipt=retrieve(deepcopy(case),catalog)
    else:
        ready=deepcopy(case)
        receipt=None
    report=diagnose(ready,sources,lean,withdraw=withdraw,reviewer=reviewer)
    if receipt is not None:
        attach_receipt(report,receipt)
    request=next_request(report,receipt,reviewer) if ask_next else None
    report.update(release='1.9.0',diagnosis_profile='stable-with-retrieval' if retrieval else 'stable-alert-only')
    report['retrieval19']=dict(enabled=retrieval,source_receipt=receipt,next_read=request)
    if request:
        report['missing'].append(request['what'])
        report['trace'].insert(-1,dict(action=request['title'],reason=request['what'],refs=request['refs']))
        report['usage']['next_read_tokens']=request['tokens']
        report['usage']['next_read_calls']=int(request['method']=='local Qwen')
    else:
        report['usage']['next_read_tokens']=0
        report['usage']['next_read_calls']=0
    if receipt is not None or request:
        report['evidence_verification']=check(report,lean)
    return report
