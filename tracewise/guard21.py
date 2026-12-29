"""Verify that a public causal claim is bound to the uniquely validated source path."""
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess

from .data import instant, require
from .playbooks import BOOKS

PROOF=Path(__file__).resolve().parents[1]/'proof'/'Evidence20.lean'
VERSION='4.37.1'
FIELDS=('closed','as_of','read_only','advisory','incident','named','one_origin','cited_root','scope_bound')
ROWS=1<<len(FIELDS)


def permit(bits):
    closed,as_of,read_only,advisory,incident,named,unique,root,scope=bits
    return closed and as_of and read_only and advisory and (not named or incident and unique and root and scope)


@lru_cache(maxsize=4)
def table(exe, stamp, digest):
    result=subprocess.run([exe,'-j1','--run',str(PROOF)],cwd=PROOF.parent,
                          stdin=subprocess.DEVNULL,capture_output=True,timeout=45,
                          creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    require(result.returncode==0 and not result.stderr,'Lean source-path proof failed')
    lines=result.stdout.decode('ascii').splitlines()
    require(len(lines)==ROWS+1 and lines[0]==f'TW20 {VERSION}','Wrong Lean version or policy table')
    require(sha256(PROOF.read_bytes()).hexdigest()==digest,'Proof changed during verification')
    for number,line in enumerate(lines[1:]):
        bits=tuple(bool(number & (1<<index)) for index in range(len(FIELDS)))
        require(line==f'E {number} {str(permit(bits)).lower()}','Lean and Python policy differ')
    return tuple(line.endswith(' true') for line in lines[1:])


def evidence_projection(row):
    fields=('component','at','source','detail','record_id','line','sha256','onset_at','role','timestamp_reported','step','task')
    return {k:row[k] for k in fields if k in row}


def render(witness):
    locator=f" · line {witness['line']}" if witness.get('line') is not None else ''
    return f"{witness['component']} · {witness['source']}{locator} · {witness['detail']}"


def location_text(row):
    context='A linked operation failed and blocked the target' if row['role']=='failed_blocker' else 'The target operation failed'
    return f"{context} · {row['component']} · {row['record_id']}"


def _check(report, validated, lean='auto', *, diagnostics=()):
    """Check after annotation. Validated candidates are produced independently of Qwen."""
    require(lean in ('auto','required','off'),'Invalid Lean selection')
    records={row['id']: row for row in report['evidence']}
    info=report['causal20']
    cited=set(report['citations'])
    refs=[ref for key in ('chain','trace','hypotheses') for item in report[key] for ref in item['refs']]
    refs.extend(report['impact_refs']+report['clear_refs']+report['witness_refs']+list(cited))
    witnesses=info['witnesses']
    refs.extend(row['ref'] for row in witnesses)
    observations=info['observations']
    refs.extend(row['ref'] for row in observations)
    model=report.get('qwen')
    if model:
        refs.extend(model['refs'])
    closed=(len(records)==len(report['evidence']) and bool(cited) and set(refs)<=set(records))
    source_bound=(len(observations)<=3 and [evidence_projection(row) for row in observations]==list(diagnostics) and
                  all(row['ref'] not in cited and row['ref'] in records and
                      records[row['ref']]['at']==row['at'] and records[row['ref']]['detail']==render(row)
                      for row in observations))
    if 'I21' in records or 'I21' in report['impact_refs']:
        require(diagnostics and diagnostics[0].get('role') in ('failed_blocker','failed_target')
                and not validated and report['family']=='unknown' and report['verdict']=='incident'
                and report['impact_refs']==['I21'] and 'I21' in cited and not report['clear_refs']
                and not report['conflict'] and records['I21']==dict(id='I21',at=report['at'],
                      source='Operation outcome',detail=location_text(diagnostics[0])),
                'Unbound operation impact')
    closed=closed and source_bound
    as_of=all(instant(row['at'])<=instant(report['at']) for row in records.values())
    approval=report['approval']
    read_only=(approval['executable'] is False and approval['applied'] is False and approval.get('change') is None)
    advisory=(not model or model['decision_effect'] is False and model['gpu_layers']==0
              and (model['status']!='advisory' or set(model['refs'])<={row['ref'] for row in witnesses}))
    named=report['family']!='unknown'
    mechanism=info['mechanism']
    require(named==(mechanism is not None) and (named or not witnesses and not report['witness_refs']) and
            (not named or isinstance(mechanism,str) and re.fullmatch('[a-z][a-z0-9_]{1,95}',mechanism)),
            'Cause family must agree with its source claim')
    one_origin=len(validated)==1
    origin=validated[0] if one_origin else None
    cited_root=(bool(witnesses) and witnesses[0]['ref'] in cited and
                report['witness_refs']==[witnesses[0]['ref']] and {row['ref'] for row in witnesses}<=cited)
    scope_bound=False
    if named and origin and closed:
        mode=origin['mode']
        root=witnesses[0] if witnesses else {}
        scope=origin.get('scope') or {}
        direct=(mode=='pipeline_direct' and root.get('role')=='initiating' and bool(root.get('record_id'))
                and all(w.get('role')=='comparison' for w in witnesses[1:])
                and bool(scope.get('run_id') and (scope.get('attempt_id') or scope.get('trace_id'))
                         and (scope.get('operation_id') or scope.get('span_id'))))
        mode_bound=(direct or mode=='ci_failed_step' and type(root.get('line')) is int and root['line']>0 or
                    mode=='pipeline_blocking_path' and len(witnesses)>=2 and root.get('role')=='initiating')
        path_refs=[w['ref'] for w in witnesses]
        title=BOOKS[origin['family']].title
        claim_steps=[row for row in report['trace'] if row['action']=='Bind initiating observation']
        presentation=(report['confidence']=='medium' and report['run_id']==origin['alert_run']
             and report['id']==origin['alert_id'] and instant(report['at'])==instant(origin['alert_at'])
             and report['domain']==title and report['summary']==title+' · '+origin['component']
             and report['chain']==[dict(text=origin['summary'],refs=report['citations'])]
             and claim_steps==[dict(action='Bind initiating observation',reason=origin['summary'],refs=path_refs)]
             and approval['proposal']=='Review the cited initiating operation and verify a successful replay.')
        scope_bound=(presentation and report['family']==origin['family'] and report['family'] in BOOKS and
                     report['component']==origin['component'] and mechanism==origin['mechanism'] and
                     report['cause']==origin['summary'] and info['mode']==mode and
                     info['boundary']==origin.get('boundary') and info['scope']==origin.get('scope') and
                     report['cause_status']=='likely' and mode_bound and
                     [evidence_projection(w) for w in witnesses]==[evidence_projection(w) for w in origin['witnesses']] and
                     all(records[w['ref']]['at']==w['at'] and records[w['ref']]['detail']==render(w) for w in witnesses))
    else:
        require(report['cause_status'] in ('unresolved','n/a'),'Abstention cannot claim confirmation')
    bits=(closed,as_of,read_only,advisory,report['verdict']=='incident',named,one_origin,cited_root,scope_bound)
    require(permit(bits),'Causal report failed its source or human review binding')
    number=sum(int(value)<<index for index,value in enumerate(bits))
    exe=None if lean=='off' else shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
    require(exe or lean!='required','Lean 4.37.1 is required')
    digest=None
    if exe:
        stamp=Path(exe).stat()
        digest=sha256(PROOF.read_bytes()).hexdigest()
        require(table(str(Path(exe).resolve()),(stamp.st_size,stamp.st_mtime_ns),digest)[number],
                'Lean rejected final source-path report')
    return dict(formal=bool(exe),version=VERSION if exe else None,policy='source-path-v2.1',
                row=number,checked_rows=ROWS if exe else 0,proof_sha256=digest,inputs=dict(zip(FIELDS,bits)))


def check(report, validated, lean='auto', *, diagnostics=()):
    try:
        return _check(report,validated,lean,diagnostics=diagnostics)
    except (KeyError,IndexError,AttributeError,TypeError) as exc:
        raise ValueError('Malformed evidence or claim binding') from exc
