"""Validate provenance for independent named causes and advisory alternatives."""
from functools import lru_cache
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess

from . import guard16
from .data import instant, require
from .playbooks import BOOKS

SOURCE = Path(__file__).resolve().parents[1] / 'proof' / 'Evidence17.lean'
FIELDS = ('prior','closed','grounded','shown','named','qualified','read_only')

def allowed(bits):
    prior, closed, grounded, shown, named, qualified, readonly = bits
    return prior and closed and grounded and shown and readonly and (not named or qualified)

@lru_cache(maxsize=4)
def table(executable,digest,stamp):
    run = subprocess.run([executable,'-j1','--run',str(SOURCE)],stdin=subprocess.DEVNULL,
                         capture_output=True,timeout=90)
    require(run.returncode==0 and not run.stderr,'Lean 1.7 verification failed')
    lines=run.stdout.decode('ascii').splitlines()
    require(len(lines)==129 and lines[0]=='TW17 4.37.1' and
            sha256(SOURCE.read_bytes()).hexdigest()==digest,'Invalid Lean 1.7 table')
    results=[]
    for i,line in enumerate(lines[1:]):
        result=allowed(tuple(bool(i & (1<<j)) for j in range(7)))
        require(line==f'E {i} {str(result).lower()}','Lean and Python disagree')
        results.append(result)
    return tuple(results)

def check(report, mode='required'):
    require(report['version']=='1.7.0','Expected the new evidence contract')
    prior=guard16.check(dict(report,version='1.6.0'),mode)
    detail=report['diagnosis17']
    execution={e['id']:e for e in report['evidence'] if e['source']=='Execution record'}
    bound=instant(report['at'])
    prompt_refs=detail['prompt_refs']
    context_refs=detail['historical_refs']
    require(type(prompt_refs) is list and type(context_refs) is list and
            len(set(prompt_refs))==len(prompt_refs)<=12 and len(set(context_refs))==len(context_refs)<=12,
            'Invalid timeline references')
    closed=all(k in execution and instant(execution[k]['at'])<=bound
               for k in prompt_refs+context_refs)
    grounded=shown=True
    options=report['diagnosis15']['candidates']
    index={(r['family'],r['component']):r for r in options}
    qualified=False
    for row in detail['mechanisms']:
        key=(row['family'],row['component'])
        refs=row['refs']
        candidates=index.get(key,{})
        require(row['family'] in BOOKS and type(row['qualified']) is bool and
                type(refs) is list and refs and len(refs)==len(set(refs)),'Invalid mechanism record')
        closed &= all(k in execution and instant(execution[k]['at'])<=bound for k in refs)
        grounded &= (closed and any(execution[k]['detail'].startswith(row['component']+' · ') for k in refs))
        shown &= set(refs)<=set(candidates.get('refs',[])) and bool(set(candidates.get('sources',[]))-{'qwen'})
        if key==(report['family'],report['component']) and row['qualified']:
            qualified |= bool(set(refs).intersection(report['citations']))
    for row in detail['model_alternatives']:
        refs=row['model_refs']
        require(row['family'] in BOOKS and type(refs) is list and 1<=len(refs)<=2 and
                len(refs)==len(set(refs)),'Invalid advisory proposal')
        closed &= set(refs)<=set(prompt_refs) and all(
            k in execution and instant(execution[k]['at'])<=bound for k in refs)
    if report['cause_status']=='confirmed':
        qualified |= bool(report['witness_refs']) and bool(options)
    if detail['decision']=='Ordered blocking evidence' and options:
        qualified |= 'pointer' in options[0]['sources'] and bool(set(options[0]['refs']) & set(report['citations']))
    readonly=report['approval']['applied'] is False and report['approval']['executable'] is False
    bits=(True,closed,grounded,shown,report['family']!='unknown',qualified,readonly)
    require(all(type(bit) is bool for bit in bits) and allowed(bits),'Timeline evidence policy rejected report')
    row=sum(int(v)<<k for k,v in enumerate(bits))
    digest=None
    if prior['formal']:
        exe=shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean')
        require(exe,'Lean needed for new timeline guard')
        stamp=os.stat(exe)
        digest=sha256(SOURCE.read_bytes()).hexdigest()
        require(table(exe,digest,(stamp.st_size,stamp.st_mtime_ns))[row],'Lean rejected report')
    return dict(formal=prior['formal'],row=row,inputs=dict(zip(FIELDS,bits)),proof_sha256=digest)
