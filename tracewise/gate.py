"""Review certificate over an explicit, finite trust boundary."""
import itertools,os,subprocess,shutil
from functools import lru_cache
from pathlib import Path
from .data import require,instant

PROOF=Path(__file__).resolve().parents[1]/'proof'/'Review.lean'
CHOICES=['Approve','Reject','Request more investigation']
def accept(linked,consistent,incident,clear,attributed,witnessed,strong,review):
    return (linked and review and not (incident and clear) and
            (not attributed or (incident and consistent)) and
            (not strong or (attributed and witnessed)))

@lru_cache(maxsize=2)
def load_table(exe,exe_time,proof_time):
    r=subprocess.run([exe,'-j1','--run',str(PROOF)],cwd=PROOF.parent,
        capture_output=True,stdin=subprocess.DEVNULL,timeout=90,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    lines=r.stdout.decode('ascii').splitlines()
    if r.returncode or r.stderr or len(lines)!=257 or not lines[0].startswith('TWR7 '):
        raise RuntimeError('Lean review table unavailable')
    table={}
    for i,row in enumerate(lines[1:]):
        bits=tuple(bool(i & (1<<k)) for k in range(8))
        answer=accept(*bits)
        require(row==f'{i} {str(answer).lower()}','Lean review mismatch')
        table[bits]=answer
    return lines[0].split()[1],table

def check(r,mode='required'):
    require(mode in ('off','auto','required'),'Bad verification mode')
    by={e['id']:e for e in r['evidence']}
    refs=[r['citations']]+[v['refs'] for k in ('chain','trace','hypotheses') for v in r[k]]
    refs.extend(v['refs'] for v in r['dependency']['edges'])
    a=r['approval']
    change=a.get('change')
    if change is not None:
        require(isinstance(change,dict) and set(change)=={'path','diff','rationale','refs'}
                and r['cause_status']=='confirmed' and not r['conflict']
                and all(isinstance(change[k],str) and change[k] for k in ('path','diff','rationale'))
                and isinstance(change['refs'],list) and bool(set(change['refs']) & set(r['witness_refs'])),
                'Ungrounded proposal')
        refs.append(change['refs'])
    refs.extend(match['refs'] for match in r.get('related',[]))
    linked=(len(by)==len(r['evidence']) and bool(r['chain']) and
            all(bool(ids) and set(ids)<=by.keys() for ids in refs) and
            all(instant(e['at'])<=instant(r['at']) and bool(e['detail']) for e in by.values()))
    a=r['approval']
    review=(set(a)-{'change'}=={'status','proposal','risks','impact','validation','rollback','executable','applied','choices'}
        and a['status']=='Proposed only · awaiting human review' and a['choices']==CHOICES
        and a['executable'] is False and a['applied'] is False)
    supported=[h for h in r['hypotheses'] if h['status']=='supported']
    att=r['cause_status'] in ('confirmed','likely')
    consistent=(len(supported)==1 and not r['conflict'] and
        supported[0]['family']==r['family'] and supported[0]['component']==r['component']
        and set(supported[0]['refs'])<=set(r['citations']))
    evidence=r['impact_refs']
    require(set(evidence)<=by.keys() and set(r['clear_refs'])<=by.keys(),'Unknown outcome evidence')
    incident=bool(evidence)
    clear=bool(r['clear_refs'])
    require(r['verdict']==('incident' if incident else 'false_alarm' if clear else 'insufficient_evidence'),
            'Verdict disagrees with cited evidence')
    require(att==(r['family']!='unknown') and (att or r['confidence']!='high'),'Invalid attribution')
    witnessed=bool(r['witness_refs']) and set(r['witness_refs'])<=set(r['citations'])
    strong=r['cause_status']=='confirmed' or r['confidence']=='high'
    bits=(linked,consistent,incident,clear,att,witnessed,strong,review)
    require(all(type(b) is bool for b in bits) and accept(*bits),'Review constraint violated')
    exe=shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if mode!='off' else None
    version=None
    if exe:
        version,table=load_table(os.path.abspath(exe),os.stat(exe).st_mtime_ns,PROOF.stat().st_mtime_ns)
        require(table[bits],'Lean rejected review')
    elif mode=='required':raise RuntimeError('Set TRACEWISE_LEAN or install Lean 4')
    return dict(formal=version is not None,lean_version=version,review_only=True,
                inputs=dict(zip(('linked','consistent','incident','clear','attributed','witnessed','strong','review'),bits)))
