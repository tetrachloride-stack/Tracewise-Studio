"""Verify the complete finite preview rule and the concrete emitted row."""
from functools import lru_cache
from pathlib import Path
import os, shutil, subprocess
from .data import require

PROOF=Path(__file__).resolve().parents[1]/'proof'/'Preview10.lean'

def permit(shown,grounded,confirmed,unique,complete,readonly):
    return readonly and (not shown or (grounded and confirmed and unique and complete))

@lru_cache(maxsize=2)
def _verified(exe,toolstamp,stamp):
    raw=subprocess.run([exe,'-j1','--run',str(PROOF)],cwd=PROOF.parent,
        capture_output=True,stdin=subprocess.DEVNULL,timeout=60,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    lines=raw.stdout.decode('ascii').splitlines()
    require(not raw.returncode and not raw.stderr and len(lines)==65 and lines[0].startswith('TW10 '),'Lean preview check unavailable')
    for i in range(64):
        expected=permit(*(bool(i & (1<<k)) for k in range(6)))
        require(lines[i+1]==f'{i} {str(expected).lower()}','Preview rule disagreement')
    return lines[0].split()[1]

def check(r,mode):
    a=r['approval']
    change=a.get('change')
    refs=set(change['refs']) if change else set()
    valid_asset=any(e['source']=='Runtime file snapshot' and e['id'] in refs for e in r['evidence'])
    facts=(change is not None,valid_asset and bool(refs.intersection(r['witness_refs'])),
           r['cause_status']=='confirmed' and r['confidence']=='high' and r['family']=='config',
           not r['conflict'],not r['missing'],a['applied'] is False and a['executable'] is False)
    require(mode in ('required','auto','off') and permit(*facts),'Preview safety check failed')
    exe=shutil.which(os.environ.get('TRACEWISE_LEAN') or 'lean') if mode!='off' else None
    require(exe or mode!='required','Lean required')
    version=_verified(str(Path(exe).absolute()),os.stat(exe).st_mtime_ns,PROOF.stat().st_mtime_ns) if exe else None
    return dict(formal=bool(version),version=version,inputs=dict(zip(
        ('shown','grounded','confirmed','unique','complete','read_only'),facts)))
