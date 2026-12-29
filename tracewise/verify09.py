"""Independent Lean replay of flag histories, votes, agreement and quiet times."""
from pathlib import Path
import os, shutil, subprocess
import numpy as np
from .policy09 import decide

def checked(streams,lean='required'):
    if lean not in ('off','auto','required'):raise ValueError(lean)
    exe=shutil.which(os.environ.get('TRACEWISE_LEAN','lean'))
    items=list(streams)
    count=sum(len(next(iter(data.values()))) for data,p in items)
    if lean=='off' or (lean=='auto' and not exe):return dict(formal=False,ticks=count)
    if not exe:raise RuntimeError('Lean 4 required. Set TRACEWISE_LEAN or pass --lean off explicitly.')
    lines=[str(len(items))];answers=[]
    for data,p in items:
        a,t,k=p['first']
        flags=(data[a]>t).astype('uint8')
        j=1
        if p['second']:
            b,u,j=p['second']
            flags+=2*(data[b]>u).astype('uint8')
        m=['solo','or','confirm','both'].index(p['mode'])
        lines.extend([f"{m} {k} {j} {p['quiet']}",(48+flags).tobytes().decode('ascii')])
        answers.append(' '.join(['S']+list(map(str,decide(data,p)))+['N'+str(len(flags))]))
    source=Path(__file__).resolve().parents[1]/'proof'/'Signal09.lean'
    run=subprocess.run([exe,'-j1','--run',str(source)],capture_output=True,
        input=('\n'.join(lines)+'\n').encode(),timeout=240,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    got=run.stdout.decode().splitlines()
    if run.returncode or run.stderr or not got or not got[0].startswith('TW09 ') or got[1:]!=answers:
        raise RuntimeError('Lean rejected alert stream or output differed')
    return dict(formal=True,version=got[0].split()[1],ticks=count,streams=len(items))

