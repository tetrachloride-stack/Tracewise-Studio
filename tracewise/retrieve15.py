"""Bounded on-demand reads of operator-provided, immutable evidence."""
from pathlib import Path
from datetime import timedelta
from .data import instant,require,ancestors,array,clean
from .bridge import page
from .semantics15 import normalize_event,rx,REGION,PLATFORM
from .inquiry import UNSAFE
from .agent13 import compatible
from .playbooks import failure

TYPES={
 'provider':('Read provider scope and availability',rx(r'cloud|region|latency|degrad|unavailable|outage|zones?|provider|across|5\d\d|connectivity')),
 'trace':('Resolve upstream and request identity',rx(r'upstream|dependency|timeout|waiting|failed|connection|deadline|5\d\d|error')),
 'deployment':('Compare the effective deployment',rx(r'rollout|deployment|config|change|version|memory|capacity|setting|update|release')),
 'query':('Identify the failing query or input contract',rx('sql|database|schema|input|query|data|column|duplicate|field|row|storage')),
 'runtime':('Inspect the first failing operation',rx('crash|runtime|test|compil|build|exception|fatal|restart|panic')),
 'comparison':('Check an independent control',rx('region|partial|mixed|intermittent|healthy|some|zones?|only|failed|unaffected'))}

def fetch(c,snap,meta,offline):
    # The investigator selects source types, never a URL, a command or a path.
    inline=c.get('catalog15',[])
    if not inline and not offline:return snap,meta,[]
    source=list(array(inline,256))
    if offline:source.extend(page(offline))
    target=snap['component'];run=snap['run_id'];at=instant(snap['at'])
    paths=ancestors(snap['lineage'],target)
    text=' '.join(str(e.get('message',''))[:300] for e in snap['events'])
    types=[t for t,(_,match) in TYPES.items() if match.search(text)]
    if not types:types=['trace','runtime','deployment']
    else:types=list(dict.fromkeys(types+['trace','runtime']))
    existing={(r['component'],instant(r['at']),r.get('message')) for r in snap['events']}
    terminal=[e for e in snap['events'] if e['component']==target and failure(e)]
    rows=[];queries=[];used=[]
    for t in types[:4]:
        count=0
        for e in source:
            if not isinstance(e,dict) or e.get('channel')!=t or e.get('run_id')!=run or e.get('component') not in paths:continue
            if terminal and not any(compatible(e,r) for r in terminal):continue
            row=normalize_event(e,at)
            if not row or at-instant(row['at'])>timedelta(hours=2):continue
            msg=clean(row.get('message',''),360)
            if not msg or '[masked' in msg or '[untrusted' in msg or UNSAFE.search(msg):continue
            key=(row['component'],instant(row['at']),msg)
            if key in existing:continue
            existing.add(key)
            projected={k:row[k] for k in ('component','run_id','at','onset_at') if k in row}
            projected.update(kind='info',message=msg,retrieved15=t)
            rows.append(projected);count+=1
            if count>=4 or len(rows)>=max(0,min(12,250-len(snap['events']))):break
        if count:used.append(t)
        queries.append((TYPES[t][0],f'Read {count} distinct, eligible observations from the supplied {t} channel.',1))
        if len(rows)>=max(0,min(12,250-len(snap['events']))):break
    rows=rows[:max(0,250-len(snap['events']))]
    return dict(snap,events=sorted(snap['events']+rows,key=lambda e:instant(e['at']))),dict(meta,queries=meta['queries']+queries),queries
