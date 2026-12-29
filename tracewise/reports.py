"""Render sanitized findings. Offline dashboards contain final reports, never raw cases."""
from pathlib import Path
import json
from .data import clean,load

ROOT=Path(__file__).resolve().parent.parent
def template():
    return (ROOT/'static'/'index.html').read_text(encoding='utf-8')
def examples():
    # Unlike the evaluation runner, this path cannot see the evaluation labels.
    return load((ROOT/'examples'/'replays.json').read_bytes())
def index(items):
    return [{'id':c['id'],'title':clean(c['title'])} for c in items]
def html(reports):
    labels=index(reports)
    for item,r in zip(labels,reports):
        if r.get('acquisition'):
            item['title']=r['summary']+' | '+r['component'].replace('_',' ')+' · '+r['cause_status']
    bundle={'cases':labels,'reports':{r['id']:r for r in reports}}
    if len(bundle['reports'])!=len(reports): raise ValueError('Report identifiers must be unique')
    encoded=json.dumps(json.dumps(bundle,ensure_ascii=True,separators=(',',':')),ensure_ascii=True)
    encoded=encoded.replace('<',r'\u003c').replace('>',r'\u003e').replace('&',r'\u0026')
    return template().replace('<!--EMBED-->','<script>window.EMBEDDED=JSON.parse('+encoded+');</script>')
def prose(r):
    lines=[r['title'],f"{r['verdict'].upper()} | {r['confidence']} confidence | {r['severity']} priority",
           f"Impact {r['incident_status']} | Cause {r['cause_status']}",r['summary'],r['cause'],'','Causal chain']
    lines += [item['text']+' ['+', '.join(dict.fromkeys(item['refs']))+']' for item in r['chain']]
    if r.get("planner"):
        lines += ["","Adaptive evidence choices"]
        lines += [x["tool"]+" ["+x["id"]+"]  "+x["reason"]+" "+x["detail"]
                  for x in r["planner"]["decisions"]]
        lines.append(r["planner"]["stop"])
    lines += ['', 'Evidence']
    lines += [f"[{item['id']}] {item['at']}  {item['detail']}" for item in r['evidence']]
    for k,title in [('missing','Unresolved checks')]:
        if r[k]: lines += ['',title]+['- '+v for v in r[k]]
    p=r['approval']
    lines+=['','For human review only',p['proposal'],p['impact']]
    for k in ['risks','validation','rollback']:
        lines += [k.title()]+['- '+v for v in p[k]]
    lines+=['','No changes have been applied.']
    return '\n'.join(lines)+'\n'
