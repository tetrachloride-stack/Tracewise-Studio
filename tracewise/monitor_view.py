"""Read-only Tracewise dashboard for monitored telemetry and saved investigations."""
from collections import deque
from threading import Lock,Thread
from pathlib import Path
import sys

class MonitorFeed:
    def __init__(self):
        self.lock=Lock()
        self.recent=deque(maxlen=28)
        self.status="Reading hourly telemetry"
    def emit(self,report):
        with self.lock:self.recent.appendleft(report)
    def index(self):
        with self.lock:
            return dict(live=True,lab=False,pending=0,warning=self.status,cases=[
                dict(id=r["id"],title=r["at"][11:16]+" | "+r["target"]+" · "+
                     r["monitor"]["rules"][0]["id"].replace("_"," ")) for r in self.recent])
    def get(self,key):
        with self.lock:
            for r in self.recent:
                if r["id"]==key:return 200,r
        return 404,dict(error="No such alert in the latest 28 investigations.")
    @staticmethod
    def page():
        from .reports import template
        return enhance(template())

def watch(args,plan,path):
    from .server import serve
    from .monitor_feed import process
    feed=MonitorFeed()
    def consume():
        try:
            if path:
                with Path(path).open('rb') as fp:process(plan,fp,args.lean,args.window,feed.emit,args.confirm_noisy)
            else:
                process(plan,sys.stdin.buffer,args.lean,args.window,feed.emit,args.confirm_noisy)
            message="Telemetry ended · Latest 28 investigations"
        except Exception as exc:
            message="Feed stopped · Invalid input or verification failure"
            print(message,type(exc).__name__,file=sys.stderr,flush=True)
        with feed.lock:feed.status=message
    thread=Thread(target=consume,daemon=True)
    thread.start()
    serve(args.port,{},feed)

def enhance(page):
    # Preserve the byte-identical historical replay renderer for legacy audits.
    anchor="  scope('Decision policy',policy);"
    hero="  hero.replaceChildren(meta,el('h1','',r.title||r.id),p(r.summary,'intro'));"
    assert anchor in page and hero in page
    page=page.replace(anchor,"""  if(r.monitor){
    scope('Compiled monitoring policy',r.monitor.verification);
    card.append(p('Policy '+r.monitor.policy+' · '+r.monitor.verification.decisions.toLocaleString()+
      ' decisions in the verification batch. The check covers Boolean logic and persistence over the supplied comparisons.','scopeCopy'));
    card.append(p('Measurement quality, model fit and thresholds are outside this proof.','scopeCopy'));
  }
"""+anchor)
    page=page.replace(hero,hero+"""
  if(r.monitor){
    const m=r.monitor;
    hero.append(p(r.at.slice(0,19).replace('T',' ')+' UTC · '+m.policy+
      (m.verification.formal?' · Lean '+m.verification.lean_version+' replay matched':' · Python only'),'muted'));
    const d=el('details');d.style.marginTop='12px';
    const more=el('summary','','Why this alert fired');more.style.cursor='pointer';d.append(more);
    for(const rule of m.rules){
      d.append(el('h3','',words(rule.id)+' · '+rule.need+' of '+rule.width+' hourly samples'));
      const expr=el('code','',rule.expression);expr.style.overflowWrap='anywhere';d.append(expr);
      const evidence=Object.entries(rule.inputs).map(([k,v])=>words(k)+' '+(v??'unknown')).join(' · ');
      d.append(p(evidence,'muted'));
    }
    d.append(p('A monitor alert starts an investigation. The incident verdict uses the available evidence.','notes'));
    hero.append(d);
  }
""")
    # A live refresh must not start another polling timer on every new alert.
    timer="window.setInterval(refreshFeed,4000);"
    if page.count(timer)>1:page=page.replace(timer,"",1)
    return (page.replace("Waiting for a committed signal.","Waiting for an alert from the hourly monitor.")
            .replace("Read-only · SQLite feed","Hourly monitoring")
            .replace("Live signals","Monitor alerts")
            .replace("Tracewise | Incident review","Tracewise | Compiled monitors"))
