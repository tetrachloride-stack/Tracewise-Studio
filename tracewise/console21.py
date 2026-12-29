"""Show the exact cited operation and separate any unclassified observations."""
from hashlib import sha256
from base64 import b64encode
from . import console11 as desk

_CARD=r'''
  const sourcePath=r.causal20;
  if(sourcePath){
    const named=sourcePath.mechanism;
    const found=arr(named?sourcePath.witnesses:sourcePath.observations).filter(x=>x&&x.ref);
    if(found.length){
      const box=div(focus,'origin14'),head=div(box,'between');
      const located=!named&&['failed_blocker','failed_target'].includes(found[0].role);
      el(head,'h3',named?'Initiating evidence':located?'Failed operation located':'Evidence to investigate');
      if(named)badge(head,label(named));
      if(located)el(box,'p',found[0].role==='failed_blocker'?'The recorded dependency path ends at this failed operation. Its error is unclassified.':'The selected operation failed. Its error is unclassified.','sub');
      else if(!named)el(box,'p','These records are leads. The initiating cause remains open.','sub');
      for(const [i,x] of found.entries()){
        const body=i&&named?detail(box,x.role==='comparison'?'Reversal check':'Linked outcome'):box;
        const loc=[x.component,x.step||x.task,x.line?'Line '+x.line:x.record_id].filter(Boolean);
        el(body,'strong',loc.join(' · '));
        el(body,'p',str(x.detail),'quote21');
        el(body,'small',str(x.source)+' · '+(x.timestamp_reported===false?'Capture time ':'')+time(x.at),'sub');
        refs(body,[x.ref]);
      }
      const scope=sourcePath.scope;
      if(scope||found[0].sha256){
        const more=detail(box,'Source identity');
        if(scope){
          for(const k of ['run_id','attempt_id','operation_id','trace_id','span_id','started_at','cutoff']){
            if(scope[k])fact(more,label(k),scope[k]);
          }
        }
        if(found[0].sha256)fact(more,'Capture SHA-256',found[0].sha256);
      }
    }
  }
'''
def html(reports,live=False):
    page=desk.html(reports,live=live)
    original=desk._JS+(desk._LIVE if live else desk._OFFLINE)+desk._INPUT
    marker="  if(dx&&r.verdict==='incident'){"
    if original.count(marker)!=1:
        raise RuntimeError('Review template changed')
    revised=original.replace(marker,_CARD+marker)
    revised=revised.replace("str(r.qwen.prompt_tokens)+' input tokens · '+str(r.qwen.completion_tokens)+' output tokens'",
                            "str(r.qwen.total_tokens||0)+' tokens · CPU only'")
    revised=revised.replace("Qwen review · follow-up","Qwen advisory")
    def digest(script):
        return b64encode(sha256(script.encode('utf-8')).digest()).decode('ascii')
    head,sep,_=page.rpartition('<script>')
    if not sep or not page.endswith(original+'</script></body></html>'):
        raise RuntimeError('Review script changed')
    head=head.replace(digest(original),digest(revised),1)
    head=head.replace('Tracewise 1.5 · Investigation desk','Tracewise 2.1 · Investigation desk',1)
    head=head.replace('<b class="version">1.5</b>','<b class="version">2.1</b>',1)
    head=head.replace('</style>','.quote21{font:13px/1.55 var(--code);background:#f5faf9;border-left:3px solid #24756e;padding:10px 12px;overflow-wrap:anywhere}.origin14 .row{margin:6px 0 10px}</style>',1)
    return head+sep+revised+'</script></body></html>'
