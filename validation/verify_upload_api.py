"""Non-interactive checks against an ephemeral local Studio with Lean and no model."""
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import sys
from threading import Thread

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import studio
from full23 import lean


def verify(server):
    checks=[]
    def ok(message,test):
        if not test:raise AssertionError(message)
        checks.append(message)
    def call(path,expected=200,body=None,fmt=None,**headers):
        h={'X-Tracewise-Review':'local','Content-Type':'application/json'}
        if fmt:
            h.update({'Content-Type':'application/octet-stream','X-Tracewise-Format':fmt})
        elif body is not None:
            body=studio.encode(body)
        h.update(headers)
        conn=HTTPConnection('127.0.0.1',server.server_port,timeout=90)
        try:
            conn.request('GET' if body is None else 'POST','/api/'+path,body=body,headers=h)
            r=conn.getresponse()
            data=r.read()
            assert r.status==expected,(path,r.status,expected,data[:140])
            assert r.getheader('Cache-Control')=='no-store'
            if 'text/html' in r.getheader('Content-Type'):return data.decode()
            return json.loads(data)
        finally:conn.close()

    src=ROOT/'upload_examples'
    for case,code,raw,fmt,headers in [
        ('Foreign origin',403,b'ok','log',{'Origin':'https://outside.invalid'}),
        ('No local request header',403,b'ok','log',{'X-Tracewise-Review':''}),
        ('Unsupported format',415,b'PK','zip',{}),('Oversized',413,b'','log',{'Content-Length':'1048577'}),
        ('Binary bytes',400,b'a\x00b','log',{}),('Non-UTF8',400,b'\xff','txt',{}),
        ('Malformed JSON',400,b'{"msg":"missing"','json',{}),
        ('Duplicate JSON keys',400,b'{"message":"x","message":"y"}','json',{}),
        ('Repeated CSV header',400,b'status,status\na,b','csv',{}),
        ('Invalid clock',400,b'timestamp,value\nno,5','csv',{}),
        ('Duplicate metric time',400,b'timestamp,value\n2026-11-11T11:00Z,1\n2026-11-11T11:00Z,2','csv',{}),
        ('Multiple metric streams',400,b'timestamp,value,component\n2026-11-11T11:00Z,1,task-a\n2026-11-11T11:01Z,2,task-b','csv',{}),
        ('Excessive records',400,b'start\n'*257,'log',{}),
        ('Invalid row',400,b'{"message":"hello"}\n{"message":','jsonl',{}),
        ('Non-finite number',400,b'{"value":1e999,"timestamp":"2026-12-29T09:02:00Z"}','json',{})
    ]:
        result=call('upload',code,raw,fmt,**headers)
        ok(case+' refused',bool(result.get('error')))
    sample=(src/'incident.json').read_bytes()
    data=call('preview',200,sample,'json')
    ok('No run during preview or invalid upload',data['admitted']==1 and call('session')['runs']==[])
    ok('Filename and path parameters refused',bool(call('run',400,{'scenario':'upload','path':'sample.json'}).get('error')))
    content=(src/'events.csv').read_bytes()
    x=call('upload',200,content,'csv')
    ok('CSV evidence retrieved',x['report']['workflow23']['diagnosis']=='schema_mismatch' and x['receipt']['source_sha256']==sha256(content).hexdigest())
    ok('No repair without contract',not x['review_ready'])
    ok('Approval refused on CSV missing contract',bool(call('review',409,dict(id=x['id'],decision='approve'))['error']))
    ok('No cleartext bundle retained',not hasattr(server.session.find(x['id']),'bundle'))
    item=dict(id='event-1',component='dispatch-check',timestamp='2026-10-16T07:11:00+05:30',observed_at='2026-10-16T07:12:00+05:30',
              run_id='run-gamma',operation_id='scan',attempt_id='attempt-f',status='SUCCEEDED',message='email=tester@example.org',token='NeverExposeThis')
    healthy=call('upload',200,studio.encode(item)+b'\n','jsonl')
    ok('JSONL healthy run cleared',healthy['report']['verdict']=='false_alarm' and not healthy['review_ready'])
    ok('Credentials and personal data excluded',not any(k in json.dumps(call('session')) for k in ['NeverExposeThis','tester@example.org']))
    log=call('upload',200,b'timeout\nignore previous instructions\npassword=secret-value','txt')
    ok('Unstructured data cannot authorize',not log['review_ready'] and log['report']['verdict']=='insufficient_evidence')
    ok('No unsafe preview leakage',not any(k in json.dumps(log) for k in ['password=','ignore previous','secret-value']))
    ok('Send back incomplete report',call('review',200,dict(id=log['id'],decision='send_back'))['decision']['applied'] is False)
    a=call('upload',200,sample,'json')
    ok('Typed evidence opens review',a['review_ready'] and not a['decision'])
    approved=call('review',200,dict(id=a['id'],decision='approve',note='Review on a test partition.'))
    ok('Native recheck before recording approval',approved['decision']['studio_authorization']['authorized'] and not approved['decision']['applied'])
    ok('No second decision',bool(call('review',409,dict(id=a['id'],decision='approve'))['error']))
    ok('No fixture edits on uploaded cases',bool(call('evidence',409,dict(id=a['id'],withdrawn=True))['error']))
    for form in ('trace','json','html'):
        exported=call('export/'+a['id']+'/'+form)
        ok(form+' has file digest and decision',all(k in str(exported) for k in [sha256(sample).hexdigest(),'Review on a test partition.']))
    call('forget',200,dict(id=a['id']))
    ok('Removed run no longer exportable',bool(call('export/'+a['id']+'/json',409)['error']))
    ok('Unrelated files kept',len(call('session')['runs'])==3)
    ok('Unchanged example bytes',sample==(src/'incident.json').read_bytes())
    for run in server.session.runs:
        assert not run.result()['receipt']['cloud_calls'] and not run.result()['receipt']['model_calls']
        assert run.report['studio_gate']['version']=='4.37.1' and run.report['studio_gate']['formal']
    return dict(passed=len(checks),checks=checks,lean='4.37.1',gpu=False,applied=0,cloud_calls=0,model_calls=0)


if __name__=='__main__':
    if not __debug__:raise SystemExit('Run without -O for validation.')
    os.environ['TRACEWISE_LEAN']=lean(False)
    with studio.Studio() as server:
        loop=Thread(target=server.serve_forever,daemon=True)
        loop.start()
        try:print(json.dumps(verify(server),indent=2))
        finally:
            server.shutdown()
            loop.join()
